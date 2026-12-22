import type { Prisma } from '../db/generated/index.js'
import { linkKeyFingerprint } from '@hivemagnus/hive-common/link'
import { z } from 'zod'
import { env } from '../config/env.js'
import { separateAuthorizationOrigin } from '../config/browser-discovery.js'
import { prisma } from '../db/client.js'
import { ApiError } from '../types/index.js'
import { resolveInstallationAccess } from './installation-access.js'
import { findInstallation } from './installation-links.js'
import { INSTALLATION_BROWSER_CLIENT_PREFIX, installationBrowserClientId, policyRegistry } from './policy-registry.js'
import { browserIssuer } from './browser-policies.js'
import { browserPermissionIntersection, explicitMemoryPermissions } from './browser-permission-ceiling.js'

// These are the resource permissions the Hive console already requests from each product.
// Keep this ceiling explicit, especially when a tenant-wide role contains a wildcard.
const PRODUCT_PERMISSIONS: Readonly<Record<string, readonly string[]>> = {
  emberpath: [
    'router:providers:read', 'router:providers:write', 'router:routing:read', 'router:routing:write',
    'router:testing:read', 'router:testing:write', 'router:keys:read', 'router:keys:write',
    'router:settings:read', 'router:settings:write', 'router:admin:read', 'router:admin:write',
  ],
  hivemem: ['hivemem:admin:all', ...explicitMemoryPermissions],
  hiveskills: ['hiveskills:admin'],
  chattermost: ['chattermost:session'],
  emberfold: [],
}

const shellAudience = (id: string) => `hivexui@${id}`
const OPENID_SCOPES = new Set(['openid', 'profile', 'email'])

export function isInstallationBrowserClient(clientId: string | undefined): clientId is `${typeof INSTALLATION_BROWSER_CLIENT_PREFIX}${string}` {
  return clientId?.startsWith(INSTALLATION_BROWSER_CLIENT_PREFIX) ?? false
}

/** Product permissions are decided by the installation grant, never by the browser's OAuth scope. */
export function requireInstallationBrowserScope(scope: string | undefined): void {
  if (scope?.trim().split(/\s+/).some(value => value && !OPENID_SCOPES.has(value))) {
    throw new ApiError(400, 'INVALID_SCOPE', 'Agent server browser authorization accepts OpenID scopes only')
  }
}

/** Called in the same transaction that approves an installation. Refresh policies after commit. */
export async function provisionInstallationBrowserClient(
  tx: Pick<Prisma.TransactionClient, 'client' | 'browserClientPolicy'>,
  link: { id: string; origin: string },
): Promise<void> {
  const clientId = installationBrowserClientId(link.id)
  const policy = policyRegistry.checkBrowserPolicy({
    clientId, installationId: link.id, audience: shellAudience(link.id), permissions: [],
  })
  await tx.client.create({ data: {
    id: clientId,
    name: clientId,
    clientType: 'public',
    installationId: link.id,
    redirectUris: JSON.stringify([new URL('/auth/callback', link.origin).href]),
    grantTypes: JSON.stringify(['authorization_code', 'refresh_token']),
    firstParty: true,
  } })
  await tx.browserClientPolicy.create({ data: {
    clientId: policy.clientId,
    audience: policy.audience,
    permissions: JSON.stringify(policy.permissions),
    installationId: policy.installationId,
  } })
}

export const InstallationBrowserCallbackRequest = z.strictObject({
  keyFingerprint: z.string().max(64),
  redirectUri: z.url().max(2048),
  enabled: z.boolean(),
})

/** Change only the existing linked browser client's exact callback list. */
export async function setInstallationBrowserCallback(
  id: string, request: z.infer<typeof InstallationBrowserCallbackRequest>,
) {
  const callback = new URL('/auth/callback', browserIssuer(env.JWT_ISSUER)).href
  if (!separateAuthorizationOrigin(env) || request.redirectUri !== callback)
    throw new ApiError(400, 'INVALID_REDIRECT_URI', 'Only the exact issuer-origin Agent callback may be changed')
  const clientId = installationBrowserClientId(id)
  return prisma.$transaction(async tx => {
    const link = await tx.linkedInstallation.findUnique({ where: { id }, select: {
      origin: true, status: true, keys: { where: { retiredAt: null }, select: { id: true }, take: 2 },
    } })
    if (link?.status !== 'active' || link.keys.length !== 1 || linkKeyFingerprint(link.keys[0]!.id) !== request.keyFingerprint)
      throw new ApiError(409, 'INSTALLATION_LINK_MISMATCH', 'The reviewed active Agent link no longer matches')
    const client = await tx.client.findUnique({ where: { id: clientId }, select: {
      active: true, clientType: true, installationId: true, redirectUris: true,
    } })
    const policy = await tx.browserClientPolicy.findUnique({ where: { clientId }, select: { installationId: true, audience: true } })
    if (!client?.active || client.clientType !== 'public' || client.installationId !== id ||
        policy?.installationId !== id || policy.audience !== shellAudience(id))
      throw new ApiError(409, 'INSTALLATION_CLIENT_MISMATCH', 'The linked browser client or its audience is unavailable')
    const original = new URL('/auth/callback', link.origin).href
    const redirects = z.array(z.string()).parse(JSON.parse(client.redirectUris))
    if (callback === original || !redirects.includes(original))
      throw new ApiError(409, 'INSTALLATION_CALLBACK_MISMATCH', 'The enrolled callback must remain registered')
    if (request.enabled && await tx.client.findFirst({ where: {
      id: { startsWith: INSTALLATION_BROWSER_CLIENT_PREFIX, not: clientId },
      installationId: { not: null }, redirectUris: { contains: JSON.stringify(callback) },
    }, select: { id: true } }))
      throw new ApiError(409, 'INSTALLATION_CALLBACK_ASSIGNED', 'The callback is registered to another Agent server')
    if (redirects.includes(callback) !== request.enabled) {
      const next = request.enabled ? [...redirects, callback] : redirects.filter(uri => uri !== callback)
      await tx.client.update({ where: { id: clientId }, data: { redirectUris: JSON.stringify(next) } })
    }
    return { installationId: id, clientId, redirectUri: callback, enabled: request.enabled }
  })
}

export interface InstallationBrowserAccess {
  readonly installationId: string
  readonly audience: string
  readonly permissions: string[]
}

/** Resolve resource access afresh on issuance, refresh, and Oathweave verification. */
export async function installationBrowserAccess(
  userId: string,
  clientId: string,
  requestedAudience?: string,
): Promise<InstallationBrowserAccess> {
  const client = await prisma.client.findUnique({
    where: { id: clientId }, select: { active: true, clientType: true, installationId: true },
  })
  const installationId = client?.installationId
  if (!client?.active || client.clientType !== 'public' || !installationId ||
      clientId !== installationBrowserClientId(installationId) ||
      policyRegistry.browserPolicy(clientId)?.audience !== shellAudience(installationId)) {
    throw new ApiError(401, 'INVALID_CLIENT', 'Unknown or inactive Agent server browser client')
  }

  const [installation, grants] = await Promise.all([
    findInstallation(installationId),
    resolveInstallationAccess(userId, installationId),
  ])
  if (installation?.status !== 'active' || !grants) {
    throw new ApiError(403, 'ACCESS_DENIED', 'This account may not use that Agent server')
  }

  const audience = requestedAudience ?? shellAudience(installationId)
  let ceiling: readonly string[] = []
  if (audience !== shellAudience(installationId)) {
    const product = installation.products.find(name => audience === `${name}@${installationId}`)
    if (!product || !Object.hasOwn(PRODUCT_PERMISSIONS, product)) {
      throw new ApiError(400, 'INVALID_TARGET', 'This browser client has no grant for that audience')
    }
    ceiling = PRODUCT_PERMISSIONS[product]!
  }

  return { installationId, audience, permissions: browserPermissionIntersection(ceiling, grants.permissions) }
}
