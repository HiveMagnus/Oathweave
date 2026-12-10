import type { Prisma } from '../db/generated/index.js'
import { prisma } from '../db/client.js'
import { ApiError } from '../types/index.js'
import { resolveInstallationAccess } from './installation-access.js'
import { findInstallation } from './installation-links.js'
import { INSTALLATION_BROWSER_CLIENT_PREFIX, installationBrowserClientId, policyRegistry } from './policy-registry.js'

// These are the resource permissions the Hive console already requests from each product.
// Keep this ceiling explicit, especially when a tenant-wide role contains a wildcard.
const PRODUCT_PERMISSIONS: Readonly<Record<string, readonly string[]>> = {
  emberpath: [
    'router:providers:read', 'router:providers:write', 'router:routing:read', 'router:routing:write',
    'router:testing:read', 'router:testing:write', 'router:keys:read', 'router:keys:write',
    'router:settings:read', 'router:settings:write', 'router:admin:read', 'router:admin:write',
  ],
  hivemem: ['hivemem:admin:all'],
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

  const wildcard = grants.permissions.includes('*')
  return { installationId, audience, permissions: ceiling.filter(permission => wildcard || grants.permissions.includes(permission)) }
}
