import { Hono, type Context, type MiddlewareHandler } from 'hono'
import { bodyLimit } from 'hono/body-limit'
import { z } from 'zod'
import {
  formatLinkAudience, isLinkOrigin, isServerId, LINKED_INSTALLATION_STATUSES,
  validateLinkDocument, validateLinkJoinRequest, type LinkDocument,
} from '@hivemagnus/hive-common/link'
import { env } from '../config/env.js'
import { prisma } from '../db/client.js'
import { authMiddleware } from '../middleware/auth.js'
import { requirePermission } from '../middleware/rbac.js'
import { requireRecentSession } from '../middleware/recent-session.js'
import { rateLimitMiddleware } from '../middleware/rate-limit.js'
import { browserIssuer } from '../services/browser-policies.js'
import { logAuditEvent } from '../services/audit-service.js'
import { ApiError } from '../types/index.js'
import { grantInstallationRole, resolveInstallationAccess } from '../services/installation-access.js'
import {
  AGENT_PRODUCTS, applyInstallationClientStatus, installationProductClientId,
  provisionInstallationProductClients, replaceInstallationProductSecret,
} from '../services/installation-clients.js'
import { issueInstallationRegistryToken } from '../services/installation-registry-token.js'
import {
  InstallationBrowserCallbackRequest, provisionInstallationBrowserClient, setInstallationBrowserCallback,
} from '../services/installation-browser.js'
import { applyOpsInstallationGrants } from '../services/installation-ops-grants.js'
import {
  approveInstallation, changeInstallationStatus, InstallationLinkError, issueInstallationJoinToken, joinInstallation,
  leaveInstallation, listInstallations, rotateInstallationKey, serializeInstallationLink, updateInstallationSecretHash,
  withSignedInstallationRequest, type InstallationLink,
} from '../services/installation-links.js'
import { installationBrowserClientId, policyRegistry } from '../services/policy-registry.js'
import { assertMayAssignRoles, assertMayManageUser, resolveActor } from '../services/privilege-guard.js'

export const installationsRouter = new Hono()

function endpoints() {
  const ca = env.IAM_LINK_CA_SHA256
  if (!ca || !env.IAM_PUBLIC_URL) throw new ApiError(503, 'LINK_UNCONFIGURED', 'Agent server linking is not configured')
  let issuer: string
  try { issuer = browserIssuer(env.JWT_ISSUER) } catch {
    throw new ApiError(503, 'LINK_UNCONFIGURED', 'The Ops HTTPS issuer is not configured')
  }
  const api = new URL(env.IAM_PUBLIC_URL)
  if (!isLinkOrigin(api.origin) || api.origin !== new URL(issuer).origin)
    throw new ApiError(503, 'LINK_UNCONFIGURED', 'The Ops API and issuer must share one HTTPS origin')
  return { opsOrigin: api.origin, opsCaSha256: ca, apiBase: api.href.replace(/\/+$/, ''), issuer }
}

function serverId(value: string | undefined): string {
  if (!isServerId(value)) throw new ApiError(400, 'INVALID_INSTALLATION', 'Invalid Agent server ID')
  return value
}

async function json<T>(c: Context, schema: z.ZodType<T>): Promise<T> {
  const result = schema.safeParse(await c.req.json().catch(() => null))
  if (!result.success) throw new ApiError(400, 'INVALID_LINK_REQUEST', 'Invalid installation request')
  return result.data
}

function linkDocument(link: InstallationLink): LinkDocument {
  const { apiBase, issuer, opsOrigin } = endpoints()
  const doc = validateLinkDocument({
    linkProtocol: link.linkProtocol, serverId: link.id, issuer,
    endpoints: {
      jwks: apiBase + '/oauth/jwks',
      token: apiBase + '/oauth/token',
      userinfo: apiBase + '/oauth/userinfo',
      registry_token: apiBase + '/installations/self/registry-token',
    },
    audiences: Object.fromEntries(link.products.map((product) => [product, formatLinkAudience(product, link.id)])),
    clientIds: {
      ...Object.fromEntries(link.products.map((product) => [product, installationProductClientId(link.id, product)])),
      browser: installationBrowserClientId(link.id),
      registry: `${link.id}_registry`,
    },
    registry: { recordId: link.id, url: `${opsOrigin}/api/registry/v1/agent-servers/${link.id}` },
  }, { strict: true })
  if (!doc.ok) throw new ApiError(500, 'INVALID_LINK_DOCUMENT', 'The stored installation link cannot be served')
  return doc.value
}

const operator: MiddlewareHandler = async (c, next) => {
  const principal = c.get('principal')
  if (principal.actorType !== 'USER' || principal.act || !principal.sessionId)
    throw new ApiError(403, 'INTERACTIVE_OPERATOR_REQUIRED', 'An interactive Ops operator is required')
  await next()
}
const admin = [authMiddleware, operator, requirePermission('iam:clients:write', 'iam:roles:write'), requireRecentSession] as const

async function auditOperator(c: Context, event: string, installationId?: string): Promise<void> {
  await logAuditEvent({
    eventType: `installation.${event}`, category: 'ADMIN', actorId: c.get('principal').sub,
    actorType: 'USER', action: event, outcome: 'SUCCESS', source: 'iam-api',
    ...(installationId ? { resourceId: installationId } : {}),
  })
}

installationsRouter.onError((error) => {
  if (error instanceof InstallationLinkError) throw new ApiError(error.status, error.code, error.message)
  throw error
})
installationsRouter.use('*', async (c, next) => {
  c.header('Cache-Control', 'no-store')
  await next()
})

installationsRouter.post('/join-tokens', ...admin, async c => {
  const binding = endpoints()
  const response = await issueInstallationJoinToken({ ...binding, issuedBy: c.get('principal').sub })
  await auditOperator(c, 'join_token_issued')
  return c.json(response, 201)
})

installationsRouter.post('/join', rateLimitMiddleware({ keyPrefix: 'rl:installation-join' }), async c => {
  const binding = endpoints()
  const request = validateLinkJoinRequest(await c.req.json().catch(() => null), { strict: true })
  if (!request.ok || !request.value.products.every(product => AGENT_PRODUCTS.has(product)))
    throw new ApiError(400, 'INVALID_LINK_JOIN', 'Expected a signed join request naming Agent server products')
  const link = await joinInstallation(request.value, binding)
  return c.json(serializeInstallationLink(link), 202)
})

installationsRouter.get('/', authMiddleware, async c => {
  const principal = c.get('principal')
  const operatorRead = principal.actorType === 'USER' && !principal.act && principal.permissions.includes('iam:clients:read')
  if (!operatorRead && !principal.permissions.includes('iam:installations:read'))
    throw new ApiError(403, 'FORBIDDEN', 'Installation directory permission required')
  const status = c.req.query('status')
  if (status !== undefined && !LINKED_INSTALLATION_STATUSES.some(value => value === status))
    throw new ApiError(400, 'INVALID_INSTALLATION_STATUS', 'Unknown installation status')
  const cursor = c.req.query('cursor')
  const result = await listInstallations({
    ...(status !== undefined ? { status: status as (typeof LINKED_INSTALLATION_STATUSES)[number] } : {}),
    ...(cursor !== undefined ? { after: serverId(cursor) } : {}),
    limit: 100,
  })
  const data: ReturnType<typeof serializeInstallationLink>[] = []
  let bytes = 0
  for (const link of result.data) {
    const entry = serializeInstallationLink(link)
    bytes += Buffer.byteLength(JSON.stringify(entry)) + 1
    if (bytes > 900_000) return c.json({ data, nextCursor: data.at(-1)!.id })
    data.push(entry)
  }
  return c.json({ data, nextCursor: result.nextCursor })
})

installationsRouter.post('/:id/approve', ...admin, async c => {
  const id = serverId(c.req.param('id'))
  const { keyFingerprint } = await json(c, z.strictObject({ keyFingerprint: z.string().max(64) }))
  const link = await approveInstallation(id, keyFingerprint, async (tx, approved) => {
    await provisionInstallationProductClients(tx, approved)
    await provisionInstallationBrowserClient(tx, approved)
    await applyOpsInstallationGrants(tx, approved)
  })
  await policyRegistry.refresh()
  await auditOperator(c, 'approved', id)
  return c.json(serializeInstallationLink(link))
})

installationsRouter.put('/:id/browser-callback', ...admin, async c => {
  const id = serverId(c.req.param('id'))
  const result = await setInstallationBrowserCallback(id, await json(c, InstallationBrowserCallbackRequest))
  await auditOperator(c, result.enabled ? 'browser_callback_enabled' : 'browser_callback_disabled', id)
  return c.json(result)
})

for (const action of ['suspend', 'resume', 'revoke'] as const) installationsRouter.post(`/:id/${action}`, ...admin, async c => {
  const id = serverId(c.req.param('id'))
  const link = await changeInstallationStatus(id, action, applyInstallationClientStatus)
  await policyRegistry.refresh()
  await auditOperator(c, action, id)
  return c.json(serializeInstallationLink(link))
})

const assignment = z.strictObject({
  userId: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/),
  roleId: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/),
})
// An Ops application can check the acting person's current assignment without directory authority.
installationsRouter.get('/:id/access', authMiddleware, operator, async c => {
  const id = serverId(c.req.param('id'))
  const grants = await resolveInstallationAccess(c.get('principal').sub, id)
  if (!grants) throw new ApiError(404, 'INSTALLATION_NOT_FOUND', 'Installation was not found')
  return c.json({ id, permissions: grants.permissions })
})

installationsRouter.get('/:id/roles', authMiddleware, operator, requirePermission('iam:roles:read'), async c => {
  const installationId = serverId(c.req.param('id'))
  const cursor = c.req.query('cursor')
  const [userId, roleId] = cursor?.split(':') ?? []
  if (cursor !== undefined && (!assignment.safeParse({ userId, roleId }).success || cursor !== `${userId}:${roleId}`))
    throw new ApiError(400, 'INVALID_LINK_REQUEST', 'Invalid role assignment cursor')
  const snapshot = await prisma.linkedInstallation.findUnique({
    where: { id: installationId },
    select: {
      accessMode: true,
      roleAssignments: {
        select: { userId: true, roleId: true }, take: 101, orderBy: [{ userId: 'asc' }, { roleId: 'asc' }],
        ...(userId && roleId ? { where: { OR: [{ userId: { gt: userId } }, { userId, roleId: { gt: roleId } }] } } : {}),
      },
    },
  })
  if (!snapshot) throw new ApiError(404, 'INSTALLATION_NOT_FOUND', 'Installation was not found')
  const assignments = snapshot.roleAssignments.slice(0, 100)
  const last = assignments.at(-1)
  return c.json({ accessMode: snapshot.accessMode, assignments, nextCursor: snapshot.roleAssignments.length > 100 && last ? `${last.userId}:${last.roleId}` : null })
})
installationsRouter.put('/:id/roles', ...admin, async c => {
  const id = serverId(c.req.param('id'))
  const { userId, roleId } = await json(c, assignment)
  const actor = await resolveActor(c)
  await assertMayManageUser(actor, userId, 'change access for this user')
  await assertMayAssignRoles(actor, [roleId], 'assign this installation role')
  await grantInstallationRole(id, userId, roleId, c.get('principal').sub)
  await auditOperator(c, 'role_granted', id)
  return c.body(null, 204)
})
installationsRouter.delete('/:id/roles/:userId/:roleId', ...admin, async c => {
  const installationId = serverId(c.req.param('id'))
  const validated = assignment.safeParse({ userId: c.req.param('userId'), roleId: c.req.param('roleId') })
  if (!validated.success) throw new ApiError(400, 'INVALID_LINK_REQUEST', 'Invalid role assignment')
  const { userId, roleId } = validated.data
  await assertMayManageUser(await resolveActor(c), userId, 'change access for this user')
  await prisma.installationRoleAssignment.deleteMany({ where: { installationId, userId, roleId } })
  await auditOperator(c, 'role_revoked', installationId)
  return c.body(null, 204)
})
installationsRouter.put('/:id/access-mode', ...admin, async c => {
  const id = serverId(c.req.param('id'))
  const { accessMode } = await json(c, z.strictObject({ accessMode: z.enum(['explicit', 'tenant-wide']) }))
  const updated = await prisma.linkedInstallation.updateMany({
    where: { id, status: { in: ['pending', 'active', 'suspended'] } },
    data: { accessMode },
  })
  if (updated.count !== 1) throw new ApiError(404, 'INSTALLATION_NOT_FOUND', 'Installation was not found')
  await auditOperator(c, 'access_mode_changed', id)
  return c.body(null, 204)
})

async function signedInput(c: Context, path: string, withBody = false) {
  if (new URL(c.req.url).search) throw new ApiError(400, 'INVALID_LINK_REQUEST', 'Signed installation routes accept no query')
  const { opsOrigin } = endpoints()
  return {
    headers: c.req.raw.headers, method: c.req.method, pathWithQuery: path, audience: opsOrigin,
    ...(withBody ? { body: new Uint8Array(await c.req.arrayBuffer()) } : {}),
  }
}

installationsRouter.get('/self', async c => {
  const input = await signedInput(c, '/installations/self')
  return withSignedInstallationRequest(input, async (_tx, link) => {
    if (link.status === 'pending')
      return c.json({ id: link.id, keyId: link.keyId, status: 'pending' as const }, 202)
    return c.json(linkDocument(link))
  }, { allowPending: true })
})

const signedBodyLimit = bodyLimit({ maxSize: 8192, onError: c => c.json({ error: 'PAYLOAD_TOO_LARGE' }, 413) })

installationsRouter.post('/self/registry-token', signedBodyLimit, async c => {
  const input = await signedInput(c, '/installations/self/registry-token', true)
  if (input.body?.byteLength) throw new ApiError(400, 'INVALID_LINK_REQUEST', 'Registry token requests have an empty body')
  const token = await withSignedInstallationRequest(input, async (_tx, link) => issueInstallationRegistryToken(link.id))
  return c.json(token)
})

function signedJson(body: Uint8Array | undefined): unknown {
  try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body)) as unknown } catch {
    throw new ApiError(400, 'INVALID_LINK_REQUEST', 'Invalid signed installation request body')
  }
}

installationsRouter.post('/self/rotate-key', signedBodyLimit, async c => {
  const input = await signedInput(c, '/installations/self/rotate-key', true)
  const rotated = await withSignedInstallationRequest(input, (tx, link) => rotateInstallationKey(tx, link, signedJson(input.body)))
  return c.json(serializeInstallationLink(rotated))
})

installationsRouter.post('/self/rotate-secret', signedBodyLimit, async c => {
  const input = await signedInput(c, '/installations/self/rotate-secret', true)
  const update = z.strictObject({ product: z.string().min(1).max(48), sha256: z.string().regex(/^[a-f0-9]{64}$/) }).safeParse(signedJson(input.body))
  if (!update.success) throw new ApiError(400, 'INVALID_LINK_REQUEST', 'Invalid secret rotation request')
  const { product, sha256 } = update.data
  await withSignedInstallationRequest(input, async (tx, link) => {
    await updateInstallationSecretHash(tx, link, product, sha256)
    await replaceInstallationProductSecret(tx, link, product, sha256)
  })
  return c.body(null, 204)
})

installationsRouter.post('/self/leave', signedBodyLimit, async c => {
  const input = await signedInput(c, '/installations/self/leave', true)
  if (input.body?.byteLength) throw new ApiError(400, 'INVALID_LINK_REQUEST', 'Leave requests have an empty body')
  // Only this endpoint accepts a left installation's last key. A fresh signed retry confirms a
  // previously completed leave after a lost reply without re-enabling any identity or resource.
  await withSignedInstallationRequest(input, (tx, link) => leaveInstallation(tx, link, applyInstallationClientStatus), { allowPending: true, allowLeft: true })
  await policyRegistry.refresh()
  return c.body(null, 204)
})
