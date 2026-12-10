import { Hono } from 'hono'
import argon2 from 'argon2'
import { randomBytes } from 'node:crypto'
import { prisma } from '../db/client.js'
import { authMiddleware } from '../middleware/auth.js'
import { requirePermission } from '../middleware/rbac.js'
import { logAuditEvent } from '../services/audit-service.js'
import { getClientIp } from '../utils/ip.js'
import { parseBody } from '../utils/validate.js'
import { CreateClientSchema, RotateClientSecretSchema, UpdateClientSchema } from '../schemas/clients.js'
import { ApiError } from '../types/index.js'
import { assertMayManageClient, resolveActor } from '../services/privilege-guard.js'
import { parseJsonFields, parseJsonFieldsArray } from '../utils/serialize.js'
import { policyRegistry } from '../services/policy-registry.js'

/** 256 bits from the CSPRNG, base64url: what a generated client secret is. */
function generateClientSecret(): string {
  return randomBytes(32).toString('base64url')
}

const ARGON2_OPTIONS: argon2.Options = {
  type: argon2.argon2id,
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 4,
}

export const clientsRouter = new Hono()

clientsRouter.use('*', authMiddleware)

function requireStandaloneClient(client: { installationId: string | null }): void {
  if (client.installationId)
    throw new ApiError(409, 'LINK_MANAGED_CLIENT', 'Manage this client through its Agent server link')
}

clientsRouter.get('/', requirePermission('iam:clients:read'), async (c) => {
  const clients = await prisma.client.findMany({
    select: { id: true, name: true, description: true, active: true, clientType: true, allowedIps: true, redirectUris: true, grantTypes: true, firstParty: true, createdAt: true, updatedAt: true },
    orderBy: { name: 'asc' },
  })
  return c.json({ clients: parseJsonFieldsArray(clients, 'allowedIps', 'redirectUris', 'grantTypes') })
})

clientsRouter.post('/', requirePermission('iam:clients:write'), async (c) => {
  const principal = c.get('principal')
  const body = await parseBody(c, CreateClientSchema)
  // Same standing as changing one: a new sign-in client controls other people's sign-ins.
  assertMayManageClient(await resolveActor(c), { name: body.name, grantTypes: body.grantTypes }, 'create this client')

  const existing = await prisma.client.findUnique({ where: { name: body.name } })
  if (existing) throw new ApiError(409, 'CONFLICT', 'Client name already exists')

  // Suite public-client policy keys are stable OAuth identifiers. Allocate that
  // identifier on creation; existing/native client identities are never renamed.
  const browserId = body.clientType === 'public' && policyRegistry.isBrowserClient(body.name) ? body.name : undefined
  if (browserId && await prisma.client.findUnique({ where: { id: browserId } })) {
    throw new ApiError(409, 'CONFLICT', 'Client identifier already exists')
  }
  // A confidential client gets a server-generated secret unless the caller still sends one.
  const generated = body.clientType === 'confidential' && body.secret === undefined ? generateClientSecret() : undefined
  const secret = body.secret ?? generated
  const secretHash = secret ? await argon2.hash(secret, ARGON2_OPTIONS) : null
  const client = await prisma.client.create({
    data: {
      ...(browserId ? { id: browserId } : {}),
      name: body.name,
      description: body.description ?? null,
      secretHash,
      clientType: body.clientType,
      allowedIps: JSON.stringify(body.allowedIps),
      redirectUris: JSON.stringify(body.redirectUris),
      grantTypes: JSON.stringify(body.grantTypes),
      firstParty: body.firstParty,
    },
    select: { id: true, name: true, description: true, active: true, clientType: true, redirectUris: true, grantTypes: true, firstParty: true, createdAt: true },
  })

  await logAuditEvent({
    eventType: 'client.created',
    category: 'ADMIN',
    actorId: principal.sub,
    actorType: principal.actorType,
    actorEmail: principal.email,
    ipAddress: getClientIp(c),
    resourceType: 'client',
    resourceId: client.id,
    action: 'create',
    detail: { secretSource: generated ? 'generated' : body.secret ? 'caller' : 'none' },
    source: 'iam-api',
  })

  if (generated) {
    c.header('Cache-Control', 'no-store')
    return c.json({ client, clientSecret: generated }, 201)
  }
  return c.json({ client }, 201)
})

clientsRouter.patch('/:id', requirePermission('iam:clients:write'), async (c) => {
  const principal = c.get('principal')
  const clientId = c.req.param('id')
  const body = await parseBody(c, UpdateClientSchema)
  const current = await prisma.client.findUnique({ where: { id: clientId }, select: { name: true, grantTypes: true, installationId: true } })
  if (!current) throw new ApiError(404, 'NOT_FOUND', 'Client not found')
  requireStandaloneClient(current)
  const actor = await resolveActor(c)
  assertMayManageClient(actor, { ...current, id: clientId }, 'change this client')
  if (body.grantTypes !== undefined) assertMayManageClient(actor, { id: clientId, name: current.name, grantTypes: body.grantTypes }, 'give this client these grant types')

  const data: Record<string, unknown> = {}
  if (body.description !== undefined) data['description'] = body.description
  if (body.active !== undefined) data['active'] = body.active
  if (body.allowedIps !== undefined) data['allowedIps'] = JSON.stringify(body.allowedIps)
  if (body.redirectUris !== undefined) data['redirectUris'] = JSON.stringify(body.redirectUris)
  if (body.grantTypes !== undefined) data['grantTypes'] = JSON.stringify(body.grantTypes)
  if (body.firstParty !== undefined) data['firstParty'] = body.firstParty

  const client = await prisma.client.update({
    where: { id: clientId, installationId: null },
    data,
    select: { id: true, name: true, description: true, active: true, clientType: true, allowedIps: true, redirectUris: true, grantTypes: true, firstParty: true, updatedAt: true },
  })

  await logAuditEvent({
    eventType: 'client.updated',
    category: 'ADMIN',
    actorId: principal.sub,
    actorType: principal.actorType,
    actorEmail: principal.email,
    ipAddress: getClientIp(c),
    resourceType: 'client',
    resourceId: clientId,
    action: 'update',
    source: 'iam-api',
  })

  return c.json({ client: parseJsonFields(client, 'allowedIps', 'redirectUris', 'grantTypes') })
})

clientsRouter.post('/:id/rotate-secret', requirePermission('iam:clients:write'), async (c) => {
  const principal = c.get('principal')
  const clientId = c.req.param('id')
  // An empty body asks for a generated secret.
  const body = (await c.req.raw.clone().text()).trim() === '' ? {} : await parseBody(c, RotateClientSecretSchema)
  const existing = await prisma.client.findUnique({ where: { id: clientId } })

  if (!existing) throw new ApiError(404, 'NOT_FOUND', 'Client not found')
  requireStandaloneClient(existing)
  assertMayManageClient(await resolveActor(c), existing, 'rotate this client\'s secret')
  if (existing.clientType !== 'confidential') {
    throw new ApiError(409, 'CONFLICT', 'Public clients do not have client secrets')
  }

  const generated = body.secret === undefined ? generateClientSecret() : undefined
  const secretHash = await argon2.hash(body.secret ?? generated!, ARGON2_OPTIONS)
  await prisma.client.update({
    where: { id: clientId, installationId: null },
    data: { secretHash },
  })

  await logAuditEvent({
    eventType: 'client.secret_rotated',
    category: 'ADMIN',
    actorId: principal.sub,
    actorType: principal.actorType,
    actorEmail: principal.email,
    ipAddress: getClientIp(c),
    resourceType: 'client',
    resourceId: clientId,
    action: 'rotate-secret',
    detail: { name: existing.name, secretSource: generated ? 'generated' : 'caller' },
    source: 'iam-api',
  })

  if (generated) {
    c.header('Cache-Control', 'no-store')
    return c.json({ success: true, clientSecret: generated })
  }
  return c.json({ success: true })
})

clientsRouter.delete('/:id', requirePermission('iam:clients:write'), async (c) => {
  const principal = c.get('principal')
  const clientId = c.req.param('id')

  const existing = await prisma.client.findUnique({ where: { id: clientId } })
  if (!existing) throw new ApiError(404, 'NOT_FOUND', 'Client not found')
  requireStandaloneClient(existing)
  assertMayManageClient(await resolveActor(c), existing, 'delete this client')

  await logAuditEvent({
    eventType: 'client.deleted',
    category: 'ADMIN',
    actorId: principal.sub,
    actorType: principal.actorType,
    actorEmail: principal.email,
    ipAddress: getClientIp(c),
    resourceType: 'client',
    resourceId: clientId,
    action: 'delete',
    detail: { name: existing.name },
    source: 'iam-api',
  })

  await prisma.client.delete({ where: { id: clientId, installationId: null } })

  return c.json({ success: true })
})
