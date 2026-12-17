import { createHash } from 'node:crypto';
import argon2 from 'argon2'
import { nanoid } from 'nanoid'
import { prisma } from '../db/client.js'
import { ApiError } from '../types/index.js'

const ARGON2_OPTIONS: argon2.Options = {
  type: argon2.argon2id,
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 4,
}

function generateApiKey(): { raw: string; prefix: string } {
  const prefix = nanoid(8)
  const secret = nanoid(32)
  return { raw: `sa_${prefix}.${secret}`, prefix }
}

export async function createServiceAccount(
  name: string,
  clientId: string,
  roleIds: string[],
  opts: {
    operationId?: string | undefined
    description?: string | undefined
    expiresAt?: Date | undefined
    allowedIps?: string[] | undefined
    createdBy?: string | undefined
  },
): Promise<{ id: string; apiKey: string }> {
  const provisionId = opts.operationId ? createHash('sha256').update((opts.createdBy ?? '') + ':' + opts.operationId).digest('hex') : undefined;
  const provisionDigest = provisionId ? createHash('sha256').update(JSON.stringify([name, clientId, roleIds, opts.description, opts.expiresAt, opts.allowedIps])).digest('hex') : undefined;
  if (provisionId) {
    const existing = await prisma.serviceAccount.findUnique({ where: { provisionId } });
    if (existing) {
      if (existing.provisionDigest !== provisionDigest) throw new ApiError(409, 'CONFLICT', 'Enrollment payload changed');
      return { id: existing.id, apiKey: '' };
    }
  }
  // Validate client exists
  const client = await prisma.client.findUnique({ where: { id: clientId } })
  if (!client) throw new ApiError(400, 'VALIDATION_ERROR', `Client not found: ${clientId}`)

  // Validate all roles exist
  if (roleIds.length > 0) {
    const existingRoles = await prisma.role.findMany({ where: { id: { in: roleIds } }, select: { id: true } })
    const found = new Set(existingRoles.map((r) => r.id))
    const missing = roleIds.filter((id) => !found.has(id))
    if (missing.length > 0) throw new ApiError(400, 'VALIDATION_ERROR', `Roles not found: ${missing.join(', ')}`)
  }

  const { raw, prefix } = generateApiKey()
  const apiKeyHash = await argon2.hash(raw, ARGON2_OPTIONS)

  const sa = await prisma.serviceAccount.create({
    data: {
      name,
      provisionId: provisionId ?? null,
      provisionDigest: provisionDigest ?? null,
      description: opts.description ?? null,
      clientId,
      apiKeyHash,
      apiKeyPrefix: prefix,
      expiresAt: opts.expiresAt ?? null,
      allowedIps: JSON.stringify(opts.allowedIps ?? []),
      createdBy: opts.createdBy ?? null,
      roles: {
        create: roleIds.map((roleId) => ({ roleId })),
      },
    },
  })

  return { id: sa.id, apiKey: raw }
}

export async function rotateApiKey(saId: string): Promise<string> {
  const { raw, prefix } = generateApiKey()
  const apiKeyHash = await argon2.hash(raw, ARGON2_OPTIONS)

  await prisma.serviceAccount.update({
    where: { id: saId },
    data: { apiKeyHash, apiKeyPrefix: prefix, updatedAt: new Date() },
  })

  return raw
}
