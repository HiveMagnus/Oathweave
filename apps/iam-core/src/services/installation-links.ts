import {
  createLinkJoinToken,
  isLinkPublicKey,
  LINKED_INSTALLATION_STATUSES,
  LINK_MAX_SKEW_MS,
  linkJoinTokenSha256,
  linkKeyFingerprint,
  linkRequestBodySha256,
  parseLinkJoinToken,
  readLinkRequestHeaders,
  verifyLinkJoinRequest,
  verifyLinkProof,
  verifyLinkRequest,
  type LinkedInstallationStatus,
} from '@hivemagnus/hive-common/link'
import { z } from 'zod'
import { prisma } from '../db/client.js'
import type { Prisma } from '../db/generated/index.js'

const JOIN_TOKEN_TTL_MS = 60 * 60 * 1000
const MAX_NONCES_PER_KEY = 1024
const SHA256_HEX = /^[a-f0-9]{64}$/

const includeKey = {
  keys: {
    orderBy: [{ retiredAt: { sort: 'desc', nulls: 'first' } }, { createdAt: 'desc' }],
    take: 1,
  },
} satisfies Prisma.LinkedInstallationInclude
type StoredLink = Prisma.LinkedInstallationGetPayload<{ include: typeof includeKey }>

export type InstallationAccessMode = 'explicit' | 'tenant-wide'
export interface InstallationLink {
  id: string
  origin: string
  ca: string
  status: LinkedInstallationStatus
  accessMode: InstallationAccessMode
  products: string[]
  clientSecretHashes: Record<string, string>
  linkProtocol: number
  keyId: string
  publicKey: string
  createdAt: Date
  updatedAt: Date
}

export class InstallationLinkError extends Error {
  constructor(readonly code: string, readonly status: 400 | 401 | 404 | 409 | 429, message: string) {
    super(message)
    this.name = 'InstallationLinkError'
  }
}

/** Hooks write through this transaction client and must not perform external I/O. */
type LinkMutation = (tx: Prisma.TransactionClient, link: InstallationLink) => Promise<void>

function installationLink(row: StoredLink): InstallationLink {
  const key = row.keys[0]
  const status = LINKED_INSTALLATION_STATUSES.find((candidate) => candidate === row.status)
  if (!key || !status || (row.accessMode !== 'explicit' && row.accessMode !== 'tenant-wide'))
    throw new Error('Invalid stored installation link')
  return {
    id: row.id, origin: row.origin, ca: row.ca, status, accessMode: row.accessMode,
    products: JSON.parse(row.products) as string[],
    clientSecretHashes: JSON.parse(row.clientSecretHashes) as Record<string, string>,
    linkProtocol: row.linkProtocol, keyId: key.id, publicKey: key.publicKey,
    createdAt: row.createdAt, updatedAt: row.updatedAt,
  }
}

/** Public link metadata for authenticated operators and the Ops directory. */
export function serializeInstallationLink(link: InstallationLink) {
  return {
    id: link.id, origin: link.origin, kind: 'agents' as const, status: link.status,
    ca: link.ca, products: link.products, linkProtocol: link.linkProtocol,
    keyId: link.keyId, keyFingerprint: linkKeyFingerprint(link.keyId), registryRecordId: link.id,
    createdAt: link.createdAt.toISOString(), updatedAt: link.updatedAt.toISOString(),
  }
}

export async function findInstallation(id: string): Promise<InstallationLink | null> {
  const row = await prisma.linkedInstallation.findUnique({ where: { id }, include: includeKey })
  return row && installationLink(row)
}

export async function listInstallations(options: { status?: LinkedInstallationStatus; after?: string; limit?: number } = {}) {
  const limit = options.limit ?? 50
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100)
    throw new InstallationLinkError('invalid_page', 400, 'The installation page size must be between 1 and 100')
  const rows = await prisma.linkedInstallation.findMany({
    where: {
      ...(options.status === undefined ? {} : { status: options.status }),
      ...(options.after === undefined ? {} : { id: { gt: options.after } }),
    },
    include: includeKey, take: limit + 1, orderBy: { id: 'asc' },
  })
  const page = rows.slice(0, limit)
  return { data: page.map(installationLink), nextCursor: rows.length > limit ? page[limit - 1]!.id : null }
}

export async function issueInstallationJoinToken(input: { opsOrigin: string; opsCaSha256: string; issuedBy?: string }) {
  const token = createLinkJoinToken({ origin: input.opsOrigin, caSha256: input.opsCaSha256 })
  const now = new Date()
  const expiresAt = new Date(now.getTime() + JOIN_TOKEN_TTL_MS)
  await prisma.$transaction([
    prisma.installationJoinToken.deleteMany({ where: { expiresAt: { lte: now } } }),
    prisma.installationJoinToken.create({ data: {
      tokenSha256: linkJoinTokenSha256(token), opsOrigin: input.opsOrigin, opsCaSha256: input.opsCaSha256,
      issuedBy: input.issuedBy ?? null, createdAt: now, expiresAt,
    } }),
  ])
  return { token, expiresAt }
}

const invalidToken = () => new InstallationLinkError('invalid_join_token', 401, 'The installation join token is not valid')
const unauthorizedLink = () => new InstallationLinkError('invalid_installation_link', 401, 'The installation link could not be authenticated')
function uniqueConflict(error: unknown): boolean {
  return typeof error === 'object' && error !== null && 'code' in error && error.code === 'P2002'
}

async function claimNonce(tx: Prisma.TransactionClient, keyId: string, nonce: string, timestamp: string, now: Date) {
  // Keep the nonce through the last instant at which the proof still verifies.
  await tx.installationLinkNonce.deleteMany({ where: { keyId, expiresAt: { lt: now } } })
  if (await tx.installationLinkNonce.count({ where: { keyId } }) >= MAX_NONCES_PER_KEY)
    throw new InstallationLinkError('link_rate_limited', 429, 'The installation has too many recent signed requests')
  const inserted = await tx.$executeRaw`
    INSERT INTO "installation_link_nonces" ("keyId", "nonce", "expiresAt")
    VALUES (${keyId}, ${nonce}, ${new Date(Number(timestamp) + LINK_MAX_SKEW_MS)})
    ON CONFLICT ("keyId", "nonce") DO NOTHING
  `
  if (inserted !== 1) throw unauthorizedLink()
}

export async function joinInstallation(body: unknown, target: { opsOrigin: string; opsCaSha256: string }): Promise<InstallationLink> {
  const verified = verifyLinkJoinRequest(body)
  if (!verified.ok) {
    if (verified.reason === 'malformed')
      throw new InstallationLinkError('invalid_join_request', 400, 'The installation join request is invalid')
    throw unauthorizedLink()
  }
  const { request, keyId, tokenSha256 } = verified
  const token = parseLinkJoinToken(request.token)
  if (!token.ok || token.value.origin !== target.opsOrigin || token.value.caSha256 !== target.opsCaSha256) throw invalidToken()
  if (request.origin === target.opsOrigin)
    throw new InstallationLinkError('invalid_agent_origin', 400, 'An Agent server needs an origin separate from Ops')

  try {
    return await prisma.$transaction(async (tx) => {
      const now = new Date()
      if (Math.abs(now.getTime() - Number(request.proof.timestamp)) > LINK_MAX_SKEW_MS) throw unauthorizedLink()
      // Claim the token before any state is created. A failed insert rolls the claim back.
      const claimed = await tx.installationJoinToken.updateMany({
        where: {
          tokenSha256, opsOrigin: target.opsOrigin, opsCaSha256: target.opsCaSha256,
          consumedAt: null, expiresAt: { gt: now },
        },
        data: { consumedAt: now },
      })
      if (claimed.count !== 1) throw invalidToken()
      const row = await tx.linkedInstallation.create({
        data: {
          id: request.serverId, origin: request.origin, ca: request.ca, linkProtocol: request.linkProtocol,
          products: JSON.stringify(request.products), clientSecretHashes: JSON.stringify(request.clientSecretHashes),
          keys: { create: { id: keyId, publicKey: request.publicKey } },
        },
        include: includeKey,
      })
      await claimNonce(tx, keyId, request.proof.nonce, request.proof.timestamp, now)
      return installationLink(row)
    })
  } catch (error) {
    if (uniqueConflict(error))
      throw new InstallationLinkError('installation_conflict', 409, 'The installation ID, origin or key is already registered')
    throw error
  }
}

async function getInstallation(tx: Prisma.TransactionClient, id: string): Promise<InstallationLink> {
  const row = await tx.linkedInstallation.findUnique({ where: { id }, include: includeKey })
  if (!row) throw new InstallationLinkError('installation_not_found', 404, 'Installation not found')
  return installationLink(row)
}

const stateConflict = () => new InstallationLinkError('installation_state_conflict', 409, 'The installation is not in a state that allows this operation')

export async function approveInstallation(id: string, expectedKeyFingerprint: string, onApprove?: LinkMutation) {
  return prisma.$transaction(async (tx) => {
    const current = await getInstallation(tx, id)
    if (current.status !== 'pending') throw stateConflict()
    if (expectedKeyFingerprint !== linkKeyFingerprint(current.keyId) && expectedKeyFingerprint !== current.keyId)
      throw new InstallationLinkError('installation_fingerprint_mismatch', 409, 'The installation key does not match the approved fingerprint')
    const row = await tx.linkedInstallation.update({
      where: { id, status: 'pending' }, data: { status: 'active' }, include: includeKey,
    })
    const link = installationLink(row)
    await onApprove?.(tx, link)
    return link
  })
}

async function setInstallationStatus(tx: Prisma.TransactionClient, current: InstallationLink, status: LinkedInstallationStatus, onChange?: LinkMutation) {
  const terminal = status === 'revoked' || status === 'left'
  const row = await tx.linkedInstallation.update({
    where: { id: current.id, status: current.status },
    data: { status, ...(terminal ? { clientSecretHashes: '{}' } : {}) },
    include: includeKey,
  })
  if (terminal) {
    await tx.installationKey.updateMany({
      where: { installationId: current.id, retiredAt: null }, data: { retiredAt: new Date() },
    })
    if (status === 'revoked') await tx.installationLinkNonce.deleteMany({ where: { key: { installationId: current.id } } })
  }
  const link = installationLink(row)
  await onChange?.(tx, link)
  return link
}

export function changeInstallationStatus(id: string, action: 'suspend' | 'resume' | 'revoke', onChange?: LinkMutation) {
  return prisma.$transaction(async (tx) => {
    const current = await getInstallation(tx, id)
    if (action === 'suspend' && current.status === 'active') return setInstallationStatus(tx, current, 'suspended', onChange)
    if (action === 'resume' && current.status === 'suspended') return setInstallationStatus(tx, current, 'active', onChange)
    if (action === 'revoke' && (current.status === 'pending' || current.status === 'active' || current.status === 'suspended'))
      return setInstallationStatus(tx, current, 'revoked', onChange)
    throw stateConflict()
  })
}

interface SignedInstallationRequest {
  headers: Parameters<typeof readLinkRequestHeaders>[0]
  audience: string
  method: string
  pathWithQuery: string
  body?: string | Uint8Array
}

/** Verify a signed request and claim its nonce in the transaction used by the operation. */
export async function withSignedInstallationRequest<T>(
  input: SignedInstallationRequest,
  run: (tx: Prisma.TransactionClient, link: InstallationLink) => Promise<T>,
  options: { allowPending?: boolean; allowLeft?: boolean } = {},
): Promise<T> {
  const parsed = readLinkRequestHeaders(input.headers)
  if (!parsed.ok) throw unauthorizedLink()
  const headers = parsed.value
  return prisma.$transaction(async (tx) => {
    const row = await tx.linkedInstallation.findUnique({ where: { id: headers.serverId }, include: includeKey })
    const key = row?.keys[0]
    if (!row || !key) throw unauthorizedLink()
    const repeatLeave = options.allowLeft && row.status === 'left'
    if (!repeatLeave && (key.retiredAt !== null ||
      (row.status !== 'active' && !(options.allowPending && row.status === 'pending'))))
      throw unauthorizedLink()
    const now = new Date()
    const verified = verifyLinkRequest({ ...input, headers, publicKey: key.publicKey, expectedServerId: row.id, now: now.getTime() })
    if (!verified.ok) throw unauthorizedLink()
    await claimNonce(tx, headers.keyId, headers.nonce, headers.timestamp, now)
    return run(tx, installationLink(row))
  })
}

const keyRotation = z.strictObject({
  publicKey: z.string().refine(isLinkPublicKey),
  proof: z.strictObject({
    timestamp: z.string().min(13).max(14),
    nonce: z.string().min(16).max(64),
    signature: z.string().length(86),
  }),
})

/** The request is signed by the old key. The new key supplies a proof over its proposed binding. */
export async function rotateInstallationKey(tx: Prisma.TransactionClient, link: InstallationLink, input: unknown) {
  if (link.status !== 'active') throw stateConflict()
  const parsed = keyRotation.safeParse(input)
  if (!parsed.success)
    throw new InstallationLinkError('invalid_key_rotation', 400, 'The installation key rotation request is invalid')
  const body = parsed.data
  const now = new Date()
  const proof = verifyLinkProof({
    purpose: 'rotate', publicKey: body.publicKey, origin: link.origin, serverId: link.id,
    requestSha256: linkRequestBodySha256({ publicKey: body.publicKey }),
    timestamp: body.proof.timestamp, nonce: body.proof.nonce, signature: body.proof.signature,
  }, { now: now.getTime() })
  if (!proof.ok) throw unauthorizedLink()
  try {
    await tx.installationKey.update({ where: { id: link.keyId, retiredAt: null }, data: { retiredAt: now } })
    await tx.installationKey.create({ data: { id: proof.keyId, installationId: link.id, publicKey: body.publicKey } })
    await claimNonce(tx, proof.keyId, body.proof.nonce, body.proof.timestamp, now)
    const row = await tx.linkedInstallation.update({ where: { id: link.id, status: 'active' }, data: { updatedAt: now }, include: includeKey })
    return installationLink(row)
  } catch (error) {
    if (uniqueConflict(error)) throw new InstallationLinkError('installation_key_conflict', 409, 'The installation key is already registered')
    throw error
  }
}

export async function updateInstallationSecretHash(tx: Prisma.TransactionClient, link: InstallationLink, product: string, hash: string) {
  if (link.status !== 'active') throw stateConflict()
  if (!link.products.includes(product))
    throw new InstallationLinkError('installation_product_not_found', 404, 'Product not registered on this installation')
  if (!SHA256_HEX.test(hash))
    throw new InstallationLinkError('invalid_client_secret_hash', 400, 'A client secret hash must be a lowercase SHA-256 digest')
  const row = await tx.linkedInstallation.update({
    where: { id: link.id, status: 'active' },
    data: { clientSecretHashes: JSON.stringify({ ...link.clientSecretHashes, [product]: hash }) },
    include: includeKey,
  })
  return installationLink(row)
}

export async function leaveInstallation(tx: Prisma.TransactionClient, link: InstallationLink, onLeave?: LinkMutation) {
  if (link.status === 'left') return link
  if (link.status !== 'active' && link.status !== 'pending') throw stateConflict()
  return setInstallationStatus(tx, link, 'left', onLeave)
}
