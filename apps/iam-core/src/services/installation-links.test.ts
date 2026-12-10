import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createLinkJoinRequest,
  generateLinkKey,
  linkJoinTokenSha256,
  linkKeyFingerprint,
  linkRequestBodySha256,
  signLinkProof,
  signLinkRequest,
} from '@hivemagnus/hive-common/link'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { applyMigrations } from '../cli/migrate.js'
import { MIGRATIONS_DIR } from '../cli/paths.js'

const directory = mkdtempSync(join(tmpdir(), 'oathweave-installation-links-'))
const dbPath = join(directory, 'fixture.db')
vi.stubEnv('DATABASE_URL', `file:${dbPath}`)

const { prisma } = await import('../db/client.js')
const {
  approveInstallation, changeInstallationStatus, findInstallation, issueInstallationJoinToken, joinInstallation, leaveInstallation,
  listInstallations, rotateInstallationKey, serializeInstallationLink, updateInstallationSecretHash, withSignedInstallationRequest,
} = await import('./installation-links.js')

const target = { opsOrigin: 'https://ops.example.com', opsCaSha256: 'a'.repeat(64) }
const hash = '1'.repeat(64)
let ca: string

beforeAll(async () => {
  await applyMigrations(dbPath, MIGRATIONS_DIR)
  execFileSync('openssl', ['req', '-x509', '-nodes', '-newkey', 'ed25519', '-days', '1',
    '-subj', '/CN=fixture.example.com', '-keyout', join(directory, 'key.pem'), '-out', join(directory, 'ca.pem')], { stdio: 'ignore' })
  ca = readFileSync(join(directory, 'ca.pem'), 'utf8')
})

afterAll(async () => {
  await prisma.$disconnect()
  vi.unstubAllEnvs()
  rmSync(directory, { recursive: true, force: true })
})

function request(token: string, id: string, key = generateLinkKey(), origin = `https://${id}.example.com`) {
  return {
    key,
    body: createLinkJoinRequest(key.privateKey, {
      token, origin, serverId: id, ca, products: ['hivemem'], clientSecretHashes: { hivemem: hash },
    }),
  }
}

async function pending(id: string) {
  const { token } = await issueInstallationJoinToken({ ...target, issuedBy: 'operator' })
  const fixture = request(token, id)
  return { ...fixture, link: await joinInstallation(fixture.body, target) }
}

function selfRequest(serverId: string, key: ReturnType<typeof generateLinkKey>) {
  const input = { method: 'GET', pathWithQuery: '/installations/self', audience: target.opsOrigin, serverId }
  return { ...input, headers: signLinkRequest(key.privateKey, input) }
}

describe('installation link persistence', () => {
  it('stores only the hash of a bounded token and creates exactly one pending link under concurrent consumption', async () => {
    const start = Date.now()
    const { token, expiresAt } = await issueInstallationJoinToken({ ...target, issuedBy: 'operator' })
    expect(expiresAt.getTime()).toBeGreaterThanOrEqual(start + 3600000)
    expect(expiresAt.getTime()).toBeLessThanOrEqual(Date.now() + 3600000)
    const first = request(token, 'race-one')
    const second = request(token, 'race-two')
    const results = await Promise.allSettled([joinInstallation(first.body, target), joinInstallation(second.body, target)])
    expect(results.map(result => result.status).sort()).toEqual(['fulfilled', 'rejected'])
    const linked = results.find(result => result.status === 'fulfilled')!
    const failed = results.find(result => result.status === 'rejected')!
    expect(failed.reason).toMatchObject({ status: 401, code: 'invalid_join_token' })
    expect(linked.value).toMatchObject({ status: 'pending', accessMode: 'explicit' })
    const stored = await prisma.installationJoinToken.findUniqueOrThrow({ where: { tokenSha256: linkJoinTokenSha256(token) } })
    expect(stored.consumedAt).toBeInstanceOf(Date)
    expect(JSON.stringify(stored)).not.toContain(token)
  })

  it('binds the token to Ops, verifies proof integrity and rejects an expired token', async () => {
    const { token } = await issueInstallationJoinToken(target)
    const fixture = request(token, 'bound-one')
    await expect(joinInstallation(fixture.body, { ...target, opsOrigin: 'https://other-ops.example.com' }))
      .rejects.toMatchObject({ code: 'invalid_join_token' })
    await expect(joinInstallation(fixture.body, { ...target, opsCaSha256: 'b'.repeat(64) }))
      .rejects.toMatchObject({ code: 'invalid_join_token' })
    await expect(joinInstallation({ ...fixture.body, origin: 'https://other.example.com' }, target))
      .rejects.toMatchObject({ code: 'invalid_installation_link' })
    expect(await findInstallation('bound-one')).toBeNull()
    await prisma.installationJoinToken.update({
      where: { tokenSha256: linkJoinTokenSha256(token) }, data: { expiresAt: new Date(Date.now() - 1) },
    })
    await expect(joinInstallation(fixture.body, target)).rejects.toMatchObject({ code: 'invalid_join_token' })
    expect(await findInstallation('bound-one')).toBeNull()
  })

  it('compares the fingerprint and rolls back approval when a provisioning hook fails', async () => {
    const { link } = await pending('approve-one')
    expect(serializeInstallationLink(link)).not.toHaveProperty('clientSecretHashes')
    expect(serializeInstallationLink(link)).not.toHaveProperty('publicKey')
    await expect(approveInstallation(link.id, '0000:0000:0000:0000')).rejects.toMatchObject({ code: 'installation_fingerprint_mismatch' })
    const wanted = linkKeyFingerprint(link.keyId)
    await expect(approveInstallation(link.id, wanted, async () => { throw new Error('fixture provisioning failed') }))
      .rejects.toThrow('fixture provisioning failed')
    expect(await findInstallation(link.id)).toMatchObject({ status: 'pending' })
    await expect(approveInstallation(link.id, wanted, async (tx, approved) => {
      const row = await tx.linkedInstallation.findUniqueOrThrow({ where: { id: approved.id } })
      expect(row.status).toBe('active')
    })).resolves.toMatchObject({ status: 'active' })
  })

  it('checks the registered key and claims an authenticated nonce exactly once', async () => {
    const { link, key } = await pending('signed-one')
    const signed = selfRequest(link.id, key)
    const serve = vi.fn(async () => 'fixture document')
    await expect(withSignedInstallationRequest(signed, serve)).rejects.toMatchObject({ status: 401 })
    await expect(withSignedInstallationRequest(signed, serve, { allowPending: true })).resolves.toBe('fixture document')
    await prisma.$disconnect()
    await expect(withSignedInstallationRequest(signed, serve, { allowPending: true })).rejects.toMatchObject({ status: 401 })
    await expect(withSignedInstallationRequest(selfRequest(link.id, generateLinkKey()), serve, { allowPending: true }))
      .rejects.toMatchObject({ status: 401 })
    expect(serve).toHaveBeenCalledTimes(1)
  })

  it('retires a rotated key and denies signed reads while suspended', async () => {
    const { link, key } = await pending('rotate-one')
    await approveInstallation(link.id, link.keyId)
    const replacement = generateLinkKey()
    const proof = signLinkProof(replacement.privateKey, {
      purpose: 'rotate', serverId: link.id, origin: link.origin,
      requestSha256: linkRequestBodySha256({ publicKey: replacement.publicKey }),
    })
    const rotation = { publicKey: replacement.publicKey, proof }
    const input = {
      method: 'POST', pathWithQuery: '/installations/self/key', audience: target.opsOrigin, serverId: link.id, body: JSON.stringify(rotation),
    }
    await expect(withSignedInstallationRequest({ ...input, headers: signLinkRequest(key.privateKey, input) },
      (tx, current) => rotateInstallationKey(tx, current, rotation))).resolves.toMatchObject({ keyId: replacement.keyId })
    await expect(withSignedInstallationRequest(selfRequest(link.id, key), async () => true)).rejects.toMatchObject({ status: 401 })
    await expect(withSignedInstallationRequest(selfRequest(link.id, replacement), (tx, current) =>
      updateInstallationSecretHash(tx, current, 'hivemem', '2'.repeat(64)))).resolves.toMatchObject({
      clientSecretHashes: { hivemem: '2'.repeat(64) },
    })
    await changeInstallationStatus(link.id, 'suspend')
    await expect(withSignedInstallationRequest(selfRequest(link.id, replacement), async () => true)).rejects.toMatchObject({ status: 401 })
    await changeInstallationStatus(link.id, 'resume')
    await expect(withSignedInstallationRequest(selfRequest(link.id, replacement), async () => true)).resolves.toBe(true)
  })

  it('reserves retired IDs and keys while allowing a new ID and key at a retired origin', async () => {
    const { link, key } = await pending('retire-one')
    await approveInstallation(link.id, link.keyId)
    await expect(withSignedInstallationRequest(selfRequest(link.id, key), (tx, current) =>
      leaveInstallation(tx, current))).resolves.toMatchObject({ status: 'left', clientSecretHashes: {} })

    const { token } = await issueInstallationJoinToken(target)
    const oldId = request(token, link.id, generateLinkKey(), 'https://other.example.com')
    await expect(joinInstallation(oldId.body, target)).rejects.toMatchObject({ status: 409, code: 'installation_conflict' })
    const oldKey = request(token, 'retire-two', key, link.origin)
    await expect(joinInstallation(oldKey.body, target)).rejects.toMatchObject({ status: 409, code: 'installation_conflict' })
    const replacement = request(token, 'retire-two', generateLinkKey(), link.origin)
    await expect(joinInstallation(replacement.body, target)).resolves.toMatchObject({ id: 'retire-two', status: 'pending' })
    expect((await listInstallations({ status: 'left' })).data.map(item => item.id)).toEqual([link.id])
  })
})
