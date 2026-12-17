/**
 * Non-linked (static installation) enrollment issues only the product credentials: an Emberpath
 * model key and a HiveMem token. It no longer mints an IAM service-account API key, which no
 * Oathweave route accepts. A service identity recorded by an earlier enrollment is left as it is
 * on rotation and is still contained by Disable.
 */
import { once } from 'node:events'
import { execFileSync } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { createServer } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import Database from '../db/sqlite.js'
import { EnrollmentRequestSchema } from '../schemas/enrollments.js'
import { enrollmentCipher } from './enrollment-cipher.js'
import { EnrollmentStore } from './enrollment-store.js'

const mocks = vi.hoisted(() => ({ delegation: vi.fn() }))
vi.mock('../db/client.js', () => ({ prisma: {} }))
vi.mock('../config/env.js', () => ({ env: { DATABASE_URL: 'file:/opt/identity/state.sqlite', COOKIE_SECRET: 'f'.repeat(64) } }))
vi.mock('./installation-access.js', () => ({ resolveInstallationAccess: vi.fn() }))
vi.mock('./installation-links.js', () => ({ findInstallation: vi.fn(), listInstallations: vi.fn() }))
vi.mock('./enrollment-delegation.js', () => ({ enrollmentDelegation: mocks.delegation }))

const { runEnrollment } = await import('./enrollment-runtime.js')
type Settings = Parameters<typeof runEnrollment>[1]
const principal = {
  sub: 'fixture-operator', actorType: 'USER' as const, sessionId: 'fixture-session', clientId: 'hivexui-oathweave',
  roles: [], permissions: ['iam:sa:write'], email: undefined, username: undefined,
}
const policy = EnrollmentRequestSchema.parse({ agentId: 'fixture-agent', displayName: 'Fixture', iamClientId: 'fixture-client', scopes: ['memories:read'], expiresHours: 1 })

const scratch = mkdtempSync(join(tmpdir(), 'oathweave-legacy-enrollment-'))
let server: ReturnType<typeof createServer>
let settings: Settings
let database: Database
let store: EnrollmentStore

beforeAll(async () => {
  const certPath = join(scratch, 'certificate.pem'), keyPath = join(scratch, 'key.pem')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ed25519', '-nodes', '-days', '1',
    '-keyout', keyPath, '-out', certPath, '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:TRUE'], { stdio: 'ignore' })
  const ca = readFileSync(certPath, 'utf8')
  // Product fixtures: a new credential for every operation, bound to the resource they were asked for.
  server = createServer({ cert: ca, key: readFileSync(keyPath) }, async (req, res) => {
    const path = req.url ?? ''
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const body = JSON.parse(raw) as Record<string, unknown>
    const operationId = path.slice(path.lastIndexOf('/') + 1)
    res.setHeader('Content-Type', 'application/json')
    const issue = body.action !== 'disable'
    res.end(JSON.stringify(path.startsWith('/api/client-keys/operations/')
      ? { ok: true, operationId, resourceId: body.resourceId ?? 'actor-key-' + String(body.actorId), ...(issue ? { apiKey: 'sk-' + randomBytes(24).toString('hex') } : {}) }
      : { ok: true, operation_id: operationId, agent_id: body.agent_id, ...(issue ? { token: 'fixture.' + randomBytes(24).toString('hex') + '.signature' } : {}) }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('Expected a loopback port')
  const origin = `https://127.0.0.1:${address.port}`
  settings = { installationId: 'fixture-installation', products: { emberpath: { url: origin + '/api', ca }, hivemem: { url: origin + '/v1', ca } } }
  mocks.delegation.mockImplementation(async (_principal: unknown, product: string) => `${product}-delegation`)
})

afterAll(async () => {
  database?.close()
  if (server) await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
  rmSync(scratch, { recursive: true, force: true })
})

beforeEach(() => {
  database?.close()
  database = new Database(':memory:')
  for (const name of readdirSync(new URL('../../prisma/migrations/', import.meta.url)).filter(name => /^\d/.test(name)).sort())
    database.exec(readFileSync(new URL(`../../prisma/migrations/${name}/migration.sql`, import.meta.url), 'utf8'))
  database.prepare('INSERT INTO clients (id,name,updatedAt) VALUES (?,?,?)').run('fixture-client', 'Fixture Client', Date.now())
  store = new EnrollmentStore(database, enrollmentCipher('f'.repeat(64)), 'fixture-installation')
})

const serviceAccounts = () => database.prepare('SELECT id,apiKeyHash,apiKeyPrefix,active FROM service_accounts').all()

describe('non-linked enrollment', () => {
  it('issues only the model key and memory token on enrollment and rotation', async () => {
    const enrolled = await runEnrollment(store, settings, principal, policy.agentId, 'enroll', policy)
    expect(enrolled.ok).toBe(true)
    expect(Object.keys(enrolled.secrets).sort()).toEqual(['memoryToken', 'routerApiKey'])
    expect(enrolled.identifiers).toEqual({ iamServiceAccountId: null, routerClientKeyId: 'actor-key-fixture-agent', memoryAgentId: 'fixture-agent' })
    expect(enrolled.steps.map(step => step.service)).toEqual(['emberpath', 'hivemem'])
    expect(serviceAccounts()).toEqual([])

    const rotated = await runEnrollment(store, settings, principal, policy.agentId, 'rotate', undefined, randomUUID())
    expect(rotated.ok).toBe(true)
    expect(Object.keys(rotated.secrets).sort()).toEqual(['memoryToken', 'routerApiKey'])
    expect(rotated.secrets.routerApiKey).not.toBe(enrolled.secrets.routerApiKey)
    expect(rotated.secrets.memoryToken).not.toBe(enrolled.secrets.memoryToken)
    expect(rotated.identifiers).toEqual(enrolled.identifiers)
    expect(serviceAccounts()).toEqual([])
    expect(JSON.stringify(database.prepare('SELECT * FROM ActorLifecycleOperation').all())).not.toContain('sa_')

    const disabled = await runEnrollment(store, settings, principal, policy.agentId, 'disable', undefined, randomUUID())
    expect(disabled.ok).toBe(true)
    expect(store.get(policy.agentId).status).toBe('contained')
  })

  it('leaves an earlier enrollment\'s IAM service identity alone on rotation and contains it on Disable', async () => {
    // An enrollment made before this change: its service identity and stored key hash exist.
    const run = store.begin(principal.sub, policy.agentId, 'enroll', policy)
    const stamp = new Date().toISOString().replace('Z', '+00:00')
    database.prepare('INSERT INTO service_accounts (id,name,description,clientId,apiKeyHash,apiKeyPrefix,active,allowedIps,createdAt,updatedAt) VALUES (?,?,?,?,?,?,1,?,?,?)')
      .run('legacy-identity', 'actor:fixture-installation:fixture-agent', '', 'fixture-client', 'legacy-argon-hash', 'legacypre', '[]', stamp, stamp)
    store.complete(run.lease!, run.operation.id, 'iam', 'legacy-identity')
    store.complete(run.lease!, run.operation.id, 'emberpath', 'actor-key-fixture-agent', 'sk-' + 'a'.repeat(48))
    store.complete(run.lease!, run.operation.id, 'hivemem', 'fixture-agent', 'fixture.' + 'b'.repeat(48) + '.signature')
    store.finish(run.lease!, run.operation.id)
    store.release(run.lease!)

    const rotated = await runEnrollment(store, settings, principal, policy.agentId, 'rotate', undefined, randomUUID())
    expect(rotated.ok).toBe(true)
    expect(Object.keys(rotated.secrets).sort()).toEqual(['memoryToken', 'routerApiKey'])
    expect(rotated.identifiers.iamServiceAccountId).toBe('legacy-identity')
    expect(serviceAccounts()).toEqual([{ id: 'legacy-identity', apiKeyHash: 'legacy-argon-hash', apiKeyPrefix: 'legacypre', active: 1 }])

    const disabled = await runEnrollment(store, settings, principal, policy.agentId, 'disable', undefined, randomUUID())
    expect(disabled.ok).toBe(true)
    expect(disabled.steps.find(step => step.service === 'iam')).toMatchObject({ ok: true })
    expect(serviceAccounts()).toEqual([{ id: 'legacy-identity', apiKeyHash: 'legacy-argon-hash', apiKeyPrefix: 'legacypre', active: 0 }])
    expect(store.get(policy.agentId)).toMatchObject({ status: 'contained', iamId: 'legacy-identity' })
  })
})
