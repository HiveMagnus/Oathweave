import { once } from 'node:events'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { createServer } from 'node:https'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, expect, it, vi } from 'vitest'
import Database from '../db/sqlite.js'
import { EnrollmentRequestSchema } from '../schemas/enrollments.js'
import { enrollmentCipher } from './enrollment-cipher.js'
import { EnrollmentStore } from './enrollment-store.js'

const mocks = vi.hoisted(() => ({ access: vi.fn(), delegation: vi.fn(), findInstallation: vi.fn(), listInstallations: vi.fn() }))
vi.mock('../db/client.js', () => ({ prisma: {} }))
vi.mock('../config/env.js', () => ({ env: { DATABASE_URL: 'file:/opt/identity/state.sqlite', COOKIE_SECRET: 'f'.repeat(64) } }))
vi.mock('./installation-access.js', () => ({ resolveInstallationAccess: mocks.access }))
vi.mock('./installation-links.js', () => ({ findInstallation: mocks.findInstallation, listInstallations: mocks.listInstallations }))
vi.mock('./enrollment-delegation.js', () => ({ enrollmentDelegation: mocks.delegation }))

const { enrollmentInstallationIds, productCredentialRequest, resolveEnrollmentSettings, runEnrollment } = await import('./enrollment-runtime.js')
const principal = {
  sub: 'fixture-operator', actorType: 'USER' as const, sessionId: 'fixture-session', clientId: 'hivexui-oathweave',
  roles: [], permissions: ['iam:sa:write'], email: undefined, username: undefined,
}

afterEach(() => {
  vi.unstubAllEnvs()
  vi.resetAllMocks()
})

it('enrolls only at the pinned Agent ingress, with per-installation grants and no IAM credential', async () => {
  const scratch = mkdtempSync(join(tmpdir(), 'oathweave-linked-enrollment-'))
  const database = new Database(':memory:')
  let server: ReturnType<typeof createServer> | undefined
  try {
    const certPath = join(scratch, 'certificate.pem'), keyPath = join(scratch, 'key.pem')
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ed25519', '-nodes', '-days', '1',
      '-keyout', keyPath, '-out', certPath, '-subj', '/CN=localhost',
      '-addext', 'subjectAltName=IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:TRUE'], { stdio: 'ignore' })
    const ca = readFileSync(certPath, 'utf8')
    for (const name of readdirSync(new URL('../../prisma/migrations/', import.meta.url)).filter(name => /^\d/.test(name)).sort()) {
      database.exec(readFileSync(new URL(`../../prisma/migrations/${name}/migration.sql`, import.meta.url), 'utf8'))
    }
    const store = new EnrollmentStore(database, enrollmentCipher('f'.repeat(64)), 'linked@agents-one')
    const seen: Array<{ path: string; authority: string | undefined }> = []
    server = createServer({ cert: ca, key: readFileSync(keyPath) }, async (req, res) => {
      const path = req.url ?? ''
      seen.push({ path, authority: req.headers.authorization })
      for await (const _chunk of req) { /* Ensure the fixture has received the request body. */ }
      const operationId = path.slice(path.lastIndexOf('/') + 1)
      res.setHeader('Content-Type', 'application/json')
      const response = path.startsWith('/api/emberpath/')
        ? { ok: true, operationId, resourceId: 'actor-key-fixture-agent', apiKey: 'sk-' + 'f'.repeat(48) }
        : { ok: true, operation_id: operationId, agent_id: 'fixture-agent', token: 'fixture.header-and-claims.fixture-signature' }
      res.end(JSON.stringify(response))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('Expected a loopback port')
    const origin = `https://127.0.0.1:${address.port}`
    const link = { id: 'agents-one', status: 'active', products: ['emberpath', 'hivemem'], origin, ca }
    const other = { ...link, id: 'agents-two', origin: 'https://other.example.com' }
    vi.stubEnv('IAM_ENROLLMENT_INSTALLATION_ID', '')
    vi.stubEnv('IAM_ENROLLMENT_PRODUCTS_JSON', '')
    vi.stubEnv('IAM_ENROLLMENT_INSTALLATIONS_JSON', '')
    mocks.findInstallation.mockImplementation(async (id: string) => [link, other].find(item => item.id === id) ?? null)
    mocks.listInstallations.mockResolvedValue({ data: [link, other], nextCursor: null })
    mocks.access.mockImplementation(async (_subject: string, id: string) => id === 'agents-one'
      ? { roles: [], permissions: ['router:keys:write', 'hivemem:admin:all'] }
      : null)
    mocks.delegation.mockImplementation(async (_principal: unknown, product: string, _permissions: string[], id: string) => `${product}@${id}`)
    expect(await enrollmentInstallationIds(principal.sub)).toEqual(['agents-one'])
    await expect(resolveEnrollmentSettings('agents-two', principal.sub)).rejects.toMatchObject({ code: 'INSTALLATION_ACCESS_DENIED' })
    const settings = await resolveEnrollmentSettings('agents-one', principal.sub)
    expect(settings).toEqual({
      installationId: 'agents-one', linked: true,
      products: { emberpath: { url: origin + '/api/emberpath', ca }, hivemem: { url: origin + '/api/hivemem', ca } },
    })

    const input = EnrollmentRequestSchema.parse({
      agentId: 'fixture-agent', displayName: 'Fixture', iamClientId: 'fixture-unused', scopes: ['memories:read'],
    })
    await expect(productCredentialRequest({ url: origin + '/api/emberpath' }, '/client-keys/operations/fixture', 'fixture-untrusted', 'POST'))
      .rejects.toMatchObject({ code: 'PRODUCT_OUTCOME_UNKNOWN' })
    await expect(runEnrollment(store, settings!, principal, input.agentId, 'enroll', { ...input, roleIds: ['fixture-role'] }))
      .rejects.toMatchObject({ code: 'INSTALLATION_ENROLLMENT_PRODUCT_ONLY' })
    expect(seen).toEqual([])
    const result = await runEnrollment(store, settings!, principal, input.agentId, 'enroll', input)
    expect(result).toMatchObject({
      ok: true,
      identifiers: { iamServiceAccountId: null, routerClientKeyId: 'actor-key-fixture-agent', memoryAgentId: 'fixture-agent' },
    })
    expect(result.secrets).not.toHaveProperty('iamApiKey')
    expect(database.prepare('SELECT count(*) AS n FROM service_accounts').get()).toEqual({ n: 0 })
    expect(seen).toEqual([
      { path: expect.stringMatching(/^\/api\/emberpath\/client-keys\/operations\/[0-9a-f]{64}$/), authority: 'Bearer emberpath@agents-one' },
      { path: expect.stringMatching(/^\/api\/hivemem\/actor-credentials\/[0-9a-f]{64}$/), authority: 'Bearer hivemem@agents-one' },
    ])
  } finally {
    if (server) await new Promise<void>((resolve, reject) => server!.close(error => error ? reject(error) : resolve()))
    database.close()
    rmSync(scratch, { recursive: true, force: true })
  }
})
