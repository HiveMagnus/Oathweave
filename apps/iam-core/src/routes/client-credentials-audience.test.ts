/**
 * The `audience` field of the client_credentials grant, and the stored policies behind it
 * (services/policy-registry.ts, services/policy-store.ts), against the real server.
 */
import { decodeJwt } from 'jose'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const ISSUER = 'https://identity.example.com'
const { startRealApp } = await import('../test-support/real-app.js')
const { auditEvents } = await import('../test-support/fake-redis.js')
const harness = await startRealApp({
  JWT_ISSUER: ISSUER,
  IAM_PUBLIC_URL: ISSUER,
  IAM_MACHINE_CLIENT_POLICIES: JSON.stringify({
    collector: { audience: 'collector-api', permissions: ['collector:read', 'collector:write'], rotationOwner: 'fixture', lifetimeSeconds: 600 },
  }),
})
const store = await import('../services/policy-store.js')
const { policyRegistry } = await import('../services/policy-registry.js')

const SECRET = 'machine-audience-secret-'.padEnd(43, 'm')
const token = (clientId: string, extra: Record<string, string> = {}) =>
  harness.request('/api/v1/oauth/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: SECRET, ...extra }).toString(),
  })
interface Granted { access_token: string; expires_in: number; token_type: string; scope?: string }
const granted = async (response: Response) => {
  expect(response.status).toBe(200)
  const body = (await response.json()) as Granted
  return { body, claims: decodeJwt(body.access_token) }
}
const refusal = async (response: Response) => ({ status: response.status, ...((await response.json()) as { error: string; error_description: string }) })
const stable = ({ iat: _iat, exp: _exp, jti: _jti, ...claims }: Record<string, unknown>) => claims

beforeAll(async () => {
  for (const id of ['collector', 'alpha_agent-server', 'plain', 'hive-router']) await harness.createClient({ id, secret: SECRET, grantTypes: ['client_credentials'] })
})
beforeEach(async () => {
  await harness.prisma.machineClientAudienceGrant.deleteMany()
  await harness.prisma.browserClientPolicy.deleteMany()
  await harness.prisma.tokenExchangePolicy.deleteMany()
  await policyRegistry.refresh()
  auditEvents.length = 0
})

describe('client_credentials without an audience', () => {
  it('is what it always was, before and after audiences are granted', async () => {
    const before = await granted(await token('collector', { scope: 'collector:read hivemem:usage:read' }))
    expect(stable(before.claims)).toEqual({
      actorType: 'SERVICE_ACCOUNT', clientId: 'collector', clientName: 'collector', token_type: 'access', scope: 'collector:read hivemem:usage:read',
      roles: [], permissions: ['collector:read'], sub: 'collector', iss: ISSUER, aud: 'collector-api',
    })
    expect(before.body).toMatchObject({ token_type: 'Bearer', expires_in: 600, scope: 'collector:read' })
    const plainBefore = await granted(await token('plain', { scope: 'collector:read' }))
    expect(plainBefore.claims.aud).toBeUndefined()
    expect(plainBefore.claims['permissions']).toEqual([])

    await store.grantMachineClientAudience({ clientId: 'collector', audience: 'hivemem@alpha', permissions: ['hivemem:usage:read'], lifetimeSeconds: 120 })
    await store.grantMachineClientAudience({ clientId: 'collector', audience: 'hivemem@beta', permissions: ['hivemem:usage:read'] })

    const after = await granted(await token('collector', { scope: 'collector:read hivemem:usage:read' }))
    expect(stable(after.claims)).toEqual(stable(before.claims))
    expect(after.body.expires_in).toBe(600)
    expect(after.body.scope).toBe('collector:read')
    // An empty field is no field; the client's own audience by name is the same token.
    expect(stable((await granted(await token('collector', { scope: 'collector:read hivemem:usage:read', audience: '' }))).claims)).toEqual(stable(before.claims))
    expect(stable((await granted(await token('collector', { scope: 'collector:read hivemem:usage:read', audience: 'collector-api' }))).claims)).toEqual(stable(before.claims))
    const audit = auditEvents.filter((event) => event.eventType === 'oauth.client_credentials')
    expect(audit[0]!['detail']).toEqual({ clientId: 'collector', scope: 'collector:read hivemem:usage:read' })
  })
})

describe('client_credentials with an audience', () => {
  it('issues a token for a granted audience, with that grant\'s permissions and lifetime', async () => {
    await store.grantMachineClientAudience({ clientId: 'collector', audience: 'hivemem@alpha', permissions: ['hivemem:usage:read'], lifetimeSeconds: 120 })
    const { body, claims } = await granted(await token('collector', { audience: 'hivemem@alpha', scope: 'collector:read collector:write hivemem:usage:read hivemem:memories:write' }))
    expect(claims).toMatchObject({ aud: 'hivemem@alpha', iss: ISSUER, sub: 'collector', clientId: 'collector', actorType: 'SERVICE_ACCOUNT', permissions: ['hivemem:usage:read'] })
    expect(Number(claims.exp) - Number(claims.iat)).toBe(120)
    expect(body).toMatchObject({ expires_in: 120, scope: 'hivemem:usage:read', token_type: 'Bearer' })
    // The server's own verification accepts it, addressed where it says.
    const introspected = await harness.request('/api/v1/oauth/introspect', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: 'collector', client_secret: SECRET, token: body.access_token }).toString(),
    })
    expect(await introspected.json()).toMatchObject({ active: true, aud: 'hivemem@alpha' })
    expect(auditEvents.find((event) => event.eventType === 'oauth.client_credentials')!['detail']).toMatchObject({ clientId: 'collector', audience: 'hivemem@alpha' })
  })

  it('refuses an audience the client has no grant for, and audits the refusal', async () => {
    await store.grantMachineClientAudience({ clientId: 'collector', audience: 'hivemem@alpha', permissions: ['hivemem:usage:read'] })
    for (const audience of ['hivemem@beta', 'hivemem', 'oathweave', 'hive-registry', 'HIVEMEM@alpha', 'hivemem@alpha ']) {
      expect(await refusal(await token('collector', { audience, scope: 'hivemem:usage:read' })), audience).toMatchObject({ status: 400, error: 'invalid_target' })
    }
    // Another client's audience is not this client's.
    await store.grantMachineClientAudience({ clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: [], installationId: 'alpha' })
    expect(await refusal(await token('alpha_agent-server', { audience: 'collector-api' }))).toMatchObject({ status: 400, error: 'invalid_target' })
    expect(await refusal(await token('alpha_agent-server', { audience: 'hivemem@alpha' }))).toMatchObject({ status: 400, error: 'invalid_target' })
    const refused = auditEvents.filter((event) => event.eventType === 'oauth.client_credentials_refused')
    expect(refused).toHaveLength(8)
    expect(refused[0]).toMatchObject({ outcome: 'DENIED', actorId: 'collector', detail: { audience: 'hivemem@beta' } })
    expect(auditEvents.some((event) => event.eventType === 'oauth.client_credentials')).toBe(false)
    // The wrong secret is still the first refusal.
    const wrong = await harness.request('/api/v1/oauth/token', {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'client_credentials', client_id: 'collector', client_secret: 'wrong-secret-'.padEnd(43, 'w'), audience: 'hivemem@alpha' }).toString(),
    })
    expect(wrong.status).toBe(401)
  })

  it('ignores the field for a client with no audience to choose from, as it always did', async () => {
    // Nothing is stored. `plain` has no policy; the built-in hive-router policy names no audience.
    for (const clientId of ['plain', 'hive-router']) {
      const without = await granted(await token(clientId, { scope: 'iam:users:read collector:read' }))
      auditEvents.length = 0
      const named = await granted(await token(clientId, { scope: 'iam:users:read collector:read', audience: 'anything' }))
      expect(stable(named.claims), clientId).toEqual(stable(without.claims))
      expect(named.claims.aud, clientId).toBeUndefined()
      expect({ ...named.body, access_token: '' }).toEqual({ ...without.body, access_token: '' })
      expect(auditEvents.some((event) => event.eventType === 'oauth.client_credentials_refused')).toBe(false)
      expect(auditEvents.find((event) => event.eventType === 'oauth.client_credentials')!['detail']).not.toHaveProperty('audience')
    }
    // Once the client has an audience to choose from, the field counts.
    await store.grantMachineClientAudience({ clientId: 'plain', audience: 'archive', permissions: [] })
    expect(await refusal(await token('plain', { audience: 'anything' }))).toMatchObject({ status: 400, error: 'invalid_target' })
    expect((await granted(await token('plain', { audience: 'archive' }))).claims.aud).toBe('archive')
  })

  it('uses the only grant of a client without an environment policy, and asks once there are several', async () => {
    await store.grantMachineClientAudience({ clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: ['registry:sync:write'], installationId: 'alpha' })
    const sole = await granted(await token('alpha_agent-server', { scope: 'registry:sync:write' }))
    expect(sole.claims).toMatchObject({ aud: 'hive-registry', permissions: ['registry:sync:write'] })
    expect(sole.body.expires_in).toBe(900)

    await store.grantMachineClientAudience({ clientId: 'alpha_agent-server', audience: 'magnus@alpha', permissions: ['magnus:nodes:read'], installationId: 'alpha' })
    expect(await refusal(await token('alpha_agent-server', { scope: 'registry:sync:write' }))).toMatchObject({ status: 400, error: 'invalid_target', error_description: expect.stringContaining('audience is required') })
    expect((await granted(await token('alpha_agent-server', { audience: 'magnus@alpha', scope: 'registry:sync:write magnus:nodes:read' }))).claims).toMatchObject({ aud: 'magnus@alpha', permissions: ['magnus:nodes:read'] })
    expect((await granted(await token('alpha_agent-server', { audience: 'hive-registry', scope: 'registry:sync:write magnus:nodes:read' }))).claims).toMatchObject({ aud: 'hive-registry', permissions: ['registry:sync:write'] })
  })

  it('stops at once when the grant is revoked', async () => {
    await store.grantMachineClientAudience({ clientId: 'collector', audience: 'hivemem@alpha', permissions: ['hivemem:usage:read'] })
    expect((await token('collector', { audience: 'hivemem@alpha' })).status).toBe(200)
    expect(await store.revokeMachineClientAudience('collector', 'hivemem@alpha')).toBe(true)
    expect(await store.revokeMachineClientAudience('collector', 'hivemem@alpha')).toBe(false)
    expect(await refusal(await token('collector', { audience: 'hivemem@alpha' }))).toMatchObject({ error: 'invalid_target' })
    expect((await token('collector')).status).toBe(200)
  })
})

describe('the policy store', () => {
  const owned = { clientId: 'alpha_agent-server', audience: 'hivemem@alpha', permissions: ['hivemem:usage:read'], installationId: 'alpha' }

  it('refuses what the installation guard forbids and writes nothing', async () => {
    for (const grant of [
      { ...owned, permissions: ['iam:users:read'] },
      { ...owned, audience: 'oathweave' },
      { ...owned, audience: 'hivemem@beta' },
      { ...owned, audience: 'collector-api' },
    ]) await expect(store.grantMachineClientAudience(grant), JSON.stringify(grant)).rejects.toBeInstanceOf(store.PolicyRefusedError)
    await expect(store.setBrowserClientPolicy({ clientId: 'hivexui-agents--alpha', audience: 'oathweave', permissions: ['iam:users:read'], installationId: 'alpha' })).rejects.toBeInstanceOf(store.PolicyRefusedError)
    await expect(store.setBrowserClientPolicy({ clientId: 'hivexui-agents--alpha', audience: 'hivexui@alpha', permissions: ['iam:users:read'], installationId: 'alpha' })).rejects.toBeInstanceOf(store.PolicyRefusedError)
    await expect(store.grantTokenExchangeAudience({ ...owned, permissions: ['iam:policy:write'] })).rejects.toBeInstanceOf(store.PolicyRefusedError)
    await expect(store.grantTokenExchangeAudience({ ...owned, subjectAudiences: ['oathweave'] })).rejects.toBeInstanceOf(store.PolicyRefusedError)
    // The environment's audience and the built-in clients are not the store's to change.
    await expect(store.grantMachineClientAudience({ clientId: 'collector', audience: 'collector-api', permissions: ['collector:admin'] })).rejects.toThrow(/it wins/)
    await expect(store.grantMachineClientAudience({ clientId: 'hive-router', audience: 'hive-registry', permissions: [] })).rejects.toThrow(/built-in/)
    // An installation names only its own clients: not another installation's, not one the
    // environment gives a policy, not a client of this server.
    await expect(store.grantMachineClientAudience({ ...owned, audience: 'hivemem@beta', installationId: 'beta' })).rejects.toThrow(/only its own clients/)
    await expect(store.grantMachineClientAudience({ ...owned, clientId: 'collector' })).rejects.toThrow(/environment policy/)
    await expect(store.grantMachineClientAudience({ ...owned, clientId: 'plain' })).rejects.toThrow(/only its own clients/)
    await expect(store.grantTokenExchangeAudience({ ...owned, clientId: 'plain' })).rejects.toThrow(/only its own clients/)
    await expect(store.grantTokenExchangeAudience({ ...owned, audience: 'hivemem@beta', installationId: 'beta' })).rejects.toThrow(/only its own clients/)
    expect(await harness.prisma.machineClientAudienceGrant.count()).toBe(0)
    expect(await harness.prisma.browserClientPolicy.count()).toBe(0)
    expect(await harness.prisma.tokenExchangePolicy.count()).toBe(0)
    expect((await granted(await token('alpha_agent-server', { audience: 'oathweave', scope: 'iam:users:read' }))).claims).toMatchObject({ permissions: [] })
  })

  it('ignores a row that reaches the table some other way and breaks the guard', async () => {
    await harness.prisma.machineClientAudienceGrant.createMany({
      data: [
        { clientId: 'alpha_agent-server', audience: 'oathweave', permissions: JSON.stringify(['iam:users:write']), installationId: 'alpha' },
        { clientId: 'alpha_agent-server', audience: 'hivemem@alpha', permissions: JSON.stringify(['iam:users:write']), installationId: 'alpha' },
        { clientId: 'alpha_agent-server', audience: 'hivemem@beta', permissions: 'not json', installationId: 'beta' },
        { clientId: 'alpha_agent-server', audience: 'magnus@alpha', permissions: JSON.stringify(['magnus:nodes:read']), installationId: 'alpha' },
        // Rows for clients that are not the installation's own: one with an environment policy,
        // one of this server, and one of another installation that already has grants.
        { clientId: 'collector', audience: 'hivemem@alpha', permissions: JSON.stringify(['hivemem:usage:read']), installationId: 'alpha' },
        { clientId: 'plain', audience: 'hive-registry', permissions: JSON.stringify(['registry:sync:write']), issuer: 'browser', installationId: 'beta' },
        { clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: JSON.stringify(['registry:sync:write']), installationId: 'beta' },
      ],
    })
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      await policyRegistry.refresh()
      await policyRegistry.refresh()
      // Each ignored row is reported once, not on every reload.
      expect(warn).toHaveBeenCalledTimes(6)
    } finally {
      warn.mockRestore()
    }
    expect(policyRegistry.machineAudiences('alpha_agent-server')).toEqual(['magnus@alpha'])
    expect(policyRegistry.machineAudiences('collector')).toEqual(['collector-api'])
    expect(policyRegistry.machineAudiences('plain')).toEqual([])
    expect(policyRegistry.machineIssuer('plain')).toBe('native')
    expect((await granted(await token('collector'))).claims.aud).toBe('collector-api')
    expect((await granted(await token('plain'))).claims.aud).toBeUndefined()
    expect(await refusal(await token('alpha_agent-server', { audience: 'oathweave', scope: 'iam:users:write' }))).toMatchObject({ error: 'invalid_target' })
    expect(await refusal(await token('alpha_agent-server', { audience: 'hivemem@alpha', scope: 'iam:users:write' }))).toMatchObject({ error: 'invalid_target' })
    expect((await granted(await token('alpha_agent-server', { scope: 'iam:users:write magnus:nodes:read' }))).claims).toMatchObject({ aud: 'magnus@alpha', permissions: ['magnus:nodes:read'] })
  })

  it('keeps a finished load when a later one fails', async () => {
    await harness.prisma.machineClientAudienceGrant.create({ data: { clientId: 'plain', audience: 'archive', permissions: '[]' } })
    const { prisma } = await import('../db/client.js')
    const real = prisma.machineClientAudienceGrant.findMany.bind(prisma.machineClientAudienceGrant)
    let calls = 0
    const spy = vi.spyOn(prisma.machineClientAudienceGrant, 'findMany').mockImplementation(((args: never) => {
      calls += 1
      // The first load reads the row but finishes late; the second starts after it and fails.
      if (calls === 1) return new Promise((resolve, reject) => setTimeout(() => real(args).then(resolve, reject), 50))
      return Promise.reject(new Error('database is busy'))
    }) as never)
    try {
      const first = policyRegistry.refresh()
      await expect(policyRegistry.refresh()).rejects.toThrow(/busy/)
      await first
    } finally {
      spy.mockRestore()
    }
    expect(calls).toBe(2)
    expect(policyRegistry.machineAudiences('plain')).toEqual(['archive'])
    // An older load never replaces a newer one.
    await harness.prisma.machineClientAudienceGrant.deleteMany()
    await policyRegistry.refresh()
    expect(policyRegistry.machineAudiences('plain')).toEqual([])
  })

  it('never moves a policy from one owner to another', async () => {
    await store.grantMachineClientAudience({ clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: ['registry:sync:write'], installationId: 'alpha' })
    await expect(store.grantMachineClientAudience({ clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: ['registry:sync:write', 'registry:admin:write'], installationId: 'beta' })).rejects.toThrow(/only its own clients/)
    await expect(store.grantMachineClientAudience({ clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: [] })).rejects.toThrow(/belongs to installation alpha/)
    await expect(store.revokeMachineClientAudience('alpha_agent-server', 'hive-registry', 'beta')).rejects.toThrow(/belongs to installation alpha/)
    await expect(store.revokeMachineClientAudience('alpha_agent-server', 'hive-registry')).rejects.toThrow(/belongs to installation alpha/)
    // Nor does another owner add an audience beside it (which would make the client's requests ambiguous).
    await expect(store.grantMachineClientAudience({ clientId: 'alpha_agent-server', audience: 'archive', permissions: [] })).rejects.toThrow(/has policies of installation alpha/)
    await store.grantMachineClientAudience({ clientId: 'plain', audience: 'archive', permissions: [] })
    expect(await harness.prisma.machineClientAudienceGrant.count()).toBe(2)
    expect((await granted(await token('alpha_agent-server'))).claims.aud).toBe('hive-registry')
    // Its owner may change it.
    await store.grantMachineClientAudience({ clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: ['registry:sync:write', 'registry:observations:write'], lifetimeSeconds: 300, installationId: 'alpha' })
    expect((await granted(await token('alpha_agent-server', { scope: 'registry:observations:write' }))).body).toMatchObject({ expires_in: 300, scope: 'registry:observations:write' })
    // A client's tokens come from one issuer.
    await expect(store.grantMachineClientAudience({ clientId: 'alpha_agent-server', audience: 'magnus@alpha', permissions: [], issuer: 'browser', installationId: 'alpha' })).rejects.toThrow(/issuer/)
  })

  it('removes everything an installation owns, and nothing else', async () => {
    await store.grantMachineClientAudience(owned)
    await store.grantMachineClientAudience({ clientId: 'collector', audience: 'hivemem@beta', permissions: ['hivemem:usage:read'] })
    await store.grantMachineClientAudience({ clientId: 'collector', audience: 'archive', permissions: ['archive:read'] })
    await store.setBrowserClientPolicy({ clientId: 'hivexui-agents--alpha', audience: 'hivexui@alpha', permissions: ['magnus:nodes:read'], installationId: 'alpha' })
    await store.grantTokenExchangeAudience({ ...owned, permissions: ['hivemem:memories:read'] })
    await store.grantTokenExchangeAudience({ clientId: 'collector', audience: 'archive', permissions: ['archive:read'] })
    expect(policyRegistry.isBrowserClient('hivexui-agents--alpha')).toBe(true)
    expect(policyRegistry.tokenExchangePolicy('alpha_agent-server')).toBeDefined()
    expect((await granted(await token('alpha_agent-server'))).claims.aud).toBe('hivemem@alpha')

    expect(await store.removeInstallationPolicies('alpha')).toBe(3)
    expect(policyRegistry.machineAudiences('alpha_agent-server')).toEqual([])
    expect(policyRegistry.machineAudiences('collector')).toEqual(['collector-api', 'hivemem@beta', 'archive'])
    expect(policyRegistry.isBrowserClient('hivexui-agents--alpha')).toBe(false)
    expect(policyRegistry.tokenExchangePolicy('alpha_agent-server')).toBeUndefined()
    expect(policyRegistry.tokenExchangePolicy('collector')).toBeDefined()
    expect((await granted(await token('alpha_agent-server'))).claims.aud).toBeUndefined()
    expect((await token('collector', { audience: 'hivemem@beta' })).status).toBe(200)
    // This server's own stored grant is not held to the installation guard.
    expect((await granted(await token('collector', { audience: 'archive', scope: 'archive:read' }))).claims).toMatchObject({ aud: 'archive', permissions: ['archive:read'] })
  })

  it('gives each installation one browser client id that no other installation can take, even after it left', async () => {
    // The probe from review: alpha names beta's client.
    await expect(store.setBrowserClientPolicy({ clientId: 'hivexui-beta', audience: 'hive-registry', permissions: [], installationId: 'alpha' })).rejects.toThrow(/browser client of installation alpha is hivexui-agents--alpha/)
    await store.setBrowserClientPolicy({ clientId: 'hivexui-agents--beta', audience: 'hivexui@beta', permissions: ['magnus:nodes:read'], installationId: 'beta' })
    await expect(store.setBrowserClientPolicy({ clientId: 'hivexui-agents--beta', audience: 'hive-registry', permissions: [], installationId: 'alpha' })).rejects.toBeInstanceOf(store.PolicyRefusedError)
    expect(await store.removeInstallationPolicies('beta')).toBe(1)
    // beta has left: its id is still not alpha's, nor this server's.
    await expect(store.setBrowserClientPolicy({ clientId: 'hivexui-agents--beta', audience: 'hive-registry', permissions: [], installationId: 'alpha' })).rejects.toBeInstanceOf(store.PolicyRefusedError)
    await expect(store.setBrowserClientPolicy({ clientId: 'hivexui-agents--beta', audience: 'oathweave', permissions: [] })).rejects.toThrow(/this server cannot take it/)
    // Nor can alpha take a name first: it has exactly one.
    await expect(store.setBrowserClientPolicy({ clientId: 'hivexui-agents--gamma', audience: 'hive-registry', permissions: [], installationId: 'alpha' })).rejects.toBeInstanceOf(store.PolicyRefusedError)
    expect(await harness.prisma.browserClientPolicy.count()).toBe(0)
    // A row that reaches the table some other way is ignored on load.
    await harness.prisma.browserClientPolicy.create({ data: { clientId: 'hivexui-beta', audience: 'hive-registry', permissions: '[]', installationId: 'alpha' } })
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    try {
      await policyRegistry.refresh()
    } finally {
      warn.mockRestore()
    }
    expect(policyRegistry.isBrowserClient('hivexui-beta')).toBe(false)
  })

  it('refuses foreign actors in an installation\'s token-exchange policy', async () => {
    for (const actors of [['hive-router', 'beta_agent'], ['collector']]) {
      await expect(store.grantTokenExchangeAudience({ ...owned, permissions: ['hivemem:memories:read'], actors })).rejects.toThrow(/as actors/)
    }
    expect(await harness.prisma.tokenExchangePolicy.count()).toBe(0)
    await store.grantTokenExchangeAudience({ ...owned, permissions: ['hivemem:memories:read'], actors: ['alpha_runner'] })
    expect(policyRegistry.databaseTokenExchangeParties().sort()).toEqual(['alpha_agent-server', 'alpha_runner'])
  })

  it('sets and removes a stored browser policy', async () => {
    await store.setBrowserClientPolicy({ clientId: 'hivexui-agents--alpha', audience: 'hivexui@alpha', permissions: ['magnus:nodes:read'], installationId: 'alpha' })
    expect(policyRegistry.browserPolicy('hivexui-agents--alpha')).toMatchObject({ audience: 'hivexui@alpha' })
    await expect(store.removeBrowserClientPolicy('hivexui-agents--alpha', 'beta')).rejects.toThrow(/belongs to installation alpha/)
    expect(await store.removeBrowserClientPolicy('hivexui-agents--alpha', 'alpha')).toBe(true)
    expect(await store.removeBrowserClientPolicy('hivexui-agents--alpha', 'alpha')).toBe(false)
    expect(policyRegistry.browserPolicy('hivexui-agents--alpha')).toBeUndefined()
  })
})
