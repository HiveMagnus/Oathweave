import { describe, expect, it } from 'vitest'
import { isActorClaim } from './actor-claim.js'
import { parseTokenExchangePolicies } from './token-exchange-policy.js'
import { policyRegistry, tokenExchangeGrantSchema } from './policy-registry.js'

describe('IAM_TOKEN_EXCHANGE_POLICIES', () => {
  const audiences = { memory: { permissions: ['memory:read'] } }

  it('defaults to access-token subjects, five-minute tokens and no actors', () => {
    expect(parseTokenExchangePolicies(JSON.stringify({ gateway: { audiences } })).gateway).toEqual({
      subjectAudiences: [],
      subjectTokenTypes: ['access_token'],
      audiences: { memory: { permissions: ['memory:read'], lifetimeSeconds: 300, actors: [] } },
    })
  })

  it('accepts refresh-token subjects and listed actors', () => {
    const policy = parseTokenExchangePolicies(JSON.stringify({
      gateway: { subjectTokenTypes: ['refresh_token'], audiences: { memory: { permissions: ['memory:read'], actors: ['agent-runner'] } } },
    })).gateway
    expect(policy?.subjectTokenTypes).toEqual(['refresh_token'])
    expect(policy?.audiences['memory']?.actors).toEqual(['agent-runner'])
  })

  it('refuses ID-token subjects, bad actors, longer lifetimes and the reserved enrollment identity', () => {
    for (const policy of [
      { gateway: { subjectTokenTypes: ['id_token'], audiences } },
      { gateway: { subjectTokenTypes: [], audiences } },
      { gateway: { audiences: { memory: { permissions: ['memory:read'], actors: ['not a client'] } } } },
      { gateway: { audiences: { memory: { permissions: ['memory:read'], lifetimeSeconds: 901 } } } },
      { gateway: { audiences: { memory: { permissions: ['memory:read'], unknown: true } } } },
      { 'oathweave-enrollment': { audiences } },
    ]) {
      expect(() => parseTokenExchangePolicies(JSON.stringify(policy))).toThrow()
    }
  })
})

describe('stored token-exchange policies', () => {
  const grant = { clientId: 'alpha_gateway', audience: 'hivemem@alpha', permissions: ['hivemem:memories:read'], installationId: 'alpha' }

  it('default like a configured audience: access-token subjects, five-minute tokens, no actors', () => {
    expect(tokenExchangeGrantSchema.parse(grant)).toEqual({ ...grant, lifetimeSeconds: 300, actors: [], subjectAudiences: [], subjectTokenTypes: ['access_token'] })
    expect(tokenExchangeGrantSchema.parse({ clientId: 'gateway', audience: 'memory', permissions: ['memory:read'] }).installationId).toBeNull()
  })

  it('are held to the same limits as configured ones, and to the installation guard', () => {
    for (const refused of [
      { ...grant, subjectTokenTypes: ['id_token'] },
      { ...grant, subjectTokenTypes: [] },
      { ...grant, actors: ['not a client'] },
      { ...grant, lifetimeSeconds: 901 },
      { ...grant, permissions: [] },
      { ...grant, permissions: ['*'] },
      { ...grant, unknown: true },
      { ...grant, clientId: 'oathweave-enrollment' },
      { ...grant, clientId: 'hive-router' },
      { ...grant, permissions: ['iam:users:read'] },
      { ...grant, audience: 'hivemem' },
      { ...grant, audience: 'hivemem@beta' },
      { ...grant, subjectAudiences: ['emberpath'] },
      // An installation names only its own clients.
      { ...grant, clientId: 'gateway' },
      { ...grant, clientId: 'beta_gateway' },
      { ...grant, clientId: 'alpha_' },
    ]) {
      expect(() => policyRegistry.checkTokenExchangeGrant(refused), JSON.stringify(refused)).toThrow()
    }
    expect(policyRegistry.checkTokenExchangeGrant({ ...grant, audience: 'hive-registry', subjectAudiences: ['emberpath@alpha'] })).toMatchObject({ audience: 'hive-registry' })
  })

  it('make a policy for a client that has none configured, and leave the built-in one alone', () => {
    try {
      expect(policyRegistry.tokenExchangePolicy('alpha_gateway')).toBeUndefined()
      expect(policyRegistry.replaceDatabaseLayer({ tokenExchangeGrants: [grant, { ...grant, audience: 'hive-registry', permissions: ['registry:sync:write'], subjectTokenTypes: ['refresh_token'] }] })).toEqual([])
      expect(policyRegistry.tokenExchangePolicy('alpha_gateway')).toEqual({
        subjectAudiences: [],
        subjectTokenTypes: ['access_token', 'refresh_token'],
        builtin: false,
        audiences: {
          'hivemem@alpha': { permissions: ['hivemem:memories:read'], lifetimeSeconds: 300, actors: [], subject: { audiences: [], tokenTypes: ['access_token'] } },
          'hive-registry': { permissions: ['registry:sync:write'], lifetimeSeconds: 300, actors: [], subject: { audiences: [], tokenTypes: ['refresh_token'] } },
        },
      })
      expect(policyRegistry.tokenExchangePolicy('hive-router')).toMatchObject({ builtin: true, subjectTokenTypes: ['access_token', 'refresh_token'] })
      expect(Object.keys(policyRegistry.tokenExchangePolicy('hive-router')!.audiences)).toEqual(['oathweave'])
    } finally {
      policyRegistry.clearDatabaseLayer()
    }
  })
})

describe('act claims', () => {
  it('accepts an actor, and an actor with the client that relayed it', () => {
    expect(isActorClaim({ sub: 'gateway' })).toBe(true)
    expect(isActorClaim({ sub: 'agent', act: { sub: 'gateway' } })).toBe(true)
    expect(isActorClaim({ sub: 'sa-1', client_id: 'agent' })).toBe(true)
  })

  it('refuses anything else', () => {
    for (const value of [undefined, null, 'gateway', [], {}, { sub: '' }, { sub: 1 }, { sub: 'a', client_id: '' }, { sub: 'a', other: 'b' }, { sub: 'a', act: 'b' }, { sub: 'a', act: { sub: 'b', act: { sub: 'c' } } }]) {
      expect(isActorClaim(value)).toBe(false)
    }
  })
})
