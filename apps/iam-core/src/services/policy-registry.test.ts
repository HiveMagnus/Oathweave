/** The policy registry: the environment layer wins, the database layer adds, the installation guard holds. */
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest'
// Environment policies are read when their modules load, so they are set before any import.
vi.hoisted(() => {
  process.env['IAM_MACHINE_CLIENT_POLICIES'] = JSON.stringify({
    collector: { audience: 'collector-api', permissions: ['collector:read'], rotationOwner: 'fixture', lifetimeSeconds: 600 },
    studio: { audience: 'studio-api', permissions: ['studio:act'], rotationOwner: 'fixture', issuer: 'browser' },
  })
  process.env['IAM_BROWSER_CLIENT_POLICIES'] = JSON.stringify({ 'hivexui-console': { audience: 'console', permissions: ['console:read'] } })
  process.env['IAM_TOKEN_EXCHANGE_POLICIES'] = JSON.stringify({
    gateway: { subjectAudiences: ['gateway'], audiences: { memory: { permissions: ['memory:read'], lifetimeSeconds: 120 } } },
  })
  process.env['IAM_BROWSER_ISSUER'] = 'https://identity.example.com'
})
const { installationAudienceAllowed, installationGuardViolation, policyRegistry, PolicyRefusedError, PolicyRegistry } = await import('./policy-registry.js')
const { clientCredentialsPolicy, machineClientPolicies } = await import('./client-policies.js')
const { browserClientPolicies, browserIssuedMachineClients, browserPermissions, issuerForClient } = await import('./browser-policies.js')
const { tokenExchangePolicies, BUILTIN_TOKEN_EXCHANGE_POLICIES } = await import('./token-exchange-environment.js')

afterEach(() => policyRegistry.clearDatabaseLayer())
afterAll(() => {
  for (const name of ['IAM_MACHINE_CLIENT_POLICIES', 'IAM_BROWSER_CLIENT_POLICIES', 'IAM_TOKEN_EXCHANGE_POLICIES', 'IAM_BROWSER_ISSUER']) delete process.env[name]
})

describe('with an empty database layer', () => {
  it('answers exactly as the environment layer does', () => {
    for (const clientId of ['collector', 'studio', 'hive-router', 'security-exporter', 'example-portal', 'unlisted']) {
      const expected = clientCredentialsPolicy(clientId)
      const resolved = policyRegistry.machineClientPolicy(clientId)
      expect(resolved).toMatchObject({ ok: true })
      // Nothing added, nothing left out.
      expect(resolved.ok ? resolved.policy : null).toStrictEqual(expected)
      expect(policyRegistry.defaultMachineClientPolicy(clientId)).toStrictEqual(expected)
      expect(policyRegistry.machinePermissionCeiling(clientId)).toEqual([...(expected?.permissions ?? [])])
      expect(policyRegistry.machineIssuer(clientId)).toBe(expected?.issuer ?? 'native')
      expect(policyRegistry.machineGrants(clientId)).toEqual([])
    }
    expect(policyRegistry.browserPolicy('hivexui-console')).toBe(browserClientPolicies['hivexui-console'])
    expect(policyRegistry.browserPolicy('hivexui-other')).toBeUndefined()
    // An inherited property name is no client.
    expect(policyRegistry.browserPolicy('constructor')).toBeUndefined()
    expect(policyRegistry.browserClientIds()).toEqual(['hivexui-console'])
    expect(policyRegistry.browserIssuedMachineClients()).toEqual(['studio'])
    expect(browserIssuedMachineClients()).toEqual(['studio'])
    const gateway = policyRegistry.tokenExchangePolicy('gateway')!
    expect(gateway.audiences).toBe(tokenExchangePolicies['gateway']!.audiences)
    expect(gateway).toMatchObject({ subjectAudiences: ['gateway'], subjectTokenTypes: ['access_token'], builtin: false })
    expect(policyRegistry.tokenExchangePolicy('hive-router')).toMatchObject({ builtin: true, audiences: BUILTIN_TOKEN_EXCHANGE_POLICIES['hive-router']!.audiences })
    expect(policyRegistry.tokenExchangePolicy('unlisted')).toBeUndefined()
    expect(policyRegistry.databaseTokenExchangeParties()).toEqual([])
    expect(policyRegistry.acceptedIssuers('native-identity')).toEqual(['native-identity', 'https://identity.example.com'])
    expect(policyRegistry.browserClientIssuers('native-identity')).toEqual(['native-identity', 'https://identity.example.com'])
    expect(policyRegistry.enrollmentDelegationAudiences()).toEqual(['emberpath', 'hivemem'])
  })

  it('refuses any audience a client was not given, and accepts the one it has', () => {
    expect(policyRegistry.machineClientPolicy('collector', 'collector-api')).toMatchObject({ ok: true, source: 'environment', policy: { audience: 'collector-api' } })
    expect(policyRegistry.machineClientPolicy('collector', 'hivemem@alpha')).toEqual({ ok: false, reason: 'audience_not_granted' })
    // A client with no audience at all has nothing to choose from: the field is ignored, as it
    // always was. hive-router's tokens carry no audience; `unlisted` has no policy.
    expect(policyRegistry.machineClientPolicy('unlisted', 'anything')).toEqual({ ok: true, policy: undefined, source: undefined })
    expect(policyRegistry.machineClientPolicy('hive-router', 'oathweave')).toStrictEqual(policyRegistry.machineClientPolicy('hive-router'))
    expect(policyRegistry.machineClientPolicy('hive-router', 'oathweave')).toMatchObject({ ok: true, source: 'builtin' })
    expect(policyRegistry.machineClientPolicy('security-exporter', 'hive-router')).toMatchObject({ ok: true, source: 'builtin' })
  })
})

describe('machine client audience grants', () => {
  it('adds audiences to a client and leaves its environment policy in force', () => {
    expect(policyRegistry.replaceDatabaseLayer({
      machineGrants: [
        { clientId: 'collector', audience: 'hivemem@alpha', permissions: ['hivemem:usage:read'], lifetimeSeconds: 300 },
        { clientId: 'collector', audience: 'hivemem@beta', permissions: ['hivemem:usage:read', 'hivemem:audit:read'] },
      ],
    })).toEqual([])
    // No audience asked for: the environment policy, the same object as before.
    expect(policyRegistry.machineClientPolicy('collector')).toEqual({ ok: true, source: 'environment', policy: clientCredentialsPolicy('collector') })
    expect(policyRegistry.machineClientPolicy('collector', 'collector-api')).toMatchObject({ ok: true, source: 'environment' })
    expect(policyRegistry.machineClientPolicy('collector', 'hivemem@alpha')).toEqual({
      ok: true, source: 'database', policy: { audience: 'hivemem@alpha', permissions: ['hivemem:usage:read'], lifetimeSeconds: 300, issuer: 'native' },
    })
    expect(policyRegistry.machineClientPolicy('collector', 'hivemem@beta')).toMatchObject({ ok: true, policy: { lifetimeSeconds: 900, permissions: ['hivemem:usage:read', 'hivemem:audit:read'] } })
    expect(policyRegistry.machineClientPolicy('collector', 'hivemem@gamma')).toEqual({ ok: false, reason: 'audience_not_granted' })
    expect(policyRegistry.machineAudiences('collector')).toEqual(['collector-api', 'hivemem@alpha', 'hivemem@beta'])
    expect(policyRegistry.machinePermissionCeiling('collector')).toEqual(['collector:read', 'hivemem:usage:read', 'hivemem:audit:read'])
  })

  it('gives a client without an environment policy its only grant, and asks for the audience once it has several', () => {
    policyRegistry.replaceDatabaseLayer({ machineGrants: [{ clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: ['registry:sync:write'], installationId: 'alpha' }] })
    expect(policyRegistry.machineClientPolicy('alpha_agent-server')).toMatchObject({ ok: true, source: 'database', policy: { audience: 'hive-registry' } })
    expect(policyRegistry.defaultMachineClientPolicy('alpha_agent-server')).toMatchObject({ audience: 'hive-registry' })
    policyRegistry.replaceDatabaseLayer({
      machineGrants: [
        { clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: ['registry:sync:write'], installationId: 'alpha' },
        { clientId: 'alpha_agent-server', audience: 'magnus@alpha', permissions: ['magnus:nodes:read'], installationId: 'alpha' },
      ],
    })
    expect(policyRegistry.machineClientPolicy('alpha_agent-server')).toEqual({ ok: false, reason: 'audience_required' })
    expect(policyRegistry.defaultMachineClientPolicy('alpha_agent-server')).toBeUndefined()
    expect(policyRegistry.machineClientPolicy('alpha_agent-server', 'magnus@alpha')).toMatchObject({ ok: true, policy: { permissions: ['magnus:nodes:read'] } })
  })

  it('lets the environment win: its audience, its issuer and the built-in clients cannot be changed', () => {
    const refused = policyRegistry.replaceDatabaseLayer({
      machineGrants: [
        // The environment policy already sets this audience (with other permissions).
        { clientId: 'collector', audience: 'collector-api', permissions: ['collector:write'] },
        // The environment policy puts studio on the browser issuer.
        { clientId: 'studio', audience: 'studio-extra', permissions: [], issuer: 'native' },
        { clientId: 'hive-router', audience: 'oathweave', permissions: ['iam:users:read'] },
        { clientId: 'oathweave-enrollment', audience: 'hivemem', permissions: [] },
        { clientId: 'studio', audience: 'studio-more', permissions: ['studio:more'], issuer: 'browser' },
      ],
    })
    expect(refused).toHaveLength(4)
    expect(refused.join('\n')).toMatch(/collector for collector-api: .*it wins/)
    expect(refused.join('\n')).toMatch(/hive-router for oathweave: .*built-in client/)
    expect(policyRegistry.machineClientPolicy('collector')).toMatchObject({ policy: { permissions: ['collector:read'] } })
    expect(policyRegistry.machinePermissionCeiling('collector')).toEqual(['collector:read'])
    expect(policyRegistry.machinePermissionCeiling('hive-router')).toEqual([...clientCredentialsPolicy('hive-router')!.permissions])
    expect(policyRegistry.machineAudiences('studio')).toEqual(['studio-api', 'studio-more'])
    // A grant takes the issuer of the client's environment policy.
    expect(policyRegistry.machineClientPolicy('studio', 'studio-more')).toMatchObject({ policy: { issuer: 'browser' } })
    expect(machineClientPolicies['collector']!.permissions).toEqual(['collector:read'])
  })

  it('keeps one issuer per client and reports the clients on the browser issuer', () => {
    const refused = policyRegistry.replaceDatabaseLayer({
      machineGrants: [
        { clientId: 'alpha_relay', audience: 'relay@alpha', permissions: [], issuer: 'browser', installationId: 'alpha' },
        { clientId: 'alpha_relay', audience: 'hive-registry', permissions: [], issuer: 'native', installationId: 'alpha' },
        { clientId: 'alpha_relay', audience: 'relay@alpha', permissions: [], issuer: 'browser', installationId: 'alpha' },
      ],
    })
    expect(refused).toHaveLength(2)
    expect(policyRegistry.machineIssuer('alpha_relay')).toBe('browser')
    expect(policyRegistry.browserIssuedMachineClients()).toEqual(['studio', 'alpha_relay'])
    expect(policyRegistry.storedMachineIssuer('alpha_relay')).toBe('browser')
    expect(policyRegistry.storedMachineIssuer('studio')).toBeUndefined()
    // The environment's list, and the issuer of a person's token for the client, do not move.
    expect(browserIssuedMachineClients()).toEqual(['studio'])
    expect(issuerForClient('alpha_relay', 'native-identity')).toBe('native-identity')
    expect(policyRegistry.acceptedIssuers('native-identity')).toEqual(['native-identity', 'https://identity.example.com'])
  })
})

describe('stored browser client policies', () => {
  it('add browser clients the environment does not name', () => {
    expect(policyRegistry.replaceDatabaseLayer({
      browserPolicies: [
        { clientId: 'hivexui-agents--alpha', audience: 'hivexui@alpha', permissions: ['magnus:nodes:read'], installationId: 'alpha' },
        // The environment names this one: it wins.
        { clientId: 'hivexui-console', audience: 'elsewhere', permissions: ['console:write'] },
        { clientId: 'native-client', audience: 'console', permissions: [] },
      ],
    })).toHaveLength(2)
    expect(policyRegistry.browserPolicy('hivexui-agents--alpha')).toMatchObject({ audience: 'hivexui@alpha', permissions: ['magnus:nodes:read'] })
    expect(policyRegistry.browserPolicy('hivexui-console')).toBe(browserClientPolicies['hivexui-console'])
    expect(policyRegistry.isBrowserClient('hivexui-agents--alpha')).toBe(true)
    expect(policyRegistry.isBrowserClient('native-client')).toBe(false)
    expect(policyRegistry.isBrowserClient(undefined)).toBe(false)
    expect(policyRegistry.browserClientIds()).toEqual(['hivexui-console', 'hivexui-agents--alpha'])
    expect(policyRegistry.environmentBrowserClientIds()).toEqual(['hivexui-console'])
    expect(browserPermissions('hivexui-agents--alpha', ['*'])).toEqual(['magnus:nodes:read'])
    expect(browserPermissions('hivexui-console', ['*'])).toEqual(['console:read'])
  })

  it('never stop other tokens from verifying when the browser issuer is no longer usable', () => {
    policyRegistry.replaceDatabaseLayer({ browserPolicies: [{ clientId: 'hivexui-agents--alpha', audience: 'hivexui@alpha', permissions: [], installationId: 'alpha' }] })
    // A non-HTTPS native issuer would make issuerForClient throw for a browser client.
    const registry = new PolicyRegistry()
    vi.stubEnv('IAM_BROWSER_ISSUER', 'http://identity.example.com')
    try {
      expect(() => issuerForClient('hivexui-agents--alpha', 'native-identity')).toThrow()
      // The environment's own clients still fail loudly, as before.
      expect(() => registry.acceptedIssuers('native-identity')).toThrow(/HTTPS/)
    } finally {
      vi.unstubAllEnvs()
      process.env['IAM_BROWSER_ISSUER'] = 'https://identity.example.com'
    }
  })
})

describe('stored token-exchange policies', () => {
  it('add audiences to a client, each with its own subject rules', () => {
    expect(policyRegistry.replaceDatabaseLayer({
      tokenExchangeGrants: [
        { clientId: 'gateway', audience: 'hivemem@alpha', permissions: ['hivemem:memories:read'], lifetimeSeconds: 60, actors: ['agent-runner'], subjectAudiences: ['emberpath@alpha'], subjectTokenTypes: ['access_token', 'refresh_token'] },
        // The environment policy already sets this audience.
        { clientId: 'gateway', audience: 'memory', permissions: ['memory:write'] },
        { clientId: 'alpha_fresh', audience: 'hivemem@alpha', permissions: ['hivemem:memories:read'], subjectTokenTypes: ['refresh_token'], installationId: 'alpha' },
        { clientId: 'hive-router', audience: 'hivemem', permissions: ['hivemem:memories:read'] },
        { clientId: 'oathweave-enrollment', audience: 'hivemem', permissions: ['hivemem:memories:read'] },
      ],
    })).toHaveLength(3)
    const gateway = policyRegistry.tokenExchangePolicy('gateway')!
    expect(gateway).toMatchObject({ subjectAudiences: ['gateway'], subjectTokenTypes: ['access_token'], builtin: false })
    expect(gateway.audiences['memory']).toBe(tokenExchangePolicies['gateway']!.audiences['memory'])
    expect(gateway.audiences['memory']!.subject).toBeUndefined()
    expect(gateway.audiences['hivemem@alpha']).toEqual({
      permissions: ['hivemem:memories:read'], lifetimeSeconds: 60, actors: ['agent-runner'],
      subject: { audiences: ['emberpath@alpha'], tokenTypes: ['access_token', 'refresh_token'] },
    })
    expect(policyRegistry.tokenExchangePolicy('alpha_fresh')).toMatchObject({ subjectAudiences: [], subjectTokenTypes: ['refresh_token'], builtin: false })
    expect(policyRegistry.tokenExchangePolicy('hive-router')!.audiences).toBe(BUILTIN_TOKEN_EXCHANGE_POLICIES['hive-router']!.audiences)
    expect(policyRegistry.databaseTokenExchangeParties().sort()).toEqual(['agent-runner', 'alpha_fresh', 'gateway'])
  })
})

describe('the installation guard', () => {
  it('allows only <product>@<this installation> and hive-registry', () => {
    expect(installationAudienceAllowed('hivemem@alpha', 'alpha')).toBe(true)
    expect(installationAudienceAllowed('hive-skills@alpha', 'alpha')).toBe(true)
    expect(installationAudienceAllowed('hive-registry', 'alpha')).toBe(true)
    for (const audience of ['hivemem', 'oathweave', 'hivemem@beta', 'hivemem@alpha-2', 'hivemem@alpha@alpha', '@alpha', 'Hivemem@alpha', 'hive mem@alpha', 'hivemem@', 'hive-registry@beta', 'alpha'])
      expect(installationAudienceAllowed(audience, 'alpha'), audience).toBe(false)
  })

  it('refuses iam:* permissions and foreign audiences of an installation, and leaves this server\'s own rows alone', () => {
    expect(installationGuardViolation({ installationId: null, audiences: ['oathweave'], permissions: ['iam:users:write'] })).toBeUndefined()
    expect(installationGuardViolation({ installationId: 'alpha', audiences: ['hivemem@alpha', 'hive-registry'], permissions: ['hivemem:memories:read', 'registry:sync:write'] })).toBeUndefined()
    expect(installationGuardViolation({ installationId: 'alpha', audiences: ['hivemem@alpha'], permissions: ['iam:audit:read'] })).toMatch(/iam:\*/)
    expect(installationGuardViolation({ installationId: 'alpha', audiences: ['hivemem@beta'], permissions: [] })).toMatch(/hivemem@beta/)
  })

  it('holds for every kind of stored policy, when written and when loaded', () => {
    const owned = { installationId: 'alpha' }
    const machine = { clientId: 'alpha_agent-server', audience: 'hivemem@alpha', permissions: ['hivemem:usage:read'], ...owned }
    const browser = { clientId: 'hivexui-agents--alpha', audience: 'hivexui@alpha', permissions: ['magnus:nodes:read'], ...owned }
    const exchange = { clientId: 'alpha_agent-server', audience: 'hivemem@alpha', permissions: ['hivemem:memories:read'], subjectAudiences: ['emberpath@alpha'], ...owned }
    expect(() => policyRegistry.checkMachineGrant(machine)).not.toThrow()
    expect(() => policyRegistry.checkBrowserPolicy(browser)).not.toThrow()
    expect(() => policyRegistry.checkTokenExchangeGrant(exchange)).not.toThrow()

    const breaking = {
      machineGrants: [
        { ...machine, permissions: ['iam:users:read'] },
        { ...machine, audience: 'oathweave' },
        { ...machine, audience: 'hivemem@beta' },
        { ...machine, audience: 'hivemem' },
      ],
      browserPolicies: [
        { ...browser, permissions: ['iam:users:read'] },
        { ...browser, audience: 'oathweave' },
        { ...browser, audience: 'hivexui@beta' },
      ],
      tokenExchangeGrants: [
        { ...exchange, permissions: ['iam:policy:write'] },
        { ...exchange, audience: 'oathweave' },
        { ...exchange, audience: 'hivemem@beta' },
        // It may not accept tokens addressed to another installation, or to this API, either.
        { ...exchange, subjectAudiences: ['emberpath@beta'] },
        { ...exchange, subjectAudiences: ['oathweave'] },
      ],
    }
    for (const row of breaking.machineGrants) expect(() => policyRegistry.checkMachineGrant(row)).toThrow(PolicyRefusedError)
    for (const row of breaking.browserPolicies) expect(() => policyRegistry.checkBrowserPolicy(row)).toThrow(PolicyRefusedError)
    for (const row of breaking.tokenExchangeGrants) expect(() => policyRegistry.checkTokenExchangeGrant(row)).toThrow(PolicyRefusedError)

    // An installation names only its own clients, when written and when loaded: not another
    // installation's, not a client of this server, not one the environment gives a policy.
    const foreign = {
      machineGrants: [{ ...machine, clientId: 'beta_agent-server' }, { ...machine, clientId: 'agent-server' }, { ...machine, clientId: 'alpha_' }, { ...machine, clientId: 'collector' }],
      tokenExchangeGrants: [{ ...exchange, clientId: 'beta_agent-server' }, { ...exchange, clientId: 'agent-server' }, { ...exchange, clientId: 'gateway' }],
    }
    for (const row of foreign.machineGrants) expect(() => policyRegistry.checkMachineGrant(row), row.clientId).toThrow(PolicyRefusedError)
    for (const row of foreign.tokenExchangeGrants) expect(() => policyRegistry.checkTokenExchangeGrant(row), row.clientId).toThrow(PolicyRefusedError)
    expect(policyRegistry.replaceDatabaseLayer(foreign)).toHaveLength(7)
    expect(policyRegistry.machineAudiences('collector')).toEqual(['collector-api'])
    // All stored policies of one kind for a client have one owner: the oldest row's.
    expect(policyRegistry.replaceDatabaseLayer({
      machineGrants: [machine, { clientId: machine.clientId, audience: 'archive', permissions: [] }, { clientId: 'shared', audience: 'archive', permissions: [] }, { ...machine, clientId: 'shared' }],
      tokenExchangeGrants: [{ clientId: exchange.clientId, audience: 'archive', permissions: ['archive:read'] }, exchange],
    })).toHaveLength(3)
    expect(policyRegistry.machineAudiences(machine.clientId)).toEqual(['hivemem@alpha'])
    expect(policyRegistry.machineAudiences('shared')).toEqual(['archive'])
    expect(Object.keys(policyRegistry.tokenExchangePolicy(exchange.clientId)!.audiences)).toEqual(['archive'])

    // An installation's browser client is exactly hivexui-agents--<its id>: it cannot take
    // another installation's (also one that has left), any other hivexui- name, and this server
    // cannot take an installation's either. Installation ids may contain '--'; the name is still
    // one installation's, because it must equal the whole id.
    const peopleBefore = { issuer: issuerForClient('hivexui-beta', 'native-identity'), permissions: browserPermissions('hivexui-beta', ['magnus:nodes:read']) }
    expect(peopleBefore).toEqual({ issuer: 'native-identity', permissions: ['magnus:nodes:read'] })
    const foreignBrowser = [
      { clientId: 'hivexui-beta', audience: 'hive-registry', permissions: [], installationId: 'alpha' },
      { clientId: 'hivexui-agents--beta', audience: 'hive-registry', permissions: [], installationId: 'alpha' },
      { clientId: 'hivexui-agents--alpha--x', audience: 'hive-registry', permissions: [], installationId: 'alpha' },
      { clientId: 'hivexui-agents--alpha', audience: 'hive-registry', permissions: [], installationId: 'alpha--x' },
      { clientId: 'hivexui-agents--alpha', audience: 'hivexui@alpha', permissions: [], installationId: null },
    ]
    for (const row of foreignBrowser) expect(() => policyRegistry.checkBrowserPolicy(row), JSON.stringify(row)).toThrow(PolicyRefusedError)
    expect(policyRegistry.replaceDatabaseLayer({ browserPolicies: foreignBrowser })).toHaveLength(5)
    expect(policyRegistry.browserClientIds()).toEqual(['hivexui-console'])
    // People's tokens for those clients are what they were.
    expect({ issuer: issuerForClient('hivexui-beta', 'native-identity'), permissions: browserPermissions('hivexui-beta', ['magnus:nodes:read']) }).toEqual(peopleBefore)
    expect(issuerForClient('hivexui-agents--beta', 'native-identity')).toBe('native-identity')
    expect(policyRegistry.checkBrowserPolicy({ clientId: 'hivexui-agents--alpha--x', audience: 'hive-registry', permissions: [], installationId: 'alpha--x' })).toMatchObject({ installationId: 'alpha--x' })
    expect(policyRegistry.checkBrowserPolicy({ clientId: 'hivexui-emberpath', audience: 'emberpath', permissions: [], installationId: null })).toMatchObject({ installationId: null })

    // The actors an installation's token-exchange policy lists are its own clients too.
    for (const actors of [['hive-router'], ['beta_agent'], ['alpha_runner', 'gateway'], ['oathweave-enrollment']]) {
      expect(() => policyRegistry.checkTokenExchangeGrant({ ...exchange, actors }), actors.join()).toThrow(/as actors/)
    }
    expect(policyRegistry.replaceDatabaseLayer({ tokenExchangeGrants: [{ ...exchange, actors: ['hive-router', 'beta_agent'] }] })).toHaveLength(1)
    expect(policyRegistry.databaseTokenExchangeParties()).toEqual([])
    expect(policyRegistry.checkTokenExchangeGrant({ ...exchange, actors: ['alpha_runner'] })).toMatchObject({ actors: ['alpha_runner'] })
    // This server's own rows may name any actor.
    expect(policyRegistry.checkTokenExchangeGrant({ clientId: 'relay-server', audience: 'archive', permissions: ['archive:read'], actors: ['beta_agent'] })).toMatchObject({ actors: ['beta_agent'] })

    // Rows that reached the tables some other way grant nothing.
    expect(policyRegistry.replaceDatabaseLayer(breaking)).toHaveLength(12)
    expect(policyRegistry.machineClientPolicy('alpha_agent-server')).toEqual({ ok: true, policy: undefined, source: undefined })
    expect(policyRegistry.machinePermissionCeiling('alpha_agent-server')).toEqual([])
    expect(policyRegistry.browserPolicy('hivexui-agents--alpha')).toBeUndefined()
    expect(policyRegistry.tokenExchangePolicy('alpha_agent-server')).toBeUndefined()

    // The same rows without an installation are this server's own: not subject to the guard.
    expect(policyRegistry.replaceDatabaseLayer({
      machineGrants: [{ ...machine, installationId: null, audience: 'oathweave', permissions: ['iam:users:read'] }],
      browserPolicies: [{ ...browser, clientId: 'hivexui-operator', installationId: null, audience: 'oathweave', permissions: ['iam:users:read'] }],
      tokenExchangeGrants: [{ ...exchange, installationId: null, audience: 'oathweave', permissions: ['iam:users:read'], subjectAudiences: ['oathweave'] }],
    })).toEqual([])
  })

  it('refuses malformed rows: wildcards, unknown fields, bad identifiers, lifetimes out of range', () => {
    const refused = policyRegistry.replaceDatabaseLayer({
      machineGrants: [
        { clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: ['*'] },
        { clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: [], lifetimeSeconds: 3601 },
        { clientId: 'agent server', audience: 'hive-registry', permissions: [] },
        { clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: [], installationId: 'Not Valid' },
        { clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: [], extra: true },
        { clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: undefined, issuer: 'https://identity.example.com' },
        'not a row',
      ],
      tokenExchangeGrants: [
        { clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: [] },
        { clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: ['registry:sync:write'], lifetimeSeconds: 901 },
        { clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: ['registry:sync:write'], subjectTokenTypes: ['id_token'] },
        { clientId: 'alpha_agent-server', audience: 'hive-registry', permissions: ['registry:sync:write'], actors: ['not a client'] },
      ],
    })
    expect(refused).toHaveLength(11)
    expect(policyRegistry.machineGrants('alpha_agent-server')).toEqual([])
    expect(policyRegistry.tokenExchangePolicy('alpha_agent-server')).toBeUndefined()
  })
})
