import { afterAll, expect, it, vi } from 'vitest'
import { generateKeyPair, exportJWK, decodeJwt, SignJWT } from 'jose'
// Machine policies are read when the token service loads, so they are set before it is imported.
const mocks = vi.hoisted(() => {
  process.env['IAM_MACHINE_CLIENT_POLICIES'] = JSON.stringify({
    'fixture-studio': { audience: 'fixture-resource', permissions: ['fixture-resource:act'], rotationOwner: 'fixture-owner', issuer: 'browser' },
    'fixture-native': { audience: 'fixture-api', permissions: ['fixture-api:read'], rotationOwner: 'fixture-owner' },
  })
  process.env['IAM_BROWSER_ISSUER'] = 'https://identity.example.com'
  return { keys: {} as { privateKey?: CryptoKey; jwks?: unknown } }
})
vi.mock('../db/client.js', () => ({ prisma: { session: { findFirst: vi.fn() } } }))
vi.mock('../config/env.js', () => ({ env: { JWT_ISSUER: 'native-identity', JWT_ACCESS_TTL: 3600 } }))
vi.mock('../utils/keys.js', () => ({ getPrivateKey: async () => mocks.keys.privateKey, getSigningKeyId: async () => 'fixture-signing', getPublishedSigningJwks: async () => mocks.keys.jwks }))
const { issueClientCredentialsToken, issuerForClientCredentials, userAudienceForClient, verifyAccessToken } = await import('./token-service.js')
const { issuerForClient } = await import('./browser-policies.js')
const pair = await generateKeyPair('RS256')
mocks.keys.privateKey = pair.privateKey
mocks.keys.jwks = { keys: [{ ...await exportJWK(pair.publicKey), kid: 'fixture-signing' }] }
afterAll(() => {
  delete process.env['IAM_MACHINE_CLIENT_POLICIES']
  delete process.env['IAM_BROWSER_ISSUER']
})

it('keeps client_credentials tokens on the native issuer unless the machine policy selects the browser issuer', async () => {
  expect(issuerForClientCredentials('fixture-native')).toBe('native-identity')
  expect(issuerForClientCredentials('fixture-studio')).toBe('https://identity.example.com')
  expect(issuerForClientCredentials('unlisted-client')).toBe('native-identity')

  const studio = await issueClientCredentialsToken('fixture-studio', 'Fixture studio', 'fixture-resource:act fixture-api:read')
  expect(decodeJwt(studio)).toMatchObject({ iss: 'https://identity.example.com', aud: 'fixture-resource', sub: 'fixture-studio', clientId: 'fixture-studio', actorType: 'SERVICE_ACCOUNT', permissions: ['fixture-resource:act'] })
  expect(await verifyAccessToken(studio)).toMatchObject({ clientId: 'fixture-studio', actorType: 'SERVICE_ACCOUNT' })

  const native = await issueClientCredentialsToken('fixture-native', 'Fixture native', 'fixture-api:read')
  expect(decodeJwt(native)).toMatchObject({ iss: 'native-identity', aud: 'fixture-api' })
  expect(await verifyAccessToken(native)).toMatchObject({ clientId: 'fixture-native' })
})

it('refuses a client_credentials token whose issuer is not the one its policy selects', async () => {
  const now = Math.floor(Date.now() / 1000)
  const forged = (clientId: string, issuer: string) => new SignJWT({ actorType: 'SERVICE_ACCOUNT', clientId, token_type: 'access', roles: [], permissions: [] })
    .setProtectedHeader({ alg: 'RS256', kid: 'fixture-signing' }).setSubject(clientId).setIssuer(issuer).setIssuedAt(now).setExpirationTime(now + 300).setJti('fixture-token').sign(pair.privateKey)
  await expect(verifyAccessToken(await forged('fixture-studio', 'native-identity'))).rejects.toThrow(/issuer/)
  await expect(verifyAccessToken(await forged('fixture-native', 'https://identity.example.com'))).rejects.toThrow(/issuer/)
})

it('leaves a token asked for without an audience exactly as it was, whatever is stored', async () => {
  const { policyRegistry } = await import('./policy-registry.js')
  const claimsOf = async () => {
    const { iat, exp, jti, ...claims } = decodeJwt(await issueClientCredentialsToken('fixture-native', 'Fixture native', 'fixture-api:read fixture-memory:read'))
    return { claims, lifetime: Number(exp) - Number(iat), jti: typeof jti }
  }
  const before = await claimsOf()
  expect(before).toEqual({
    claims: { actorType: 'SERVICE_ACCOUNT', clientId: 'fixture-native', clientName: 'Fixture native', token_type: 'access', scope: 'fixture-api:read fixture-memory:read', roles: [], permissions: ['fixture-api:read'], sub: 'fixture-native', iss: 'native-identity', aud: 'fixture-api' },
    lifetime: 900,
    jti: 'string',
  })
  try {
    expect(policyRegistry.replaceDatabaseLayer({ machineGrants: [{ clientId: 'fixture-native', audience: 'fixture-memory@alpha', permissions: ['fixture-memory:read'], lifetimeSeconds: 120 }] })).toEqual([])
    expect(await claimsOf()).toEqual(before)
    // Naming its own audience changes nothing either.
    const named = decodeJwt(await issueClientCredentialsToken('fixture-native', 'Fixture native', 'fixture-api:read fixture-memory:read', 'fixture-api'))
    expect(named).toMatchObject(before.claims)
    expect(Number(named.exp) - Number(named.iat)).toBe(900)
  } finally {
    policyRegistry.clearDatabaseLayer()
  }
})

it('issues a token for a stored audience grant on the issuer of its client, and verifies it', async () => {
  const { policyRegistry } = await import('./policy-registry.js')
  try {
    expect(policyRegistry.replaceDatabaseLayer({
      machineGrants: [
        { clientId: 'fixture-native', audience: 'fixture-memory@alpha', permissions: ['fixture-memory:read'], lifetimeSeconds: 120 },
        { clientId: 'fixture-studio', audience: 'fixture-memory@alpha', permissions: ['fixture-memory:act'], issuer: 'browser' },
        // A client with no machine policy in the environment, on the browser issuer by its grant.
        { clientId: 'alpha_fixture-stored', audience: 'fixture-memory@alpha', permissions: ['fixture-memory:read'], issuer: 'browser', installationId: 'alpha' },
      ],
    })).toEqual([])

    const native = await issueClientCredentialsToken('fixture-native', 'Fixture native', 'fixture-api:read fixture-memory:read', 'fixture-memory@alpha')
    const claims = decodeJwt(native)
    // The permissions of that grant only: the client's own audience lends it nothing.
    expect(claims).toMatchObject({ iss: 'native-identity', aud: 'fixture-memory@alpha', sub: 'fixture-native', clientId: 'fixture-native', actorType: 'SERVICE_ACCOUNT', permissions: ['fixture-memory:read'] })
    expect(Number(claims.exp) - Number(claims.iat)).toBe(120)
    expect(await verifyAccessToken(native)).toMatchObject({ clientId: 'fixture-native', aud: 'fixture-memory@alpha' })

    const studio = await issueClientCredentialsToken('fixture-studio', 'Fixture studio', 'fixture-resource:act fixture-memory:act', 'fixture-memory@alpha')
    expect(decodeJwt(studio)).toMatchObject({ iss: 'https://identity.example.com', aud: 'fixture-memory@alpha', permissions: ['fixture-memory:act'] })
    expect(await verifyAccessToken(studio)).toMatchObject({ clientId: 'fixture-studio' })

    expect(issuerForClientCredentials('alpha_fixture-stored')).toBe('https://identity.example.com')
    const stored = await issueClientCredentialsToken('alpha_fixture-stored', 'Fixture stored', 'fixture-memory:read')
    expect(decodeJwt(stored)).toMatchObject({ iss: 'https://identity.example.com', aud: 'fixture-memory@alpha', permissions: ['fixture-memory:read'] })
    expect(await verifyAccessToken(stored)).toMatchObject({ clientId: 'alpha_fixture-stored' })

    // No grant, no token; and nothing is signed for an audience that was not granted.
    await expect(issueClientCredentialsToken('fixture-native', 'Fixture native', 'fixture-memory:read', 'fixture-memory@beta')).rejects.toMatchObject({ code: 'INVALID_TARGET' })
    // A client with no audience at all has nothing to choose from: the field is ignored, as it always was.
    expect(decodeJwt(await issueClientCredentialsToken('unlisted-client', 'Unlisted', undefined, 'fixture-api'))['aud']).toBeUndefined()

    // Once the grant is gone the client is on the native issuer again, so its old token no longer verifies.
    policyRegistry.clearDatabaseLayer()
    expect(issuerForClientCredentials('alpha_fixture-stored')).toBe('native-identity')
    await expect(verifyAccessToken(stored)).rejects.toThrow(/issuer/)
    expect(await verifyAccessToken(native)).toMatchObject({ clientId: 'fixture-native' })
  } finally {
    policyRegistry.clearDatabaseLayer()
  }
})

it('never lets a stored audience grant change the audience or the issuer of a person\'s token', async () => {
  const { policyRegistry } = await import('./policy-registry.js')
  const { prisma } = await import('../db/client.js')
  vi.mocked(prisma.session.findFirst).mockResolvedValue({ id: 'session-1' } as never)
  const sign = (claims: Record<string, unknown>) => new SignJWT({ token_type: 'access', roles: [], permissions: [], ...claims })
    .setProtectedHeader({ alg: 'RS256', kid: 'fixture-signing' }).setIssuedAt().setExpirationTime('5m').setJti('fixture-jti').sign(mocks.keys.privateKey!)
  /** A person's token for a relying party, as the authorization code grant issues it. */
  const personToken = (clientId: string, iss: string) => sign({ actorType: 'USER', sub: 'person-1', sessionId: 'session-1', clientId, iss, aud: userAudienceForClient(clientId) })
  const before = { audience: userAudienceForClient('alpha_party'), issuer: issuerForClient('alpha_party', 'native-identity') }
  expect(before).toEqual({ audience: 'alpha_party', issuer: 'native-identity' })
  try {
    // The audience variant: a grant of the Registry audience; the issuer variant: a grant on the browser issuer.
    expect(policyRegistry.replaceDatabaseLayer({
      machineGrants: [
        { clientId: 'alpha_party', audience: 'hive-registry', permissions: ['registry:sync:write'], issuer: 'browser', installationId: 'alpha' },
        { clientId: 'relying-party', audience: 'hive-registry', permissions: ['registry:sync:write'], issuer: 'browser' },
      ],
    })).toEqual([])
    for (const clientId of ['alpha_party', 'relying-party']) {
      // The person's token is still for the client alone, on the native issuer.
      expect(userAudienceForClient(clientId)).toBe(clientId)
      expect(issuerForClient(clientId, 'native-identity')).toBe('native-identity')
      expect(await verifyAccessToken(await personToken(clientId, 'native-identity'))).toMatchObject({ clientId, aud: clientId, sub: 'person-1' })
      // One that claims the browser issuer, as the grant would have had it, is refused.
      await expect(verifyAccessToken(await personToken(clientId, 'https://identity.example.com'))).rejects.toThrow(/issuer/)
      // The grant does what it is for: the client's own token, for that audience, on that issuer.
      const own = await issueClientCredentialsToken(clientId, clientId, 'registry:sync:write')
      expect(decodeJwt(own)).toMatchObject({ iss: 'https://identity.example.com', aud: 'hive-registry', sub: clientId, actorType: 'SERVICE_ACCOUNT' })
      expect(await verifyAccessToken(own)).toMatchObject({ clientId })
      // A client's own token on the native issuer is not what its grants say.
      await expect(verifyAccessToken(await sign({ actorType: 'SERVICE_ACCOUNT', sub: clientId, clientId, iss: 'native-identity', aud: 'hive-registry' }))).rejects.toThrow(/issuer/)
    }
  } finally {
    policyRegistry.clearDatabaseLayer()
  }
  expect({ audience: userAudienceForClient('alpha_party'), issuer: issuerForClient('alpha_party', 'native-identity') }).toEqual(before)
})
