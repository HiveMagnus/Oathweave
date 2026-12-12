import { browserAccessLifetime, browserIssuer, issuerForClient, browserPermissions } from './browser-policies.js'
import { clientCredentialsPolicy, type ClientCredentialsPolicy } from './client-policies.js'
import { policyRegistry } from './policy-registry.js'
import { assertLinkedEnrollmentDelegation } from './enrollment-delegation-policy.js'
import { createLocalJWKSet, decodeJwt, SignJWT, jwtVerify, type JWTPayload } from 'jose'
import { nanoid } from 'nanoid'
import { createHash } from 'node:crypto'
import { sha256Hex } from '@hivemagnus/hive-common/secrets'
import { prisma } from '../db/client.js'
import type { Prisma } from '../db/generated/index.js'
import { env } from '../config/env.js'
import {
  getPrivateKey,
  getPublishedSigningJwks,
  getSigningKeyId,
} from '../utils/keys.js'
import { createSession, revokeSession } from '../services/session-service.js'
import { logAuditEvent } from './audit-service.js'
import { isActorClaim, usesRetiredClient } from './actor-claim.js'
import { userTokenGrants } from './effective-grants.js'
import { accessTokenCriticalHeaders, expandAccessTokenGrants, signAccessToken } from './access-token-grants.js'
import { INSTALLATION_CLAIM } from './installation-access.js'
import { REFRESH_RETRY_GRACE_SECONDS, RefreshGraceStore } from './refresh-grace.js'
import { installationBrowserAccess, isInstallationBrowserClient, requireInstallationBrowserScope, type InstallationBrowserAccess } from './installation-browser.js'
import { ApiError } from '../types/index.js'
import type { TokenPair } from '../types/index.js'

export interface AccessTokenPayload extends JWTPayload {
  sub: string
  actorType: string
  email?: string
  username?: string
  roles: string[]
  permissions: string[]
  sessionId?: string
  clientId?: string
  jti: string
}

const hashToken = sha256Hex

/**
 * The client_credentials policy of a client from the policy registry (policy-registry.ts). With
 * no `audience` it is the client's own policy, as before: its environment policy, or its only
 * stored grant. With one it is the policy granting exactly that audience; a client that has no
 * such grant is refused (RFC 8707 `invalid_target`).
 */
function machinePolicy(clientId: string, audience?: string): ClientCredentialsPolicy | undefined {
  if (audience === undefined) return policyRegistry.defaultMachineClientPolicy(clientId)
  const resolved = policyRegistry.machineClientPolicy(clientId, audience)
  if (!resolved.ok) throw new ApiError(400, 'INVALID_TARGET', 'This client has no grant for that audience')
  return resolved.policy
}

/** Every permission a client_credentials token for this client could ever carry, for any audience. */
export function clientCredentialsPermissionCeiling(clientId: string): string[] {
  return policyRegistry.machinePermissionCeiling(clientId)
}

export function permissionsForClientCredentials(clientId: string, scope?: string, audience?: string): string[] {
  if (!scope) return []
  const ceiling = new Set(machinePolicy(clientId, audience)?.permissions ?? [])
  return scope.split(/\s+/).map((entry) => entry.trim()).filter((permission) => permission && ceiling.has(permission))
}

/**
 * The audience a client's policy names: its browser policy's, else its environment machine
 * policy's. Stored audience grants are left out on purpose: they are for the client's own
 * client_credentials tokens, and a person's token for that client must not gain their audience.
 */
export function audienceForClient(clientId?: string): string | undefined {
  const browser = clientId ? policyRegistry.browserPolicy(clientId) : undefined
  if (browser) return browser.audience
  return clientId ? clientCredentialsPolicy(clientId)?.audience : undefined
}

/**
 * `aud` of a person's access token. A client with a browser or machine client policy that names
 * an audience gets that audience, as before; a token issued to any other client (a relying
 * party's authorization code or device grant) is for that client alone, so it cannot be replayed
 * at a suite product. Native sign-in tokens (no client) carry no `aud`. Whether a token may call
 * Oathweave's own API is decided by its client in middleware/auth.ts, not by this claim.
 */
export function userAudienceForClient(clientId?: string): string | undefined {
  if (!clientId) return undefined
  return audienceForClient(clientId) ?? clientId
}

/** Native unless the client's machine policy (environment, else its stored grants) selects the browser issuer. */
export function issuerForClientCredentials(clientId: string): string {
  return policyRegistry.machineIssuer(clientId) === 'browser' ? browserIssuer(env.JWT_ISSUER) : env.JWT_ISSUER
}

/**
 * The `iss` a presented access token must carry. A token is checked against its client's issuer
 * (environment layer). Only a client's own client_credentials token, when stored grants decide
 * that client's issuer, is checked against those grants.
 */
function expectedIssuer(access: AccessTokenPayload, payload: JWTPayload): string {
  const own = access.clientId !== undefined && access.actorType === 'SERVICE_ACCOUNT' && access.sub === access.clientId && access.sessionId === undefined && payload['act'] === undefined
  if (own && policyRegistry.storedMachineIssuer(access.clientId!) !== undefined) return issuerForClientCredentials(access.clientId!)
  return issuerForClient(access.clientId, env.JWT_ISSUER)
}

export function lifetimeForClientCredentials(clientId: string, audience?: string): number {
  return Math.min(env.JWT_ACCESS_TTL, machinePolicy(clientId, audience)?.lifetimeSeconds ?? env.JWT_ACCESS_TTL)
}

export function clientCredentialsTokenProfile(
  clientId: string,
  clientName: string,
  scope?: string,
  /** The `audience` the client asked for; its own audience when undefined. */
  requestedAudience?: string,
): {
  claims: JWTPayload & { roles: string[]; permissions: string[] }
  audience?: string
} {
  // Without an audience, or when the client has none to choose from (the field is then ignored,
  // as it always was), the token carries the client's own audience.
  const named = requestedAudience !== undefined && policyRegistry.machineAudiences(clientId).length > 0
  const audience = named ? machinePolicy(clientId, requestedAudience)?.audience : policyRegistry.browserPolicy(clientId)?.audience ?? machinePolicy(clientId)?.audience
  return {
    claims: {
      actorType: 'SERVICE_ACCOUNT',
      clientId,
      clientName,
      token_type: 'access',
      scope,
      roles: [],
      permissions: permissionsForClientCredentials(clientId, scope, requestedAudience),
    },
    ...(audience !== undefined ? { audience } : {}),
  }
}

export async function issueTokenPair(
  userId: string,
  email: string,
  username: string,
  roles: string[],
  permissions: string[],
  sessionId: string,
  ipAddress?: string,
  clientId?: string,
  userAgent?: string,
  /** The session's hard expiry: the refresh token never outlives it. */
  refreshNotAfter?: Date,
  /** The OAuth scope granted (authorization code, refresh); the tokens carry and keep it. */
  scope?: string,
): Promise<TokenPair> {
  const installation = isInstallationBrowserClient(clientId) ? await installationBrowserAccess(userId, clientId) : undefined
  const prepared = await prepareTokenPair(userId, email, username, roles, permissions, sessionId, ipAddress, clientId, userAgent, refreshNotAfter, scope, prisma, installation)
  await prisma.refreshToken.create({ data: prepared.data })
  return prepared.pair
}

async function prepareTokenPair(
  userId: string,
  email: string,
  username: string,
  roles: string[],
  permissions: string[],
  sessionId: string,
  ipAddress?: string,
  clientId?: string,
  userAgent?: string,
  refreshNotAfter?: Date,
  scope?: string,
  database: Pick<Prisma.TransactionClient, 'session'> = prisma,
  installation?: InstallationBrowserAccess,
) {
  if (installation) requireInstallationBrowserScope(scope)
  const privateKey = await getPrivateKey()
  const signingKeyId = await getSigningKeyId()
  const now = Math.floor(Date.now() / 1000)

  const accessLifetime = browserAccessLifetime(clientId, env.JWT_ACCESS_TTL)
  const browserSession = clientId && policyRegistry.browserPolicy(clientId)
    ? await database.session.findUnique({where:{id:sessionId},select:{createdAt:true,stepUpVerifiedAt:true}}) : null
  const authTime = browserSession ? Math.floor((browserSession.stepUpVerifiedAt ?? browserSession.createdAt).getTime()/1000) : undefined
  const audience = installation?.audience ?? userAudienceForClient(clientId)
  const accessToken = await signAccessToken({
    actorType: 'USER',
    ...(authTime !== undefined ? {auth_time:authTime} : {}),
    email,
    username,
    // Product authorization is based on the scoped permissions. Some product roles are
    // aliases for unrestricted access, so never emit a role name on a scoped browser token.
    roles: installation ? [] : roles,
    permissions: installation?.permissions ?? (clientId ? browserPermissions(clientId, permissions) : permissions),
    ...(installation ? { hive_installation: installation.installationId } : {}),
    sessionId,
    ...(clientId ? { clientId } : {}),
    ...(scope ? { scope } : {}),
    sub: userId,
    iss: issuerForClient(clientId, env.JWT_ISSUER),
    ...(audience ? { aud: audience } : {}),
    iat: now,
    exp: now + accessLifetime,
    jti: nanoid(),
  }, privateKey, signingKeyId)

  const rawRefreshToken = nanoid(64)
  const refreshTokenHash = hashToken(rawRefreshToken)

  return {
    data: {
      userId,
      sessionId,
      tokenHash: refreshTokenHash,
      ipAddress: ipAddress ?? null,
      clientId: clientId ?? null,
      scope: scope ?? null,
      userAgent: userAgent ?? null,
      expiresAt: new Date(
        Math.min(Date.now() + env.JWT_REFRESH_TTL * 1000, refreshNotAfter?.getTime() ?? Infinity),
      ),
    },
    pair: {
      accessToken,
      refreshToken: rawRefreshToken,
      sessionId,
      expiresIn: accessLifetime,
    },
  }
}

export async function issueServiceAccountToken(
  saId: string,
  clientId: string,
  roles: string[],
  permissions: string[],
): Promise<string> {
  const privateKey = await getPrivateKey()
  const signingKeyId = await getSigningKeyId()
  const now = Math.floor(Date.now() / 1000)

  return signAccessToken({
    actorType: 'SERVICE_ACCOUNT',
    clientId,
    roles,
    permissions,
    sub: saId,
    iss: env.JWT_ISSUER,
    iat: now,
    exp: now + env.JWT_ACCESS_TTL,
    jti: nanoid(),
  }, privateKey, signingKeyId)
}

/**
 * Issue a client_credentials access token (no user context).
 */
export async function issueClientCredentialsToken(
  clientId: string,
  clientName: string,
  scope?: string,
  /** The `audience` the client asked for (one of its grants); its own audience when undefined. */
  audience?: string,
  installationId?: string,
): Promise<string> {
  const privateKey = await getPrivateKey()
  const signingKeyId = await getSigningKeyId()
  const now = Math.floor(Date.now() / 1000)
  const profile = clientCredentialsTokenProfile(clientId, clientName, scope, audience)

  return signAccessToken({
    ...profile.claims,
    ...(installationId ? { [INSTALLATION_CLAIM]: installationId } : {}),
    sub: clientId,
    iss: issuerForClientCredentials(clientId),
    ...(profile.audience ? { aud: profile.audience } : {}),
    iat: now,
    exp: now + Math.min(lifetimeForClientCredentials(clientId, audience), installationId ? 900 : Infinity),
    jti: nanoid(),
  }, privateKey, signingKeyId)
}

/** The space-separated tokens of an OAuth scope. */
export function scopeTokens(scope: string | null | undefined): string[] {
  return (scope ?? '').split(/\s+/).filter(Boolean)
}

export interface IdTokenContext {
  /** Session the tokens belong to: the `sid` claim, which RP-initiated logout ends. */
  sessionId?: string | undefined
  /** When the user last authenticated: the `auth_time` claim. */
  authTime?: Date | undefined
  /** Granted scope. Without it every standard claim is included, as before scopes were honoured. */
  scope?: string | undefined
}

/**
 * Issue an OIDC id_token: sub, aud, iss, iat, exp, auth_time, sid, nonce and at_hash, plus the
 * `profile` claims (preferred_username, name) and `email` claims (email, email_verified) the
 * granted scope asks for (OpenID Connect Core §5.4). Oathweave does not verify addresses, so
 * `email_verified` is false.
 */
export async function issueIdToken(
  userId: string,
  email: string,
  username: string,
  displayName: string,
  clientId: string,
  nonce?: string,
  accessToken?: string,
  context: IdTokenContext = {},
): Promise<string> {
  const privateKey = await getPrivateKey()
  const signingKeyId = await getSigningKeyId()
  const now = Math.floor(Date.now() / 1000)
  const scopes = context.scope === undefined ? undefined : scopeTokens(context.scope)

  const claims: Record<string, unknown> = {
    ...(!scopes || scopes.includes('profile') ? { preferred_username: username, name: displayName } : {}),
    ...(!scopes || scopes.includes('email') ? { email, email_verified: false } : {}),
  }
  if (context.authTime) claims['auth_time'] = Math.floor(context.authTime.getTime() / 1000)
  if (context.sessionId) claims['sid'] = context.sessionId

  if (nonce) claims['nonce'] = nonce

  // at_hash: left half of SHA-256 of the access token (RFC 3.1.3.6)
  if (accessToken) {
    const hash = createHash('sha256').update(accessToken).digest()
    claims['at_hash'] = hash.subarray(0, hash.length / 2).toString('base64url')
  }

  return new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: signingKeyId })
    .setSubject(userId)
    .setAudience(clientId)
    .setIssuer(issuerForClient(clientId, env.JWT_ISSUER))
    .setIssuedAt(now)
    .setExpirationTime(now + browserAccessLifetime(clientId, env.JWT_ACCESS_TTL))
    .setJti(nanoid())
    .sign(privateKey)
}

export async function verifyAccessToken(token: string): Promise<AccessTokenPayload> {
  const verificationKeys = createLocalJWKSet(await getPublishedSigningJwks())
  try {
    const verified = await jwtVerify(token, verificationKeys, {
      algorithms: ['RS256'],
      crit: accessTokenCriticalHeaders,
      issuer: policyRegistry.acceptedIssuers(env.JWT_ISSUER),
    })
    const payload = expandAccessTokenGrants(verified.payload, verified.protectedHeader)
    // The same key signs the sign-in challenge, the authorization ticket and the browser session
    // cookie. Each states its `purpose`; an access token states none, so none of them can be
    // presented as one, whatever other claims it carries.
    if (payload['purpose'] !== undefined) throw new Error('Not an access token')
    const access = payload as AccessTokenPayload
    if (usesRetiredClient(access.clientId, payload['act'])) throw new Error('Retired client')
    if (payload.iss !== expectedIssuer(access, payload)) throw new Error('Access-token issuer does not match its client')
    const browserPolicy = access.clientId ? policyRegistry.browserPolicy(access.clientId) : undefined
    if (isInstallationBrowserClient(access.clientId)) {
      if (access.actorType !== 'USER' || !access.sessionId || payload.act !== undefined || typeof payload.aud !== 'string') {
        throw new Error('Invalid Agent server browser token')
      }
      requireInstallationBrowserScope(typeof payload.scope === 'string' ? payload.scope : undefined)
      const installation = await installationBrowserAccess(access.sub, access.clientId, payload.aud)
      if (payload.hive_installation !== installation.installationId) throw new Error('Invalid resource audience')
      if (!Array.isArray(access.roles) || access.roles.length !== 0 || !Array.isArray(access.permissions) ||
          access.permissions.some(permission => !installation.permissions.includes(permission))) {
        throw new Error('Agent server browser permissions changed')
      }
    } else if (browserPolicy && payload.aud !== browserPolicy.audience) {
      throw new Error('Invalid resource audience')
    }
    if (access.clientId === 'oathweave-enrollment') {
      if (payload.delegationVersion !== 1 || typeof payload.aud !== 'string' ||
        access.actorType !== 'USER' || !access.sessionId || !access.jti ||
        typeof payload.iat !== 'number' || typeof payload.exp !== 'number' ||
        payload.exp <= payload.iat || payload.exp - payload.iat > 60) {
        throw new Error('Invalid enrollment delegation')
      }
      if (payload[INSTALLATION_CLAIM] !== undefined || payload.aud.includes('@')) {
        await assertLinkedEnrollmentDelegation(payload)
      } else if (!policyRegistry.enrollmentDelegationAudiences().includes(payload.aud)) {
        throw new Error('Invalid enrollment delegation')
      }
    }
    // A delegated token's actor chain must be one Oathweave issues (token-exchange.ts).
    if (payload['act'] !== undefined && !isActorClaim(payload['act'])) throw new Error('Invalid actor claim')
    if (!access.sub || !access.actorType || !Array.isArray(access.roles) || !Array.isArray(access.permissions)) {
      throw new Error('Required access-token claims are missing')
    }
    if (access.sessionId) {
      const session = await prisma.session.findFirst({
        where: {
          id: access.sessionId,
          userId: access.sub,
          revokedAt: null,
          expiresAt: { gt: new Date() },
          user: { active: true },
        },
        select: { id: true },
      })
      if (!session) throw new Error('Access-token session is inactive or revoked')
    }
    return access
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid token'
    throw new ApiError(401, 'INVALID_TOKEN', msg)
  }
}

export interface RefreshClientContext {
  /** True when the token request authenticated its client with the client's secret. */
  clientAuthenticated?: boolean
  /** A resource requested by an installation browser client. Other clients keep their original audience. */
  audience?: string | undefined
}

function invalidRefreshToken(message = 'Refresh token is invalid or expired'): ApiError {
  return new ApiError(401, 'INVALID_REFRESH_TOKEN', message)
}

/**
 * A refresh token that was already rotated or revoked was presented again. Either its rightful
 * client or whoever copied it is replaying it, and the server cannot tell which, so the session
 * (and with it every refresh token of the family) is revoked (RFC 9700 §4.14.2).
 */
async function revokeReplayedRefreshSession(
  token: { userId: string; sessionId: string | null; clientId: string | null },
  ipAddress?: string,
): Promise<void> {
  if (!token.sessionId) return
  const live = await prisma.session.findFirst({
    where: { id: token.sessionId, userId: token.userId, revokedAt: null },
    select: { id: true },
  })
  if (!live) return
  await revokeSession(token.sessionId, undefined, { reason: 'refresh_reuse' })
  await logAuditEvent({
    eventType: 'token.refresh_reuse',
    category: 'TOKEN',
    actorId: token.userId,
    actorType: 'USER',
    ipAddress,
    action: 'refresh_token_reuse',
    outcome: 'DENIED',
    detail: { sessionId: token.sessionId, clientId: token.clientId, sessionRevoked: true },
    source: 'iam-api',
  })
}

const refreshGrace = new RefreshGraceStore(async () => (await import('../queue/audit-queue.js')).redisConnection, env.REDIS_PREFIX)

type StoredRefreshToken = NonNullable<Awaited<ReturnType<typeof prisma.refreshToken.findUnique>>>

/**
 * Everything a refresh must pass besides the token being live: its client binding and client
 * authentication, its session, and its user. Returns the user and the session's hard expiry.
 */
async function assertRefreshAllowed(
  existing: StoredRefreshToken,
  clientId: string | undefined,
  context: RefreshClientContext,
  now: Date,
): Promise<{
  user: { id: string; email: string; username: string }
  sessionExpiresAt: Date | undefined
  installation: InstallationBrowserAccess | undefined
}> {
  // Token binding: the clientId must match if the original token was bound.
  if (existing.clientId && existing.clientId !== clientId) {
    throw new ApiError(401, 'TOKEN_BINDING_MISMATCH', 'Refresh token was issued to a different client')
  }
  if (existing.clientId) {
    const client = await prisma.client.findUnique({
      where: { id: existing.clientId },
      select: { active: true, clientType: true, grantTypes: true },
    })
    if (existing.clientId === 'hive-router' || !client || !client.active) throw new ApiError(401, 'INVALID_CLIENT', 'Unknown or inactive client')
    // RFC 6749 §6: a confidential client authenticates to refresh.
    if (client.clientType !== 'public' && context.clientAuthenticated !== true) {
      throw new ApiError(401, 'INVALID_CLIENT', 'Client authentication required: this confidential client must send its client secret')
    }
    if (!parseGrantTypes(client.grantTypes).includes('refresh_token')) {
      throw new ApiError(400, 'UNAUTHORIZED_CLIENT', 'Client is not authorized for the refresh_token grant')
    }
  }

  // A refresh token dies with its session. Paths that revoke only the session row
  // (administrator password resets, browser sign-out) must not leave a token that
  // keeps minting access tokens which offline verifiers still accept. Rotation never
  // extends a session past its hard expiry.
  let sessionExpiresAt: Date | undefined
  if (existing.sessionId) {
    const session = await prisma.session.findUnique({
      where: { id: existing.sessionId },
      select: { userId: true, revokedAt: true, expiresAt: true },
    })
    if (!session || session.userId !== existing.userId || session.revokedAt) {
      throw invalidRefreshToken('Refresh token session has been revoked')
    }
    if (session.expiresAt <= now) throw invalidRefreshToken('Refresh token session has expired')
    sessionExpiresAt = session.expiresAt
  }

  const user = await prisma.user.findUnique({
    where: { id: existing.userId },
    select: { id: true, email: true, username: true, active: true },
  })
  if (!user || !user.active) {
    throw new ApiError(401, 'USER_INACTIVE', 'User account is disabled')
  }
  const boundClient = existing.clientId ?? undefined
  const installation = isInstallationBrowserClient(boundClient)
    ? await installationBrowserAccess(user.id, boundClient, context.audience)
    : undefined
  if (installation && !sessionExpiresAt) throw invalidRefreshToken('Agent server refresh requires a browser session')
  return { user, sessionExpiresAt, installation }
}

/**
 * A consumed token sent again inside the retry window gets the pair its rotation issued, provided
 * that successor is still unused and every refresh check still passes. Null when none of that
 * holds: the caller then treats the request as a replay.
 */
async function successorForRetry(
  rawToken: string,
  existing: StoredRefreshToken,
  clientId: string | undefined,
  context: RefreshClientContext,
  now: Date,
): Promise<TokenPair | null> {
  if (!existing.revokedAt || now.getTime() - existing.revokedAt.getTime() > REFRESH_RETRY_GRACE_SECONDS * 1000) return null
  const pair = await refreshGrace.recall(rawToken, now.getTime())
  if (!pair) return null
  const successor = await prisma.refreshToken.findUnique({
    where: { tokenHash: hashToken(pair.refreshToken) },
    select: { revokedAt: true, expiresAt: true },
  })
  // Once the successor has been used or revoked the client has moved on: this is a replay.
  if (!successor || successor.revokedAt || successor.expiresAt <= now) return null
  // A cross-resource request cannot receive a previous response for another audience. The
  // browser must serialize rotations and use its current credential for the next product.
  if (isInstallationBrowserClient(existing.clientId ?? undefined)) {
    const { installation } = await assertRefreshAllowed(existing, clientId, context, now)
    const issued = decodeJwt(pair.accessToken)
    if (!installation || issued.aud !== installation.audience ||
        !Array.isArray(issued.permissions) || issued.permissions.some(permission => !installation.permissions.includes(permission))) {
      throw invalidRefreshToken('Use the current refresh token to select a different Agent server resource')
    }
  } else {
    try {
      await assertRefreshAllowed(existing, clientId, context, now)
    } catch {
      return null
    }
  }
  await logAuditEvent({
    eventType: 'token.refresh_retry',
    category: 'TOKEN',
    actorId: existing.userId,
    actorType: 'USER',
    action: 'refresh_token_retry',
    outcome: 'SUCCESS',
    detail: { sessionId: existing.sessionId, clientId: existing.clientId },
    source: 'iam-api',
  })
  return pair
}

export async function rotateRefreshToken(
  rawToken: string,
  ipAddress?: string,
  clientId?: string,
  userAgent?: string,
  context: RefreshClientContext = {},
): Promise<TokenPair> {
  const hash = hashToken(rawToken)
  const now = new Date()

  const existing = await prisma.refreshToken.findUnique({ where: { tokenHash: hash } })
  if (!existing) throw invalidRefreshToken()
  if (existing.revokedAt) {
    if (isInstallationBrowserClient(existing.clientId ?? undefined)) await assertRefreshAllowed(existing, clientId, context, now)
    const retried = await successorForRetry(rawToken, existing, clientId, context, now)
    if (retried) return retried
    await revokeReplayedRefreshSession(existing, ipAddress)
    throw invalidRefreshToken()
  }
  if (existing.expiresAt <= now) throw invalidRefreshToken()

  // Every check runs before the token is consumed, so a request that fails one of them (another
  // client's id, a missing client secret) does not burn the rightful holder's token.
  const { user, sessionExpiresAt, installation } = await assertRefreshAllowed(existing, clientId, context, now)
  const { roles, permissions } = installation ? { roles: [], permissions: [] } : await userTokenGrants(user.id)
  // Use the stored client binding and, for an installation, its freshly checked resource grant.
  const prepare = (sessionId: string, database?: Pick<Prisma.TransactionClient, 'session'>) => prepareTokenPair(
    user.id, user.email, user.username, roles, permissions, sessionId,
    ipAddress, existing.clientId ?? undefined, userAgent, sessionExpiresAt, existing.scope ?? undefined, database, installation,
  )
  // Existing sessions can sign before opening a transaction. An orphaned legacy credential
  // gets its real session inside the transaction, so any signing failure rolls consumption back.
  const prepared = existing.sessionId ? await prepare(existing.sessionId) : undefined
  const pair = await prisma.$transaction(async (tx) => {
    const consumed = await tx.refreshToken.updateMany({
      where: { tokenHash: hash, revokedAt: null, expiresAt: { gt: now } },
      data: { revokedAt: now },
    })
    if (consumed.count === 0) return null
    let successor = prepared
    if (!successor) {
      const { sessionId } = await createSession(user.id, ipAddress, undefined, tx)
      successor = await prepare(sessionId, tx)
    }
    await tx.refreshToken.create({ data: successor.data })
    return successor.pair
  })
  if (!pair) {
    // A concurrent request rotated it first: answer with that request's successor once it exists.
    for (let attempt = 0; attempt < 20; attempt++) {
      await new Promise((resolve) => setTimeout(resolve, 100))
      const current = await prisma.refreshToken.findUnique({ where: { tokenHash: hash } })
      const retried = current && (await successorForRetry(rawToken, current, clientId, context, new Date()))
      if (retried) return retried
    }
    throw invalidRefreshToken()
  }

  await refreshGrace.remember(rawToken, pair, now.getTime())
  return pair
}

function parseGrantTypes(value: unknown): string[] {
  try {
    const parsed: unknown = typeof value === 'string' ? JSON.parse(value) : value
    return Array.isArray(parsed) ? parsed.filter((entry): entry is string => typeof entry === 'string') : []
  } catch {
    return []
  }
}

/**
 * Revoke a refresh token. `owner` narrows it to a token of that user or client, so a caller can
 * only revoke what is theirs; the count says whether a live token matched.
 */
export async function revokeRefreshToken(
  rawToken: string,
  owner: { userId?: string; clientId?: string } = {},
): Promise<number> {
  const hash = hashToken(rawToken)
  const result = await prisma.refreshToken.updateMany({
    where: {
      tokenHash: hash,
      revokedAt: null,
      ...(owner.userId !== undefined ? { userId: owner.userId } : {}),
      ...(owner.clientId !== undefined ? { clientId: owner.clientId } : {}),
    },
    data: { revokedAt: new Date() },
  })
  return result.count
}

/** The stored binding of a refresh token, without consuming it. */
export async function findRefreshToken(rawToken: string): Promise<{ userId: string; clientId: string | null; sessionId: string | null; revokedAt: Date | null; expiresAt: Date } | null> {
  return prisma.refreshToken.findUnique({
    where: { tokenHash: hashToken(rawToken) },
    select: { userId: true, clientId: true, sessionId: true, revokedAt: true, expiresAt: true },
  })
}
