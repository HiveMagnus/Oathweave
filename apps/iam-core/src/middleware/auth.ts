import { policyRegistry } from '../services/policy-registry.js'
import type { MiddlewareHandler } from 'hono'
import { verifyAccessToken, type AccessTokenPayload } from '../services/token-service.js'
import { ApiError } from '../types/index.js'
import { isActorClaim } from '../services/actor-claim.js'
import type { Principal } from '../types/index.js'
import { isRouterProxyPrincipal, routerOperatorAttributed } from '../services/router-operator.js'
import { actingPartyOf, runWithActingParty } from '../services/acting-party.js'
import { INSTALLATION_CLAIM } from '../services/installation-access.js'

const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

// Augment Hono context variable map
declare module 'hono' {
  interface ContextVariableMap {
    principal: Principal
  }
}

const USERINFO_PATH = '/api/v1/oauth/userinfo'
/**
 * What a relying party legitimately calls with the access token it was issued: OIDC UserInfo,
 * and sign-out to end the session its sign-in opened.
 */
const RELYING_PARTY_PATHS: ReadonlySet<string> = new Set([USERINFO_PATH, '/api/v1/auth/logout'])

/**
 * Where a delegated (token-exchange) token addressed to this API may go: the administration
 * routes, each of which asks for a permission the token must carry, plus reading who it is for
 * and ending its session. A delegation is for the permissions it lists. It is not the person:
 * the routes that act as whoever is signed in without asking for a permission (password,
 * factors, passkeys, devices, the person's own sessions, authorizing another client) stay closed
 * to it, so the party a token was delegated to cannot use it to take over the account. Of
 * identity enrollment it may read the inventory only: enrolling mints further delegations for
 * the person, and delegations do not chain; receipts hold the person's new credentials.
 */
const DELEGATED_PATHS: ReadonlySet<string> = new Set([USERINFO_PATH, '/api/v1/auth/me', '/api/v1/auth/logout'])
const DELEGATED_READ_PATHS: ReadonlySet<string> = new Set(['/api/v1/enrollments', '/api/v1/enrollments/installations'])
const DELEGATED_PREFIXES: readonly string[] = [
  'users', 'roles', 'groups', 'service-accounts', 'system-users', 'clients', 'sessions',
  'audit', 'password-policy', 'hive',
].map((name) => `/api/v1/${name}`)

function delegatedTokenMayCall(path: string, method: string): boolean {
  if (DELEGATED_PATHS.has(path)) return true
  if (READ_METHODS.has(method) && DELEGATED_READ_PATHS.has(path.replace(/\/$/, ''))) return true
  return DELEGATED_PREFIXES.some((prefix) => path === prefix || path.startsWith(`${prefix}/`))
}

/**
 * Whether a token may call this API at `path`. Native sign-in tokens (no client), service tokens
 * and tokens of a HiveXUI client whose browser policy names the `oathweave` audience manage
 * Oathweave. A person's token issued to any other client is for that client (or the product
 * audience its policy names): it reaches only UserInfo (and, for a relying party, sign-out), so a
 * relying party that holds an administrator's token cannot use it as one here.
 */
function mayUseThisApi(payload: AccessTokenPayload, path: string, method: string): boolean {
  if (payload.clientId === 'oathweave-enrollment') return path === USERINFO_PATH
  // A delegated (token-exchange) token is for the downstream audience it names. When that is this
  // API, it reaches the administration routes only.
  if (payload['act'] !== undefined) return payload.aud === 'oathweave' ? delegatedTokenMayCall(path, method) : path === USERINFO_PATH
  if (!payload.clientId) return true
  const policy = policyRegistry.browserPolicy(payload.clientId)
  if (policy) return policy.audience === 'oathweave' || path === USERINFO_PATH
  if (payload.actorType !== 'USER' && payload[INSTALLATION_CLAIM] !== undefined) return path === USERINFO_PATH
  // Service tokens (client_credentials, service accounts) carry only what their policy grants.
  if (payload.actorType !== 'USER') return true
  return RELYING_PARTY_PATHS.has(path)
}

export const authMiddleware: MiddlewareHandler = async (c, next) => {
  const authorization = c.req.header('authorization')
  if (!authorization?.startsWith('Bearer ')) {
    return c.json({ error: 'UNAUTHORIZED', message: 'Bearer token required' }, 401)
  }

  const token = authorization.slice(7)
  try {
    const payload = await verifyAccessToken(token)
    if (!mayUseThisApi(payload, c.req.path, c.req.method)) return c.json({ error: 'INVALID_AUDIENCE' }, 401)
    c.set('principal', {
      sub: payload.sub ?? '',
      actorType: payload.actorType as Principal['actorType'],
      email: payload.email,
      username: payload.username,
      roles: payload.roles,
      permissions: payload.permissions,
      sessionId: payload.sessionId,
      clientId: payload.clientId,
      ...(typeof payload['scope'] === 'string' ? { scope: payload['scope'] as string } : {}),
      ...(isActorClaim(payload['act']) ? { act: payload['act'] } : {}),
    })
    const principal = c.get('principal')
    // The header gives the Router's token no authority (privilege-guard.ts). A write must still
    // carry it, so the audit trail names the console operator the Router says it works for.
    if (
      isRouterProxyPrincipal(principal) &&
      !READ_METHODS.has(c.req.method) &&
      !routerOperatorAttributed(c.req.header('x-hive-operator'))
    ) {
      return c.json(
        { error: 'ROUTER_OPERATOR_REQUIRED', message: 'A write with the Router client token must name the console operator (x-hive-operator)' },
        403,
      )
    }
  } catch (err) {
    if (err instanceof ApiError) {
      return c.json({ error: err.code, message: err.message }, 401)
    }
    return c.json({ error: 'UNAUTHORIZED', message: 'Invalid token' }, 401)
  }

  // Audit events written while the request runs name who it acts through (acting-party.ts).
  return runWithActingParty(actingPartyOf(c.get('principal'), c.req.header('x-hive-operator')), next)
}
