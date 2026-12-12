import { sha256Hex } from '@hivemagnus/hive-common/secrets'
import type { Context, MiddlewareHandler } from 'hono'
import { getCookie, setCookie, deleteCookie } from 'hono/cookie'
import { SignJWT, jwtVerify, createLocalJWKSet } from 'jose'
import { env } from '../config/env.js'
import { separateAuthorizationOrigin } from '../config/browser-discovery.js'
import { prisma } from '../db/client.js'
import {
  getPrivateKey,
  getPublishedSigningJwks,
  getSigningKeyId,
} from '../utils/keys.js'
import { verifyAccessToken } from '../services/token-service.js'
import { revokeSession } from '../services/session-service.js'
import { authMiddleware } from './auth.js'
import { userTokenGrants } from '../services/effective-grants.js'
import { ApiError, type Principal } from '../types/index.js'

const COOKIE = '__Host-oathweave_sso'
const AUDIENCE = 'oathweave-browser-session'
const authorizationOrigin = () => separateAuthorizationOrigin(env)

export function requireBrowserOrigin(c: Context): void {
  const origin = c.req.header('origin')
  const host = authorizationOrigin()
  if (
    !origin ||
    (host && (origin !== host || c.req.header('host') !== new URL(host).host)) ||
    !env.CORS_ORIGIN.split(',')
      .map((value) => value.trim())
      .includes(origin)
  )
    throw new ApiError(403, 'INVALID_ORIGIN', 'Browser origin is not allowed')
}

/** Opt-in browser responses keep long-lived credentials out of JavaScript. */
export const establishBrowserSession: MiddlewareHandler = async (c, next) => {
  const browser = c.req.header('x-oathweave-browser') === 'true'
  if (browser) requireBrowserOrigin(c)
  await next()
  if (!browser || !c.res.ok || c.req.method !== 'POST') return
  const raw: unknown = await c.res
    .clone()
    .json()
    .catch(() => ({}))
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return
  const body = raw as Record<string, unknown>
  if (
    typeof body.accessToken !== 'string' ||
    typeof body.refreshToken !== 'string'
  )
    return
  const token = await verifyAccessToken(body.accessToken)
  if (token.actorType !== 'USER' || !token.sessionId || token.clientId)
    throw new ApiError(401, 'INVALID_SESSION', 'Interactive identity required')
  const now = Math.floor(Date.now() / 1000)
  const signed = await new SignJWT({
    purpose: 'browser_sso',
    sessionId: token.sessionId,
    auth_time: now,
    ...(authorizationOrigin() ? { browserOrigin: authorizationOrigin() } : {}),
  })
    .setProtectedHeader({ alg: 'RS256', kid: await getSigningKeyId() })
    .setSubject(token.sub)
    .setIssuer(env.JWT_ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt(now)
    .setExpirationTime(now + env.JWT_REFRESH_TTL)
    .sign(await getPrivateKey())
  await prisma.refreshToken.deleteMany({
    where: {
      tokenHash: sha256Hex(body.refreshToken),
    },
  })
  delete body.accessToken
  delete body.refreshToken
  c.res.headers.delete('set-cookie')
  c.res.headers.delete('content-length')
  c.res = new Response(JSON.stringify(body), {
    status: c.res.status,
    headers: c.res.headers,
  })
  c.header('Cache-Control', 'no-store')
  setCookie(c, COOKIE, signed, {
    httpOnly: true,
    secure: true,
    sameSite: 'Strict',
    path: '/',
    maxAge: env.JWT_REFRESH_TTL,
  })
}

export async function browserPrincipal(c: Context): Promise<Principal | null> {
  const host = authorizationOrigin()
  if (host && c.req.header('host') !== new URL(host).host) return null
  const cookie = getCookie(c, COOKIE)
  if (!cookie) return null
  try {
    const { payload } = await jwtVerify(
      cookie,
      createLocalJWKSet(await getPublishedSigningJwks()),
      {
        algorithms: ['RS256'],
        issuer: env.JWT_ISSUER,
        audience: AUDIENCE,
        requiredClaims: ['sub', 'iat', 'exp'],
      },
    )
    if (
      payload.purpose !== 'browser_sso' ||
      (host && payload.browserOrigin !== host) ||
      typeof payload.sub !== 'string' || !payload.sub ||
      typeof payload.sessionId !== 'string'
    )
      return null
    const session = await prisma.session.findFirst({
      where: {
        id: payload.sessionId,
        userId: payload.sub,
        revokedAt: null,
        expiresAt: { gt: new Date() },
        user: { active: true },
      },
      include: { user: { select: { email: true, username: true } } },
    })
    if (!session) return null
    // Direct and group roles, as the access tokens of this session carry them.
    const { roles, permissions } = await userTokenGrants(session.userId)
    return {
      sub: session.userId,
      actorType: 'USER',
      email: session.user.email,
      username: session.user.username,
      roles,
      permissions,
      sessionId: session.id,
      clientId: undefined,
    }
  } catch {
    return null
  }
}

export const browserAuthorization: MiddlewareHandler = async (c, next) => {
  if (c.req.header('authorization')) return authMiddleware(c, next)
  if (c.req.method !== 'GET') requireBrowserOrigin(c)
  const principal = await browserPrincipal(c)
  if (!principal) return c.json({ error: 'LOGIN_REQUIRED' }, 401)
  c.set('principal', principal)
  return next()
}

/**
 * Like browserAuthorization, but a missing browser sign-in is left to the route, which may
 * answer it (for example with an OAuth error for `prompt=none`). An invalid bearer token
 * is still refused here.
 */
export const optionalBrowserAuthorization: MiddlewareHandler = async (c, next) => {
  if (c.req.header('authorization')) return authMiddleware(c, next)
  if (c.req.method !== 'GET') requireBrowserOrigin(c)
  const principal = await browserPrincipal(c)
  if (principal) c.set('principal', principal)
  return next()
}

export async function clearBrowserSession(c: Context): Promise<void> {
  requireBrowserOrigin(c)
  const principal = await browserPrincipal(c)
  // browserPrincipal() answers only for a live session of this user.
  if (principal?.sessionId) await revokeSession(principal.sessionId, principal.sub, { reason: 'sign_out' })
  clearBrowserSessionCookie(c)
}

/** Remove the browser SSO cookie (its session is revoked by the caller). */
export function clearBrowserSessionCookie(c: Context): void {
  deleteCookie(c, COOKIE, {
    secure: true,
    httpOnly: true,
    sameSite: 'Strict',
    path: '/',
  })
}
