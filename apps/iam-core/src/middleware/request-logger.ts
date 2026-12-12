import type { MiddlewareHandler } from 'hono'
import { logAuditEvent } from '../services/audit-service.js'
import { getClientIp } from '../utils/ip.js'
import { readRequestId } from '@hivemagnus/hive-common/contracts'
import { addressKey, createRateLimiter } from '@hivemagnus/hive-common/rate-limit'
import { actingPartyOf, withActingParty } from '../services/acting-party.js'

const SKIP_PATHS = ['/api/v1/health', '/api/v1/auth/public-key']
const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

/**
 * `api.request` rows a caller nobody identified may add: none for reads, and for other methods
 * this many per minute from one address (an IPv6 /64) and in total. The audit table lives in the
 * identity database, so an anonymous request loop must not be able to fill it. What sign-in,
 * token and recovery routes record about an attempt is their own event and is not affected, and
 * every request is still in the access log.
 */
export const ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE = 20
export const ANONYMOUS_AUDIT_TOTAL_PER_MINUTE = 300
const anonymousByAddress = createRateLimiter({ limit: ANONYMOUS_AUDIT_PER_ADDRESS_PER_MINUTE, windowMs: 60_000, maxKeys: 5000 })
const anonymousTotal = createRateLimiter({ limit: ANONYMOUS_AUDIT_TOTAL_PER_MINUTE, windowMs: 60_000, maxKeys: 1 })

/** For tests: forget what anonymous callers have used. */
export function resetAnonymousAuditBudget(): void {
  anonymousByAddress.clear()
  anonymousTotal.clear()
}

/** Query strings can carry OAuth codes, state, and credentials. Log only the path. */
export const accessLoggerMiddleware: MiddlewareHandler = async (c, next) => {
  const start = Date.now()
  await next()
  console.log(JSON.stringify({ method: c.req.method, path: c.req.path, status: c.res.status, duration: Date.now() - start }))
}

export const requestLoggerMiddleware: MiddlewareHandler = async (c, next) => {
  const start = Date.now()
  await next()

  const path = c.req.path
  if (SKIP_PATHS.some((p) => path.startsWith(p))) return

  const status = c.res.status
  const duration = Date.now() - start
  const principal = c.get('principal')
  const ipAddress = getClientIp(c)
  if (!principal && !c.get('clientId')) {
    if (READ_METHODS.has(c.req.method)) return
    if (!anonymousByAddress.consume(addressKey(ipAddress)).allowed || !anonymousTotal.consume('all').allowed) return
  }
  // Only a well-formed caller request ID reaches the audit record (x-request-id, or its aliases).
  const requestId = readRequestId((name) => c.req.header(name))

  // This runs after the route, outside the scope the auth middleware opened, so the acting party
  // (a delegated token's actor) is added here.
  await logAuditEvent(withActingParty({
    eventType: 'api.request',
    category: 'ADMIN',
    actorId: principal?.sub,
    actorType: principal?.actorType ?? 'SYSTEM',
    actorEmail: principal?.email,
    ipAddress,
    userAgent: c.req.header('user-agent'),
    action: `${c.req.method} ${path}`,
    outcome: status >= 400 ? (status === 403 ? 'DENIED' : 'FAILURE') : 'SUCCESS',
    detail: { status, duration, method: c.req.method, path, ...(requestId ? { requestId } : {}) },
    source: 'iam-api',
  }, principal ? actingPartyOf(principal) : undefined))
}
