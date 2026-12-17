import type { Context, MiddlewareHandler } from 'hono'
import { securityHeaders as hiveSecurityHeaders } from '@hivemagnus/hive-common/hono'

declare module 'hono' {
  interface ContextVariableMap {
    publicCacheControl?: boolean
  }
}

/**
 * Lets a route that serves a public document keep the Cache-Control it set on a successful answer.
 * Every other answer, including this route's errors, gets `no-store`.
 */
export function allowPublicCaching(c: Context): void {
  c.set('publicCacheControl', true)
}

/**
 * OWASP-recommended response headers on every answer, set after the route has run (a route's own
 * value for one of them is replaced). HiveCommon sets nosniff and `X-Frame-Options: DENY`; the
 * rest are Oathweave's: no caching of API answers (unless the route called `allowPublicCaching`
 * and set its own Cache-Control), HSTS, and no camera, microphone or location.
 */
export const securityHeaders: MiddlewareHandler = hiveSecurityHeaders({
  apply: 'after',
  referrerPolicy: 'strict-origin-when-cross-origin',
  headers: (c) => ({
    'X-XSS-Protection': '1; mode=block',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cache-Control': c.get('publicCacheControl') && c.res.ok && c.res.headers.has('Cache-Control') ? undefined : 'no-store',
    Pragma: 'no-cache',
  }),
})
