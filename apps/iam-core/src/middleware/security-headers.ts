import type { MiddlewareHandler } from 'hono'
import { securityHeaders as hiveSecurityHeaders } from '@hivemagnus/hive-common/hono'

/**
 * OWASP-recommended response headers on every answer, set after the route has run (a route's own
 * value for one of them is replaced). HiveCommon sets nosniff and `X-Frame-Options: DENY`; the
 * rest are Oathweave's: no caching of API answers, HSTS, and no camera, microphone or location.
 */
export const securityHeaders: MiddlewareHandler = hiveSecurityHeaders({
  apply: 'after',
  referrerPolicy: 'strict-origin-when-cross-origin',
  headers: {
    'X-XSS-Protection': '1; mode=block',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
  },
})
