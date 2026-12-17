/**
 * The WebAuthn related-origins document and native OpenID discovery are public, built from
 * configuration alone, and may be cached for five minutes. Every other answer stays `no-store`,
 * signing keys included: a shared cache must never hide a rotated key. All keep the rest of the
 * security headers.
 */
import { describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp({
  IAM_PUBLIC_URL: 'https://identity.example.com',
  IAM_BROWSER_ISSUER: 'https://identity.example.com',
  IAM_BROWSER_AUTHORIZATION_URL: 'https://portal.example.com/auth/authorize',
  IAM_BROWSER_API_BASE_URL: 'https://identity.example.com/api/oathweave',
  WEBAUTHN_RP_ID: 'identity.example.com',
  WEBAUTHN_RP_ORIGIN: 'https://portal.example.com',
})

const SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'x-xss-protection': '1; mode=block',
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  pragma: 'no-cache',
}
const securityHeaders = (response: Response) =>
  Object.fromEntries([...response.headers].filter(([name]) => name in SECURITY_HEADERS))

describe('Cache-Control', () => {
  it('lets the related-origins document keep its own five-minute public caching', async () => {
    const response = await harness.request('/api/v1/mfa/webauthn/related-origins')
    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({ origins: ['https://portal.example.com'] })
    expect(response.headers.get('cache-control')).toBe('public, max-age=300')
    expect(securityHeaders(response)).toEqual(SECURITY_HEADERS)
  })

  it('lets native OpenID discovery keep its own five-minute public caching', async () => {
    for (const path of ['/api/v1/oauth/.well-known/openid-configuration', '/.well-known/openid-configuration']) {
      const response = await harness.request(path)
      expect(response.status, path).toBe(200)
      expect(((await response.json()) as { issuer: string }).issuer, path).toBe('https://identity.example.com')
      expect(response.headers.get('cache-control'), path).toBe('public, max-age=300')
      expect(securityHeaders(response), path).toEqual(SECURITY_HEADERS)
    }
  })

  it('keeps no-store on every other answer, signing keys included', async () => {
    for (const path of ['/api/v1/health', '/api/v1/oauth/jwks', '/api/v1/auth/public-key', '/api/v1/no-such-route']) {
      const response = await harness.request(path)
      expect(response.headers.get('cache-control'), path).toBe('no-store')
      expect(securityHeaders(response), path).toEqual(SECURITY_HEADERS)
    }
  })
})
