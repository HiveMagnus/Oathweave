import { describe, expect, it } from 'vitest'
import { Hono } from 'hono'
import { allowPublicCaching, securityHeaders } from './security-headers.js'

const EXPECTED = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'x-xss-protection': '1; mode=block',
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'cache-control': 'no-store',
  pragma: 'no-cache',
}

function app(): Hono {
  const hono = new Hono()
  hono.use('*', securityHeaders)
  hono.get('/plain', (c) => c.json({ ok: true }))
  hono.get('/throws', () => {
    throw new Error('fixture failure')
  })
  hono.onError((_error, c) => c.json({ error: 'INTERNAL_ERROR' }, 500))
  // Set after the route has run, so a route's own value is replaced.
  hono.get('/own', (c) => {
    c.header('Cache-Control', 'public, max-age=300')
    c.header('Referrer-Policy', 'no-referrer')
    c.header('X-Route', 'kept')
    return c.text('own')
  })
  // A public document that may keep its own caching.
  hono.get('/public', (c) => {
    c.header('Cache-Control', 'public, max-age=300')
    allowPublicCaching(c)
    return c.json({ public: true })
  })
  hono.get('/public-without-own', (c) => {
    allowPublicCaching(c)
    return c.json({ public: true })
  })
  hono.get('/public-fails', (c) => {
    c.header('Cache-Control', 'public, max-age=300')
    allowPublicCaching(c)
    throw new Error('fixture failure')
  })
  hono.get('/public-not-found', (c) => {
    c.header('Cache-Control', 'public, max-age=300')
    allowPublicCaching(c)
    return c.json({ error: 'NOT_FOUND' }, 404)
  })
  return hono
}

describe('securityHeaders', () => {
  it('sets the response security headers', async () => {
    const response = await app().request('/plain')
    expect(Object.fromEntries([...response.headers].filter(([name]) => name in EXPECTED))).toEqual(EXPECTED)
  })

  it('replaces the values a route set and keeps its other headers', async () => {
    const response = await app().request('/own')
    expect(Object.fromEntries([...response.headers].filter(([name]) => name in EXPECTED))).toEqual(EXPECTED)
    expect(response.headers.get('x-route')).toBe('kept')
  })

  it('lets a route that allows public caching keep its Cache-Control, and nothing else', async () => {
    const response = await app().request('/public')
    expect(response.headers.get('cache-control')).toBe('public, max-age=300')
    expect(Object.fromEntries([...response.headers].filter(([name]) => name in EXPECTED))).toEqual({ ...EXPECTED, 'cache-control': 'public, max-age=300' })
  })

  it.each(['/public-without-own', '/public-fails', '/public-not-found'])('still sends no-store from %s', async (path) => {
    const response = await app().request(path)
    expect(Object.fromEntries([...response.headers].filter(([name]) => name in EXPECTED))).toEqual(EXPECTED)
  })

  it.each([['/missing', 404], ['/throws', 500]])('also sets them on the answer to %s', async (path, status) => {
    const response = await app().request(path)
    expect(response.status).toBe(status)
    expect(Object.fromEntries([...response.headers].filter(([name]) => name in EXPECTED))).toEqual(EXPECTED)
  })
})
