import { describe, expect, it } from 'vitest'
import { Hono } from 'hono'
import { securityHeaders } from './security-headers.js'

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

  it.each([['/missing', 404], ['/throws', 500]])('also sets them on the answer to %s', async (path, status) => {
    const response = await app().request(path)
    expect(response.status).toBe(status)
    expect(Object.fromEntries([...response.headers].filter(([name]) => name in EXPECTED))).toEqual(EXPECTED)
  })
})
