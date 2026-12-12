import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { Hono } from 'hono'
import { exportJWK, generateKeyPair } from 'jose'
import { ApiError } from '../types/index.js'
import { env } from '../config/env.js'

const mocks = vi.hoisted(() => ({
  active: true,
  permissionsJson: '[]',
  deleted: vi.fn(),
  revoked: vi.fn(async () => ({ count: 1 })),
  refreshRevoked: vi.fn(),
  events: vi.fn(),
  keys: null as unknown as Awaited<ReturnType<typeof generateKeyPair>>,
  jwks: { keys: [] } as { keys: object[] },
}))
vi.mock('../config/env.js', () => ({
  env: {
    CORS_ORIGIN: 'https://console.example.com',
    JWT_ISSUER: 'https://identity.example.com',
    JWT_REFRESH_TTL: 3600,
  },
}))
vi.mock('../utils/keys.js', () => ({
  getPrivateKey: async () => mocks.keys.privateKey,
  getSigningKeyId: async () => 'test',
  getPublishedSigningJwks: async () => mocks.jwks,
}))
vi.mock('../services/token-service.js', () => ({
  verifyAccessToken: async () => ({
    sub: 'fake-user',
    actorType: 'USER',
    sessionId: 'fake-session',
    roles: [],
    permissions: [],
  }),
}))
vi.mock('../services/effective-grants.js', () => ({
  // The real list parser: the stored role permissions as the session's tokens carry them.
  userTokenGrants: async () => {
    const { parsePermissionList } = await vi.importActual<typeof import('../services/effective-grants.js')>('../services/effective-grants.js')
    return { roles: ['viewer'], permissions: parsePermissionList(mocks.permissionsJson) }
  },
}))
vi.mock('./auth.js', () => ({
  authMiddleware: (c: { json: (body: object, status: number) => Response }) =>
    c.json({ error: 'invalid bearer' }, 401),
}))
vi.mock('../db/client.js', () => ({
  prisma: {
    refreshToken: { deleteMany: mocks.deleted },
    $transaction: async (run: (transaction: unknown) => Promise<unknown>) => run({
      session: {
        findUnique: async () => ({ userId: 'fake-user', revokedAt: null }),
        updateMany: mocks.revoked,
      },
      refreshToken: { updateMany: mocks.refreshRevoked },
      revocationEvent: { createMany: mocks.events },
    }),
    session: {
      findFirst: async () =>
        mocks.active
          ? {
              id: 'fake-session',
              userId: 'fake-user',
              user: {
                email: 'alice@example.com',
                username: 'alice',
                roles: [{ role: { name: 'viewer', permissions: mocks.permissionsJson } }],
              },
            }
          : null,
    },
  },
}))
import {
  establishBrowserSession,
  browserAuthorization,
  clearBrowserSession,
} from './browser-session.js'

function app() {
  const app = new Hono()
  app.onError((error, c) =>
    c.json(
      { error: 'denied' },
      error instanceof ApiError ? (error.status as 403) : 500,
    ),
  )
  app.use('/login', establishBrowserSession)
  app.post('/login', (c) => {
    c.header(
      'Set-Cookie',
      'iam_refresh=obviously-fake-refresh; Secure; HttpOnly',
    )
    return c.json({
      accessToken: 'obviously-fake-access',
      refreshToken: 'obviously-fake-refresh',
    })
  })
  app.get('/authorize', browserAuthorization, (c) =>
    c.json({ sub: c.get('principal').sub, permissions: c.get('principal').permissions }),
  )
  app.post('/logout', async (c) => {
    await clearBrowserSession(c)
    return c.json({ ok: true })
  })
  return app
}
describe('browser SSO session transport', () => {
  beforeAll(async () => {
    mocks.keys = await generateKeyPair('RS256')
    mocks.jwks = {
      keys: [{ ...(await exportJWK(mocks.keys.publicKey)), kid: 'test' }],
    }
  })
  beforeEach(() => {
    mocks.active = true
    mocks.permissionsJson = '[]'
    mocks.deleted.mockClear()
    mocks.revoked.mockClear()
  })
  async function login() {
    const response = await app().request('/login', {
      method: 'POST',
      headers: {
        Origin: 'https://console.example.com',
        'X-Oathweave-Browser': 'true',
      },
    })
    expect(response.status).toBe(200)
    return response
  }
  it('replaces native bearer credentials with a secure server-owned SSO cookie', async () => {
    const response = await login()
    expect(await response.json()).toEqual({})
    expect(response.headers.get('set-cookie')).toMatch(/^__Host-oathweave_sso=/)
    expect(response.headers.get('set-cookie')).toContain('HttpOnly')
    expect(response.headers.get('set-cookie')).toContain('SameSite=Strict')
    expect(response.headers.get('set-cookie')).not.toContain('iam_refresh')
    expect(mocks.deleted).toHaveBeenCalledOnce()
  })
  it('preserves native login credentials when browser SSO was not requested',async()=>{
    const response=await app().request('/login',{method:'POST'});
    expect(await response.json()).toEqual({accessToken:'obviously-fake-access',refreshToken:'obviously-fake-refresh'});
    expect(response.headers.get('set-cookie')).toContain('iam_refresh=');
    expect(mocks.deleted).not.toHaveBeenCalled();
  })
  it('binds browser sessions to the configured authorization host when it differs from the issuer', async () => {
    const legacyCookie = (await login()).headers.get('set-cookie')!.split(';')[0]!
    const issuer = 'https://identity.example.com'
    const origin = 'https://console.example.com'
    env.IAM_BROWSER_ISSUER = issuer
    env.IAM_BROWSER_AUTHORIZATION_URL = origin + '/auth/authorize'
    try {
      const service = app()
      const request = (target: string) => service.request(target + '/login', {
        method: 'POST', headers: { host: new URL(target).host, origin, 'x-oathweave-browser': 'true' },
      })
      expect((await request(issuer)).status).toBe(403)
      const loggedIn = await request(origin)
      expect(loggedIn.status).toBe(200)
      const cookie = loggedIn.headers.get('set-cookie')!.split(';')[0]!
      const session = (target: string, cookie: string) => service.request(target + '/authorize', {
        headers: { host: new URL(target).host, cookie },
      })
      expect((await session(origin, cookie)).status).toBe(200)
      expect((await session(issuer, cookie)).status).toBe(401)
      expect((await session(origin, legacyCookie)).status).toBe(401)
    } finally {
      delete env.IAM_BROWSER_ISSUER
      delete env.IAM_BROWSER_AUTHORIZATION_URL
    }
  })
  it('rejects login CSRF before credential handling', async () => {
    const response = await app().request('/login', {
      method: 'POST',
      headers: {
        Origin: 'https://untrusted.example.com',
        'X-Oathweave-Browser': 'true',
      },
    })
    expect(response.status).toBe(403)
    expect(mocks.deleted).not.toHaveBeenCalled()
  })
  it('checks session revocation on each authorization and ignores cookie fallback for an invalid bearer', async () => {
    const response = await login()
    const cookie = response.headers.get('set-cookie')!.split(';')[0]!
    expect(
      (await app().request('/authorize', { headers: { Cookie: cookie } }))
        .status,
    ).toBe(200)
    expect(
      (
        await app().request('/authorize', {
          headers: {
            Cookie: cookie,
            Authorization: 'Bearer obviously-fake-invalid',
          },
        })
      ).status,
    ).toBe(401)
    mocks.active = false
    expect(
      (await app().request('/authorize', { headers: { Cookie: cookie } }))
        .status,
    ).toBe(401)
  })
  it('never turns malformed stored role permissions into grants', async () => {
    const response = await login()
    const cookie = response.headers.get('set-cookie')?.split(';')[0]
    if (!cookie) throw new Error('Missing fixture SSO cookie')
    mocks.permissionsJson = '["embermend:read"]'
    const valid = await app().request('/authorize', { headers: { Cookie: cookie } })
    expect(valid.status).toBe(200)
    expect((await valid.json()).permissions).toEqual(['embermend:read'])
    mocks.permissionsJson = '[{"permission":"embermend:approve"}]'
    const malformed = await app().request('/authorize', { headers: { Cookie: cookie } })
    expect(malformed.status).toBe(200)
    expect((await malformed.json()).permissions).toEqual([])
  })
  it('requires an allowed origin for logout and revokes the exact session', async () => {
    const response = await login()
    const cookie = response.headers.get('set-cookie')!.split(';')[0]!
    expect(
      (
        await app().request('/logout', {
          method: 'POST',
          headers: { Cookie: cookie },
        })
      ).status,
    ).toBe(403)
    expect(
      (
        await app().request('/logout', {
          method: 'POST',
          headers: { Cookie: cookie, Origin: 'https://console.example.com' },
        })
      ).status,
    ).toBe(200)
    expect(mocks.revoked).toHaveBeenCalledWith({
      where: { id: 'fake-session', revokedAt: null },
      data: { revokedAt: expect.any(Date), revokedBy: 'fake-user' },
    })
    // Sign-out also ends the session's refresh tokens and tells suite products.
    expect(mocks.refreshRevoked).toHaveBeenCalledWith({
      where: { sessionId: 'fake-session', revokedAt: null },
      data: { revokedAt: expect.any(Date) },
    })
    expect(mocks.events).toHaveBeenCalledWith({
      data: [{ type: 'session.revoked', userId: 'fake-user', sessionId: 'fake-session', reason: 'sign_out' }],
    })
  })
})
