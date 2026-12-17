/**
 * A trusted device is a record for the user and administrators. It does not change how sign-in
 * works: the device fingerprint is only the user agent and accepted languages, which anyone can
 * send, so a registered device still needs every factor the account requires.
 */
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { Secret, TOTP } from 'otpauth'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp()

const PASSWORD = 'traveller-fixture-password'
const TOTP_SEED = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
const DEVICE = { 'user-agent': 'FixtureBrowser/1.0 (Trusted Laptop)', 'accept-language': 'en-GB,en;q=0.8' }
const OTHER_DEVICE = { 'user-agent': 'FixtureBrowser/1.0 (Unknown Tablet)', 'accept-language': 'fr-FR' }

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  harness.request(path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) })
const signIn = (device: Record<string, string>) => post('/api/v1/auth/login', { username: 'traveller', password: PASSWORD }, device)

let userId = ''

beforeAll(async () => {
  userId = (await harness.createUser({ username: 'traveller', password: PASSWORD })).id
  // Register this device as trusted while the account has no second factor yet.
  const signedIn = await signIn(DEVICE)
  expect(signedIn.status).toBe(200)
  const { accessToken } = (await signedIn.json()) as { accessToken: string }
  const trusted = await post('/api/v1/devices/trust', { name: 'Laptop' }, { ...DEVICE, authorization: `Bearer ${accessToken}` })
  expect(trusted.status).toBe(200)
  expect(((await trusted.json()) as { data: { isNew: boolean } }).data.isNew).toBe(true)
  await harness.prisma.user.update({ where: { id: userId }, data: { mfaEnabled: true, mfaSecret: TOTP_SEED, mfaVerifiedAt: new Date() } })
})

describe('a registered trusted device', () => {
  it('is recorded as trusted for the user', async () => {
    const devices = await harness.prisma.trustedDevice.findMany({ where: { userId } })
    expect(devices).toHaveLength(1)
    expect(devices[0]!.trusted).toBe(true)
  })

  it('still gets the same second-factor challenge as an unknown device, and no tokens', async () => {
    const fromTrusted = await signIn(DEVICE)
    const fromOther = await signIn(OTHER_DEVICE)
    expect(fromTrusted.status).toBe(200)
    expect(fromOther.status).toBe(200)
    const trustedBody = (await fromTrusted.json()) as Record<string, unknown>
    const otherBody = (await fromOther.json()) as Record<string, unknown>
    expect(trustedBody).toMatchObject({ requiresMfa: true, methods: ['totp'] })
    expect(trustedBody).not.toHaveProperty('accessToken')
    expect(trustedBody).not.toHaveProperty('refreshToken')
    expect(Object.keys(trustedBody).sort()).toEqual(Object.keys(otherBody).sort())
    expect(trustedBody.methods).toEqual(otherBody.methods)
  })

  it('still needs a valid second factor to finish signing in', async () => {
    const challenge = async () => ((await (await signIn(DEVICE)).json()) as { mfaToken: string }).mfaToken
    expect((await post('/api/v1/auth/mfa/challenge', { mfaToken: await challenge(), code: '000000' }, DEVICE)).status).toBe(401)
    const totp = new TOTP({ algorithm: 'SHA1', digits: 6, period: 30, secret: Secret.fromBase32(TOTP_SEED) })
    const accepted = await post('/api/v1/auth/mfa/challenge', { mfaToken: await challenge(), code: totp.generate() }, DEVICE)
    expect(accepted.status).toBe(200)
    expect(await accepted.json()).toHaveProperty('accessToken')
  })

  it('has no sign-in check that reads device trust', async () => {
    const deviceTrust = await import('../services/device-trust-service.js')
    expect(Object.keys(deviceTrust)).not.toContain('isDeviceTrusted')
  })
})
