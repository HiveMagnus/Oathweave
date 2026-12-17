import { describe, expect, it, vi } from 'vitest'

const config = vi.hoisted(() => ({ relaxed: false }))
vi.mock('../config/auth-limits.js', () => ({
  authLimitsRelaxed: () => config.relaxed,
}))

vi.mock('../db/client.js', () => ({
  prisma: { $queryRawUnsafe: vi.fn(async () => 1) },
}))

vi.mock('../queue/audit-queue.js', () => ({
  redisConnection: { ping: vi.fn(async () => 'PONG') },
}))

const { healthRouter, buildIamDependencyReport } = await import('./health.js')
const { IAM_VERSION } = await import('../config/version.js')

describe('IAM health routes', () => {
  it('builds a healthy dependency report', async () => {
    const report = await buildIamDependencyReport({
      database: { $queryRawUnsafe: async () => 1 },
      redis: { ping: async () => 'PONG' },
    })

    expect(report.status).toBe('healthy')
    expect(report.checks).toEqual(expect.arrayContaining([
      expect.objectContaining({ name: 'database', status: 'pass' }),
      expect.objectContaining({ name: 'redis', status: 'pass' }),
    ]))
  })

  it('degrades when a dependency fails', async () => {
    const report = await buildIamDependencyReport({
      database: { $queryRawUnsafe: async () => 1 },
      redis: { ping: async () => { throw new Error('redis unavailable') } },
    })

    expect(report.status).toBe('degraded')
    expect(report.checks).toEqual(expect.arrayContaining([
      expect.objectContaining({ name: 'redis', status: 'fail', message: 'redis unavailable' }),
    ]))
  })

  it('serves a dependency-free liveness response', async () => {
    const response = await healthRouter.request('/live')
    const body = await response.json() as { status: string; checks: Array<{ name: string; status: string }> }

    expect(response.status).toBe(200)
    expect(body.status).toBe('ok')
    expect(body.checks).toEqual([expect.objectContaining({ name: 'process', status: 'pass' })])
  })

  it.each(['/ready', '/dependencies', '/'])('answers %s with the dependency report and its release fields', async (path) => {
    const response = await healthRouter.request(path)
    const body = await response.json() as Record<string, unknown>
    expect(response.status).toBe(200)
    expect(Object.keys(body)).toEqual(['status', 'version', 'release', 'protocol', 'uptime', 'timestamp', 'authLimitsRelaxed', 'checks'])
    expect(body).toMatchObject({ status: 'healthy', version: IAM_VERSION, release: expect.any(String), protocol: 1 })
  })

  it('answers /live with the release fields and no dependency checks', async () => {
    const body = await (await healthRouter.request('/live')).json() as Record<string, unknown>
    expect(Object.keys(body)).toEqual(['version', 'release', 'protocol', 'status', 'uptime', 'timestamp', 'authLimitsRelaxed', 'checks'])
    expect(body).toMatchObject({ status: 'ok', version: IAM_VERSION, release: expect.any(String), protocol: 1 })
  })

  it.each(['/live', '/ready', '/dependencies', '/'])('reports only a boolean relaxed-limits state on %s', async (path) => {
    for (const relaxed of [false, true]) {
      config.relaxed = relaxed
      const response = await healthRouter.request(path)
      const body = await response.json() as { authLimitsRelaxed: unknown }
      expect(body.authLimitsRelaxed).toBe(relaxed)
    }
    config.relaxed = false
  })
})
