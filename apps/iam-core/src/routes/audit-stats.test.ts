/** GET /audit/stats counts the last 30 days of audit rows by outcome and by category. */
import { describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp()

const DAY = 24 * 60 * 60 * 1000

async function row(outcome: string, category: string, ageMs: number): Promise<void> {
  await harness.prisma.auditEvent.create({
    data: { eventType: 'fixture.event', category: category as never, action: 'fixture', outcome: outcome as never, timestamp: new Date(Date.now() - ageMs) },
  })
}

describe('GET /audit/stats', () => {
  it('counts recent rows by outcome and category and leaves older rows out', async () => {
    await harness.createUser({ username: 'auditor', password: 'auditor-fixture-password', roles: [{ name: 'AUDITOR', permissions: ['iam:audit:read'] }] })
    const { accessToken } = await harness.login('auditor', 'auditor-fixture-password')
    await harness.prisma.auditEvent.deleteMany({})

    await row('SUCCESS', 'AUTHENTICATION', DAY)
    await row('SUCCESS', 'AUTHENTICATION', 2 * DAY)
    await row('SUCCESS', 'ADMIN', 3 * DAY)
    await row('FAILURE', 'AUTHENTICATION', 4 * DAY)
    await row('DENIED', 'ADMIN', 5 * DAY)
    await row('DENIED', 'TOKEN', 6 * DAY)
    await row('DENIED', 'TOKEN', 7 * DAY)
    // Outside the 30-day window.
    await row('FAILURE', 'AUTHENTICATION', 31 * DAY)
    await row('SUCCESS', 'SUDO', 40 * DAY)

    const response = await harness.request('/api/v1/audit/stats', { headers: { authorization: `Bearer ${accessToken}` } })
    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({
      totalEvents: 7,
      successCount: 3,
      failureCount: 1,
      deniedCount: 3,
      byCategory: { AUTHENTICATION: 3, ADMIN: 2, TOKEN: 2 },
    })
  })

  it('answers zeros when nothing was recorded', async () => {
    await harness.createUser({ username: 'auditor-empty', password: 'auditor-fixture-password', roles: [{ name: 'AUDITOR', permissions: ['iam:audit:read'] }] })
    const { accessToken } = await harness.login('auditor-empty', 'auditor-fixture-password')
    await harness.prisma.auditEvent.deleteMany({})

    const response = await harness.request('/api/v1/audit/stats', { headers: { authorization: `Bearer ${accessToken}` } })
    expect(await response.json()).toEqual({ totalEvents: 0, successCount: 0, failureCount: 0, deniedCount: 0, byCategory: {} })
  })
})
