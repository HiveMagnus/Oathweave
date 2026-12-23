/**
 * GET /audit/stream against the real routes: it starts at the current end of the log (or after
 * the event a reconnecting client names in Last-Event-ID), pages by (timestamp, id) so rows that
 * share a timestamp are neither skipped nor repeated, and stops reading the database as soon as
 * the client leaves.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const harness = await startRealApp()

interface StreamedEvent { id: string; eventType: string; timestamp: string }
interface OpenStream {
  /** Waits until `count` fixture events have arrived (or fails after `timeoutMs`). */
  events: (count: number, timeoutMs?: number) => Promise<StreamedEvent[]>
  close: () => Promise<void>
}

let token = ''

async function openStream(headers: Record<string, string> = {}): Promise<OpenStream> {
  const response = await harness.request('/api/v1/audit/stream', { headers: { authorization: `Bearer ${token}`, ...headers } })
  expect(response.status).toBe(200)
  const reader = response.body!.getReader()
  const decoder = new TextDecoder()
  let text = ''
  const pull = async (until: () => boolean, timeoutMs: number) => {
    const deadline = Date.now() + timeoutMs
    while (!until()) {
      const left = deadline - Date.now()
      if (left <= 0) return
      const chunk = await Promise.race([reader.read(), new Promise<null>(resolve => setTimeout(() => resolve(null), left))])
      if (!chunk || chunk.done) return
      text += decoder.decode(chunk.value, { stream: true })
    }
  }
  const parsed = () => text.split('\n\n')
    .filter(frame => frame.startsWith('data: '))
    .map(frame => JSON.parse(frame.slice('data: '.length)) as StreamedEvent)
    .filter(event => event.eventType.startsWith('fixture.'))
  // The stream has taken its starting position once its first keepalive arrives.
  await pull(() => text.includes(': keepalive\n\n'), 5_000)
  expect(text.startsWith(': keepalive\n\n')).toBe(true)
  return {
    async events(count, timeoutMs = 8_000) {
      await pull(() => parsed().length >= count, timeoutMs)
      return parsed()
    },
    close: () => reader.cancel(),
  }
}

async function row(eventType: string, timestamp = new Date()): Promise<string> {
  const created = await harness.prisma.auditEvent.create({ data: { eventType, category: 'ADMIN', action: 'fixture', timestamp } })
  return created.id
}

beforeAll(async () => {
  await harness.createUser({ username: 'auditor', password: 'auditor-fixture-password', roles: [{ name: 'AUDITOR', permissions: ['iam:audit:read'] }] })
  token = (await harness.login('auditor', 'auditor-fixture-password')).accessToken
})

beforeEach(async () => {
  await harness.prisma.auditEvent.deleteMany({})
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('HEAD /audit/stream', () => {
  it('clears the heartbeat without starting the polling loop', async () => {
    const intervals = vi.spyOn(globalThis, 'setInterval')
    const clear = vi.spyOn(globalThis, 'clearInterval')
    const poll = vi.spyOn(harness.prisma.auditEvent, 'findMany')
    const response = await harness.request('/api/v1/audit/stream', {
      method: 'HEAD', headers: { authorization: `Bearer ${token}` },
    })
    expect(response.status).toBe(200)
    expect(response.body).toBeNull()
    const heartbeat = intervals.mock.calls.findIndex(([, ms]) => ms === 30_000)
    expect(heartbeat).toBeGreaterThanOrEqual(0)
    // Cleanup runs after the initial cursor lookup settles.
    await vi.waitFor(() => expect(clear).toHaveBeenCalledWith(intervals.mock.results[heartbeat]!.value))
    expect(poll).not.toHaveBeenCalled()
  })

  it('requires authentication', async () => {
    expect((await harness.request('/api/v1/audit/stream', { method: 'HEAD' })).status).toBe(401)
  })
})

describe('GET /audit/stream', () => {
  it('starts at the current end of the log instead of replaying old rows', async () => {
    for (let index = 0; index < 3; index++) await row('fixture.old', new Date(Date.now() - 60_000 + index))
    const stream = await openStream()
    try {
      const fresh = await row('fixture.new')
      const events = await stream.events(1)
      expect(events.map(event => event.id)).toEqual([fresh])
    } finally {
      await stream.close()
    }
  }, 20_000)

  it('resumes after the event named in Last-Event-ID', async () => {
    const base = Date.now() - 60_000
    const seen = await row('fixture.seen', new Date(base))
    const missed = [await row('fixture.missed', new Date(base + 1)), await row('fixture.missed', new Date(base + 2))]
    const stream = await openStream({ 'last-event-id': seen })
    try {
      const events = await stream.events(2)
      expect(events.map(event => event.id)).toEqual(missed)
    } finally {
      await stream.close()
    }
  }, 20_000)

  it('sends every row that shares a timestamp exactly once, across pages', async () => {
    const stream = await openStream()
    try {
      // More rows than one page, all with the same timestamp.
      const shared = new Date(Date.now() + 1_000)
      const ids: string[] = []
      for (let index = 0; index < 45; index++) ids.push(await row('fixture.burst', shared))
      const events = await stream.events(45)
      expect(events.map(event => event.id)).toEqual([...ids].sort())
      expect(events.every(event => event.timestamp === shared.toISOString())).toBe(true)
      // A repeated row would arrive with a later poll.
      expect(await stream.events(46, 2_500)).toHaveLength(45)
    } finally {
      await stream.close()
    }
  }, 30_000)

  it('stops reading the database as soon as the client disconnects', async () => {
    const findMany = vi.spyOn(harness.prisma.auditEvent, 'findMany')
    const stream = await openStream()
    // Let the stream poll at least once, so the spy is known to see its reads.
    for (let waited = 0; findMany.mock.calls.length === 0 && waited < 5_000; waited += 50) await new Promise(resolve => setTimeout(resolve, 50))
    expect(findMany).toHaveBeenCalled()
    await stream.close()
    await new Promise(resolve => setTimeout(resolve, 200))
    const afterClose = findMany.mock.calls.length
    // The stream polls every two seconds; a stream that keeps running would read again here.
    await new Promise(resolve => setTimeout(resolve, 4_500))
    expect(findMany.mock.calls.length).toBe(afterClose)
  }, 20_000)

  it('still requires the audit read permission', async () => {
    await harness.createUser({ username: 'no-audit', password: 'no-audit-fixture-password' })
    const { accessToken } = await harness.login('no-audit', 'no-audit-fixture-password')
    expect((await harness.request('/api/v1/audit/stream', { headers: { authorization: `Bearer ${accessToken}` } })).status).toBe(403)
    expect((await harness.request('/api/v1/audit/stream')).status).toBe(401)
  })
})
