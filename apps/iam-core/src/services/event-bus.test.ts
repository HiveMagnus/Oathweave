import { beforeEach, describe, expect, it, vi } from 'vitest'

const redis = vi.hoisted(() => ({
  instances: [] as Array<{ url: string; options: unknown }>,
  publish: vi.fn(async (_channel: string, _payload: string): Promise<number> => 1),
}))

vi.mock('ioredis', () => ({
  Redis: class {
    constructor(url: string, options: unknown) {
      redis.instances.push({ url, options })
    }
    publish(channel: string, payload: string) {
      return redis.publish(channel, payload)
    }
  },
}))

const { eventBus } = await import('./event-bus.js')

describe('eventBus.publish', () => {
  beforeEach(() => redis.publish.mockClear())

  it('publishes JSON on the prefixed channel over one lazily opened connection', async () => {
    await eventBus.publish('auth.lockout', { userId: 'fixture-user', attempts: 5 })
    await eventBus.publish('auth.lockout', { userId: 'fixture-other' })

    expect(redis.instances).toHaveLength(1)
    expect(redis.instances[0]!.options).toEqual({ maxRetriesPerRequest: 3, lazyConnect: true })
    expect(redis.publish.mock.calls).toEqual([
      ['hive-iam:events:auth.lockout', '{"userId":"fixture-user","attempts":5}'],
      ['hive-iam:events:auth.lockout', '{"userId":"fixture-other"}'],
    ])
  })

  it('drops the event when Redis refuses it', async () => {
    redis.publish.mockRejectedValueOnce(new Error('connection refused'))
    await expect(eventBus.publish('auth.lockout', { userId: 'fixture-user' })).resolves.toBeUndefined()
    expect(redis.instances).toHaveLength(1)
  })
})
