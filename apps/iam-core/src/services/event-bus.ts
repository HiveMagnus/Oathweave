/**
 * Redis Pub/Sub notifications of IAM events for other services (`hive-iam:events:<channel>`,
 * JSON payload). Publishing never fails the caller: without Redis the event is dropped.
 */

import { Redis } from 'ioredis'

const REDIS_URL = process.env['REDIS_URL'] ?? 'redis://127.0.0.1:6379'
const CHANNEL_PREFIX = 'hive-iam:events:'

let publisher: Redis | undefined

export const eventBus = {
  async publish(channel: string, data: unknown): Promise<void> {
    const payload = JSON.stringify(data)
    try {
      // One connection, opened by the first publish and reused (it reconnects on its own).
      publisher ??= new Redis(REDIS_URL, { maxRetriesPerRequest: 3, lazyConnect: true })
      await publisher.publish(`${CHANNEL_PREFIX}${channel}`, payload)
    } catch {
      // Redis unavailable: the notification is dropped.
    }
  },
}
