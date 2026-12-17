import { setTimeout as delay } from 'node:timers/promises'
import { Hono } from 'hono'
import { streamText } from 'hono/streaming'
import { timingSafeEqualString } from '@hivemagnus/hive-common/secrets'
import type { AuditEvent } from '../db/generated/index.js'
import { prisma } from '../db/client.js'
import { authMiddleware } from '../middleware/auth.js'
import { requirePermission } from '../middleware/rbac.js'
import { logAuditEvent } from '../services/audit-service.js'
import { env } from '../config/env.js'
import { z } from 'zod'

import type { AuditCategory, ActorType, AuditOutcome } from '../types/index.js'

export const auditRouter = new Hono()

// Byte-length safe: a multi-byte value of the same string length no longer throws.
const constantTimeEqual = timingSafeEqualString

const AUDIT_CATEGORIES: [AuditCategory, ...AuditCategory[]] = [
  'AUTHENTICATION', 'AUTHORIZATION', 'USER_MANAGEMENT', 'ROLE_MANAGEMENT',
  'SERVICE_ACCOUNT', 'SYSTEM_ACCESS', 'TOKEN', 'ADMIN', 'SUDO', 'AGENT',
]
const ACTOR_TYPES: [string, ...string[]] = ['USER', 'SERVICE_ACCOUNT', 'SYSTEM', 'AGENT']
const OUTCOMES: [AuditOutcome, ...AuditOutcome[]] = ['SUCCESS', 'FAILURE', 'DENIED']

const IngestEventSchema = z.object({
  eventType: z.string().min(1),
  category: z.enum(AUDIT_CATEGORIES),
  action: z.string().min(1),
  actorType: z.enum(ACTOR_TYPES as [ActorType, ...ActorType[]]).optional(),
  actorId: z.string().optional(),
  actorEmail: z.string().optional(),
  actorLabel: z.string().optional(),
  outcome: z.enum(OUTCOMES).optional(),
  ipAddress: z.string().optional(),
  hostName: z.string().optional(),
  resourceType: z.string().optional(),
  resourceId: z.string().optional(),
  detail: z.record(z.string(), z.unknown()).optional(),
  source: z.string().optional(),
  targetType: z.string().optional(),
  targetId: z.string().optional(),
})

const QuerySchema = z.object({
  page: z.coerce.number().default(1),
  limit: z.coerce.number().max(200).default(50),
  category: z.string().optional(),
  actorId: z.string().optional(),
  outcome: z.string().optional(),
  eventType: z.string().optional(),
  hostName: z.string().optional(),
  source: z.string().optional(),
  from: z.iso.datetime().optional(),
  to: z.iso.datetime().optional(),
})

auditRouter.get('/', authMiddleware, requirePermission('iam:audit:read'), async (c) => {
  const params = QuerySchema.parse(c.req.query())
  const skip = (params.page - 1) * params.limit

  const where = {
    ...(params.category ? { category: params.category as never } : {}),
    ...(params.actorId ? { actorId: params.actorId } : {}),
    ...(params.outcome ? { outcome: params.outcome as never } : {}),
    ...(params.eventType ? { eventType: { contains: params.eventType } } : {}),
    ...(params.hostName ? { hostName: params.hostName } : {}),
    ...(params.source ? { source: params.source } : {}),
    ...(params.from || params.to
      ? {
          timestamp: {
            ...(params.from ? { gte: new Date(params.from) } : {}),
            ...(params.to ? { lte: new Date(params.to) } : {}),
          },
        }
      : {}),
  }

  const [events, total] = await Promise.all([
    prisma.auditEvent.findMany({
      where,
      skip,
      take: params.limit,
      orderBy: { timestamp: 'desc' },
    }),
    prisma.auditEvent.count({ where }),
  ])

  return c.json({ events: events.map((e) => ({ ...e, detail: typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail })), total, page: params.page, limit: params.limit })
})

// GET /audit/stats
auditRouter.get('/stats', authMiddleware, requirePermission('iam:audit:read'), async (c) => {
  const since = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000) // last 30 days

  // Two passes over the window instead of one per count: every row has an outcome and a category.
  const [byOutcomeRaw, byCategoryRaw] = await Promise.all([
    prisma.auditEvent.groupBy({
      by: ['outcome'],
      _count: { id: true },
      where: { timestamp: { gte: since } },
    }),
    prisma.auditEvent.groupBy({
      by: ['category'],
      _count: { id: true },
      where: { timestamp: { gte: since } },
    }),
  ])

  const byOutcome: Record<string, number> = {}
  let totalEvents = 0
  for (const row of byOutcomeRaw) {
    byOutcome[row.outcome] = row._count.id
    totalEvents += row._count.id
  }
  const byCategory: Record<string, number> = {}
  for (const row of byCategoryRaw) {
    byCategory[row.category] = row._count.id
  }

  return c.json({
    totalEvents,
    successCount: byOutcome['SUCCESS'] ?? 0,
    failureCount: byOutcome['FAILURE'] ?? 0,
    deniedCount: byOutcome['DENIED'] ?? 0,
    byCategory,
  })
})

// GET /audit/export — Export audit events as CSV, JSON, or syslog CEF format
auditRouter.get('/export', authMiddleware, requirePermission('iam:audit:read'), async (c) => {
  const format = (c.req.query('format') ?? 'csv') as 'csv' | 'json' | 'syslog'
  const from = c.req.query('from')
  const to = c.req.query('to')
  const category = c.req.query('category')
  const outcome = c.req.query('outcome')

  const where: Record<string, unknown> = {}
  if (category) where['category'] = category
  if (outcome) where['outcome'] = outcome
  if (from || to) {
    where['timestamp'] = {
      ...(from ? { gte: new Date(from) } : {}),
      ...(to ? { lte: new Date(to) } : {}),
    }
  }

  const events = await prisma.auditEvent.findMany({
    where,
    orderBy: { timestamp: 'desc' },
    take: 50000,
  })

  const dateStr = new Date().toISOString().slice(0, 10)

  if (format === 'json') {
    c.header('Content-Type', 'application/json')
    c.header('Content-Disposition', `attachment; filename="iam-audit-${dateStr}.json"`)
    return c.json({
      events: events.map((e) => ({
        ...e,
        detail: typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail,
      })),
      meta: { total: events.length, exportedAt: new Date().toISOString() },
    })
  }

  if (format === 'syslog') {
    // Common Event Format (CEF) for SIEM ingestion
    c.header('Content-Type', 'text/plain; charset=utf-8')
    c.header('Content-Disposition', `attachment; filename="iam-audit-${dateStr}.cef"`)
    const cefLines = events.map((e) => {
      const severity = e.outcome === 'FAILURE' ? 7 : e.outcome === 'DENIED' ? 8 : 3
      const ext = [
        `src=${e.ipAddress ?? 'unknown'}`,
        `suser=${e.actorEmail ?? e.actorId ?? 'unknown'}`,
        `cat=${e.category}`,
        `outcome=${e.outcome ?? 'UNKNOWN'}`,
        e.hostName ? `dhost=${e.hostName}` : '',
        e.resourceType ? `cs1=${e.resourceType}` : '',
        e.resourceId ? `cs2=${e.resourceId}` : '',
      ].filter(Boolean).join(' ')
      return `CEF:0|Hive|IAM|1.0|${e.eventType}|${e.action}|${severity}|${ext}`
    })
    return c.text(cefLines.join('\n'))
  }

  // CSV format (default)
  c.header('Content-Type', 'text/csv; charset=utf-8')
  c.header('Content-Disposition', `attachment; filename="iam-audit-${dateStr}.csv"`)

  const csvHeader = 'timestamp,eventType,category,action,outcome,actorType,actorId,actorEmail,ipAddress,hostName,resourceType,resourceId,source\n'
  const csvRows = events.map((e) => {
    return [
      e.timestamp.toISOString(),
      e.eventType,
      e.category,
      e.action,
      e.outcome ?? '',
      e.actorType ?? '',
      e.actorId ?? '',
      e.actorEmail ?? '',
      e.ipAddress ?? '',
      e.hostName ?? '',
      e.resourceType ?? '',
      e.resourceId ?? '',
      e.source ?? '',
    ].map((v) => `"${String(v).replace(/"/g, '""')}"`).join(',')
  })

  return c.text(csvHeader + csvRows.join('\n'))
})

// GET /audit/stream — SSE live tail (polling from the DB, no BullMQ pub/sub needed).
// It starts at the current end of the log, or just after the event a reconnecting client names in
// Last-Event-ID (an event's `id`). Rows are read in (timestamp, id) order from a cursor on both,
// so rows that share a timestamp are neither skipped nor repeated. It stops when the client leaves.
const STREAM_PAGE_SIZE = 20
const STREAM_POLL_MS = 2000
const STREAM_KEEPALIVE_MS = 30_000
type StreamCursor = Pick<AuditEvent, 'timestamp' | 'id'>

async function streamStart(lastEventId: string | undefined): Promise<StreamCursor | null> {
  const resumeAfter = lastEventId && lastEventId.length <= 64
    ? await prisma.auditEvent.findUnique({ where: { id: lastEventId }, select: { timestamp: true, id: true } })
    : null
  return resumeAfter ?? prisma.auditEvent.findFirst({ orderBy: [{ timestamp: 'desc' }, { id: 'desc' }], select: { timestamp: true, id: true } })
}

auditRouter.get('/stream', authMiddleware, requirePermission('iam:audit:read'), async (c) => {
  const lastEventId = c.req.header('last-event-id')?.trim()
  const request = c.req.raw.signal
  return streamText(c, async (stream) => {
    const left = new AbortController()
    const leave = () => left.abort()
    stream.onAbort(leave)
    request.addEventListener('abort', leave, { once: true })
    if (request.aborted) leave()
    const heartbeat = setInterval(() => { void stream.write(': keepalive\n\n') }, STREAM_KEEPALIVE_MS)
    try {
      let cursor = await streamStart(lastEventId)

      // Send initial keepalive
      await stream.write(': keepalive\n\n')

      while (!left.signal.aborted) {
        const events: AuditEvent[] = await prisma.auditEvent.findMany({
          ...(cursor ? { where: { OR: [{ timestamp: { gt: cursor.timestamp } }, { timestamp: cursor.timestamp, id: { gt: cursor.id } }] } } : {}),
          orderBy: [{ timestamp: 'asc' }, { id: 'asc' }],
          take: STREAM_PAGE_SIZE,
        })

        for (const evt of events) {
          if (left.signal.aborted) break
          await stream.write(`data: ${JSON.stringify(evt)}\n\n`)
          cursor = { timestamp: evt.timestamp, id: evt.id }
        }

        // A full page means more rows are waiting: read on without pausing.
        if (events.length < STREAM_PAGE_SIZE) await delay(STREAM_POLL_MS, undefined, { signal: left.signal }).catch(() => undefined)
      }
    } finally {
      clearInterval(heartbeat)
      request.removeEventListener('abort', leave)
    }
  })
})

// POST /audit/ingest — called by IAM agent to ship system events
auditRouter.post('/ingest', async (c) => {
  const agentToken = c.req.header('x-agent-token')
  if (!agentToken || !constantTimeEqual(agentToken, env.IAM_AGENT_SECRET)) {
    return c.json({ error: 'UNAUTHORIZED' }, 401)
  }

  let rawEvents: unknown[]
  try {
    rawEvents = await c.req.json()
    if (!Array.isArray(rawEvents)) throw new Error('Expected array')
  } catch {
    return c.json({ error: 'VALIDATION_ERROR', message: 'Body must be a JSON array' }, 400)
  }

  let ingested = 0
  for (const raw of rawEvents) {
    const parsed = IngestEventSchema.safeParse(raw)
    if (parsed.success) {
      await logAuditEvent(parsed.data)
      ingested++
    }
  }

  return c.json({ ingested })
})
