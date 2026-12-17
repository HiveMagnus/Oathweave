import { metadata } from '../release/runtime.js'
import { PACKAGE_ROOT } from '../cli/paths.js'
import { auditEnqueueHealth } from '../services/audit-service.js'
import { Hono, type Context } from 'hono'
import { prisma } from '../db/client.js'
import { redisConnection } from '../queue/audit-queue.js'
import { IAM_VERSION } from '../config/version.js'
import { authLimitsRelaxed } from '../config/auth-limits.js'

import type { HealthCheck } from '../types/index.js'

export const healthRouter = new Hono()

const CHECK_TIMEOUT_MS = 1500

let releaseMetadata: ReturnType<typeof metadata> | undefined
/** The release fields of package.json, read on first use: they do not change while the server runs. */
function releaseFields(): ReturnType<typeof metadata> {
  return (releaseMetadata ??= metadata(PACKAGE_ROOT))
}

interface QueryableDatabase {
  $queryRawUnsafe(query: string): Promise<unknown>
}

interface PingableRedis {
  ping(): Promise<unknown>
}

interface IamHealthClients {
  database: QueryableDatabase
  redis: PingableRedis
}

export interface IamDependencyReport {
  status: 'healthy' | 'degraded'
  version: string
  uptime: number
  timestamp: string
  authLimitsRelaxed: boolean
  checks: HealthCheck[]
}

async function withTimeout<T>(operation: Promise<T>, timeoutMs: number): Promise<T> {
  let timeout: NodeJS.Timeout | undefined
  try {
    return await Promise.race([
      operation,
      new Promise<never>((_, reject) => {
        timeout = setTimeout(() => reject(new Error('health check timed out')), timeoutMs)
      }),
    ])
  } finally {
    if (timeout) clearTimeout(timeout)
  }
}

function roundedLatency(startedAt: number): number {
  return Math.round((performance.now() - startedAt) * 100) / 100
}

async function timedDependencyCheck(
  name: string,
  operation: Promise<unknown>,
): Promise<HealthCheck> {
  const startedAt = performance.now()
  try {
    await withTimeout(operation, CHECK_TIMEOUT_MS)
    return {
      name,
      status: 'pass',
      latencyMs: roundedLatency(startedAt),
      message: 'connected',
    }
  } catch (error) {
    return {
      name,
      status: 'fail',
      latencyMs: roundedLatency(startedAt),
      message: error instanceof Error ? error.message : 'unreachable',
    }
  }
}

export async function buildIamDependencyReport(clients: IamHealthClients = { database: prisma, redis: redisConnection }): Promise<IamDependencyReport> {
  const checks = await Promise.all([
    timedDependencyCheck('database', clients.database.$queryRawUnsafe('SELECT 1')),
    timedDependencyCheck('redis', clients.redis.ping()),
  ])

  if (auditEnqueueHealth().degraded) checks.push({ name: 'audit-enqueue', status: 'fail', message: 'Audit events could not be queued; inspect IAM logs' })
  const allPass = checks.every((check) => check.status === 'pass')

  return {
    status: allPass ? 'healthy' : 'degraded',
    ...releaseFields(),
    version: IAM_VERSION,
    uptime: Math.floor(process.uptime()),
    timestamp: new Date().toISOString(),
    authLimitsRelaxed: authLimitsRelaxed(),
    checks,
  }
}

async function dependencyReport(c: Context): Promise<Response> {
  const report = await buildIamDependencyReport()
  return c.json(report, report.status === 'healthy' ? 200 : 503)
}

healthRouter.get('/', dependencyReport)

healthRouter.get('/live', (c) => c.json({
  ...releaseFields(),
  status: 'ok',
  version: IAM_VERSION,
  uptime: Math.floor(process.uptime()),
  timestamp: new Date().toISOString(),
  authLimitsRelaxed: authLimitsRelaxed(),
  checks: [{ name: 'process', status: 'pass', message: 'running' }],
}))

healthRouter.get('/dependencies', dependencyReport)
healthRouter.get('/ready', dependencyReport)
