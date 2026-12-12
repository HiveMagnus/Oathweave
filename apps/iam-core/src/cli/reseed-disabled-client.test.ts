/** Running the seed again on an existing store leaves a client an administrator turned off, off. */
import { spawnSync } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from '@photostructure/sqlite'
import { describe, expect, it } from 'vitest'
import { applyMigrations } from './migrate.js'
import { MIGRATIONS_DIR } from './paths.js'

const packageRoot = resolve(import.meta.dirname, '../..')
const tsx = createRequire(import.meta.url).resolve('tsx/cli')

function seed(database: string): void {
  const result = spawnSync(process.execPath, [tsx, 'prisma/seed.ts'], {
    cwd: packageRoot,
    encoding: 'utf8',
    env: {
      PATH: process.env['PATH'] ?? '',
      NODE_ENV: 'test',
      DATABASE_URL: `file:${database}`,
      SEED_ADMIN_PASSWORD: 'seed-admin-fixture-password',
      SEED_HIVE_CLIENT_SECRET: 'h'.repeat(40),
      SEED_HIVE_ROUTER_CLIENT_SECRET: 'r'.repeat(40),
      SEED_SECURITY_EXPORTER_CLIENT_SECRET: 's'.repeat(40),
      SEED_EXAMPLE_PORTAL_CLIENT_SECRET: 'p'.repeat(40),
    },
  })
  if (result.status !== 0) throw new Error(`seed failed: ${result.stderr || result.stdout}`)
}

function clients(database: string): Record<string, { active: number; grantTypes: string; secretHash: string | null }> {
  const connection = new DatabaseSync(database)
  try {
    const rows = connection.prepare('SELECT id, active, grantTypes, secretHash FROM clients').all() as { id: string; active: number; grantTypes: string; secretHash: string | null }[]
    return Object.fromEntries(rows.map((row) => [row.id, row]))
  } finally {
    connection.close()
  }
}

describe('running the seed again', () => {
  it('does not turn a disabled built-in client back on', () => {
    const database = join(mkdtempSync(join(tmpdir(), 'oathweave-reseed-')), 'iam.db')
    applyMigrations(database, MIGRATIONS_DIR)
    seed(database)
    const first = clients(database)
    expect(first['hive-router']).toBeUndefined()
    for (const id of ['security-exporter', 'example-portal']) expect(first[id]?.active).toBe(1)

    // An administrator turns the built-in clients off (PATCH /clients/:id {"active": false}).
    const connection = new DatabaseSync(database)
    connection.prepare("UPDATE clients SET active = 0 WHERE id IN ('security-exporter', 'example-portal')").run()
    connection.close()

    seed(database)
    const second = clients(database)
    for (const id of ['security-exporter', 'example-portal']) {
      expect(second[id]?.active, id).toBe(0)
      // Everything else the seed maintains is still maintained, and the stored secret is kept.
      expect(second[id]?.grantTypes).toBe(first[id]?.grantTypes)
      expect(second[id]?.secretHash).toBe(first[id]?.secretHash)
    }
  }, 120_000)
})
