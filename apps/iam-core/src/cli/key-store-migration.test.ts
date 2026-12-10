/**
 * The key store migration on an existing database: it adds the two tables and gives the
 * built-in roles that read every other resource `iam:keys:read`, once, leaving every other
 * role and permission as it was.
 */
import { cpSync, mkdirSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import Database from '../db/sqlite.js'
import { applyMigrations, readLocalMigrations } from './migrate.js'
import { MIGRATIONS_DIR } from './paths.js'

const MIGRATION = '20261203000000_key_store'

describe('key store migration', () => {
  it('adds the tables and iam:keys:read to the built-in reading roles of an existing database', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'oathweave-key-store-migration-'))
    const earlier = join(directory, 'earlier')
    mkdirSync(earlier)
    const through = join(directory, 'through')
    mkdirSync(through)
    const names = readLocalMigrations(MIGRATIONS_DIR).map((migration) => migration.name)
    const position = names.indexOf(MIGRATION)
    expect(position).toBeGreaterThan(0)
    for (const name of names.slice(0, position)) cpSync(join(MIGRATIONS_DIR, name), join(earlier, name), { recursive: true })
    for (const name of names.slice(0, position + 1)) cpSync(join(MIGRATIONS_DIR, name), join(through, name), { recursive: true })
    const path = join(directory, 'iam.db')
    await applyMigrations(path, earlier)

    const before = new Database(path)
    const insert = before.prepare(`INSERT INTO "roles" (id, name, label, "isSystem", permissions, "createdAt", "updatedAt") VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`)
    insert.run('r1', 'SUPER_ADMIN', 'Super Administrator', 1, JSON.stringify(['iam:users:read', 'iam:audit:read']))
    insert.run('r2', 'IAM_ADMIN', 'IAM Administrator', 1, JSON.stringify(['iam:users:read']))
    insert.run('r3', 'OPERATOR', 'Operator', 1, JSON.stringify(['iam:audit:read', 'iam:keys:read']))
    insert.run('r4', 'VIEWER', 'Viewer', 1, JSON.stringify(['iam:users:read', 'iam:audit:read']))
    insert.run('r5', 'SERVICE', 'Service Account', 1, JSON.stringify(['iam:tokens:introspect']))
    // A custom role that happens to carry a built-in name's permissions, and one with a broken list.
    insert.run('r6', 'CUSTOM_ADMIN', 'Custom', 0, JSON.stringify(['iam:users:read']))
    insert.run('r7', 'BROKEN', 'Broken', 1, 'not json')
    before.close()

    const result = await applyMigrations(path, through)
    expect(result.appliedNow).toEqual([MIGRATION])
    const after = new Database(path, { readonly: true })
    try {
      const permissions = Object.fromEntries((after.prepare('SELECT name, permissions FROM "roles"').all() as { name: string; permissions: string }[]).map((row) => [row.name, row.permissions]))
      expect(JSON.parse(permissions['SUPER_ADMIN']!)).toEqual(['iam:users:read', 'iam:audit:read', 'iam:keys:read'])
      expect(JSON.parse(permissions['IAM_ADMIN']!)).toEqual(['iam:users:read', 'iam:keys:read'])
      expect(JSON.parse(permissions['OPERATOR']!)).toEqual(['iam:audit:read', 'iam:keys:read'])
      expect(JSON.parse(permissions['VIEWER']!)).toEqual(['iam:users:read', 'iam:audit:read'])
      expect(JSON.parse(permissions['SERVICE']!)).toEqual(['iam:tokens:introspect'])
      expect(JSON.parse(permissions['CUSTOM_ADMIN']!)).toEqual(['iam:users:read'])
      expect(permissions['BROKEN']).toBe('not json')
      const tables = (after.prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'signing_%' ORDER BY name`).all() as { name: string }[]).map((row) => row.name)
      expect(tables).toEqual(['signing_key_versions', 'signing_keys'])
      expect(after.prepare('SELECT count(*) AS count FROM "signing_keys"').get()).toEqual({ count: 0 })
    } finally {
      after.close()
    }
  })
})
