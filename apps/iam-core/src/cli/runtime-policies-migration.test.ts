/**
 * The run-time policies migration on an existing database: it adds three empty tables and
 * changes nothing else, so it can be undone by dropping them (with its history row), after
 * which the previous release's migration history accepts the database again.
 */
import { cpSync, mkdirSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import Database from '../db/sqlite.js'
import { applyMigrations, planMigrations, readLocalMigrations } from './migrate.js'
import { MIGRATIONS_DIR } from './paths.js'

const MIGRATION = '20261210000000_runtime_policies'
const TABLES = ['browser_client_policies', 'machine_client_audience_grants', 'token_exchange_policies']

function snapshot(path: string) {
  const db = new Database(path, { readonly: true })
  try {
    const objects = (db.prepare(`SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name`).all() as { type: string; name: string; tbl_name: string; sql: string | null }[])
    const rows = Object.fromEntries(objects.filter((object) => object.type === 'table' && object.name !== '_prisma_migrations').map((object) => [object.name, db.prepare(`SELECT * FROM "${object.name}" ORDER BY 1`).all()]))
    return { objects, rows }
  } finally {
    db.close()
  }
}

describe('run-time policies migration', () => {
  it('adds three empty tables to an existing database, changes nothing else, and can be undone', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'oathweave-runtime-policies-migration-'))
    const earlier = join(directory, 'earlier')
    const throughPolicyMigration = join(directory, 'through-policy-migration')
    mkdirSync(earlier)
    mkdirSync(throughPolicyMigration)
    const names = readLocalMigrations(MIGRATIONS_DIR).map((migration) => migration.name)
    const position = names.indexOf(MIGRATION)
    expect(position).toBeGreaterThan(0)
    for (const name of names.slice(0, position)) cpSync(join(MIGRATIONS_DIR, name), join(earlier, name), { recursive: true })
    for (const name of names.slice(0, position + 1)) cpSync(join(MIGRATIONS_DIR, name), join(throughPolicyMigration, name), { recursive: true })
    const path = join(directory, 'iam.db')
    await applyMigrations(path, earlier)

    // An installation with a sign-in, a password, a passkey and a client.
    const seed = new Database(path)
    seed.prepare(`INSERT INTO "users" (id, email, username, "displayName", "passwordHash", "updatedAt") VALUES ('u1', 'kim@example.com', 'kim', 'Kim', '$argon2id$fixture', CURRENT_TIMESTAMP)`).run()
    seed.prepare(`INSERT INTO "webauthn_credentials" (id, "userId", "credentialId", "publicKey", counter) VALUES ('w1', 'u1', 'credential-1', X'0102', 7)`).run()
    seed.prepare(`INSERT INTO "clients" (id, name, "secretHash", "updatedAt") VALUES ('collector', 'collector', '$argon2id$fixture', CURRENT_TIMESTAMP)`).run()
    seed.close()
    const before = snapshot(path)

    const result = await applyMigrations(path, throughPolicyMigration)
    expect(result.appliedNow).toEqual([MIGRATION])
    const after = snapshot(path)
    const added = after.objects.filter((object) => !before.objects.some((existing) => existing.type === object.type && existing.name === object.name))
    expect(added.filter((object) => object.type === 'table').map((object) => object.name)).toEqual(TABLES)
    // Every new index belongs to a new table.
    expect(added.every((object) => TABLES.includes(object.tbl_name))).toBe(true)
    // Every table, index and row that was there is byte for byte what it was.
    expect(after.objects.filter((object) => !added.includes(object))).toEqual(before.objects)
    for (const [table, rows] of Object.entries(before.rows)) expect(after.rows[table], table).toEqual(rows)
    for (const table of TABLES) expect(after.rows[table]).toEqual([])

    // The previous release refuses a history it does not know...
    expect(() => planMigrations(path, earlier)).toThrow(/unknown migration/)
    // ...until the three tables and the history row are gone. Nothing else needs restoring.
    const undo = new Database(path)
    for (const table of TABLES) undo.exec(`DROP TABLE "${table}"`)
    undo.prepare(`DELETE FROM "_prisma_migrations" WHERE migration_name = ?`).run(MIGRATION)
    undo.close()
    expect(planMigrations(path, earlier).pending).toEqual([])
    expect(snapshot(path)).toEqual(before)
    // And it applies again.
    expect((await applyMigrations(path, throughPolicyMigration)).appliedNow).toEqual([MIGRATION])
  })
})
