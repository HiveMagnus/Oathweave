import { cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import Database from '../db/sqlite.js'
import { applyMigrations, readLocalMigrations } from './migrate.js'
import { MIGRATIONS_DIR } from './paths.js'

const MIGRATION = '20261210000100_installation_links'

it('keeps an existing client, global role and browser session intact during the link migration', async () => {
  const root = mkdtempSync(join(tmpdir(), 'oathweave-installation-migration-'))
  const earlier = join(root, 'earlier')
  const throughLinks = join(root, 'through-links')
  const database = join(root, 'fixture.db')
  try {
    mkdirSync(earlier)
    mkdirSync(throughLinks)
    const names = readLocalMigrations(MIGRATIONS_DIR).map(row => row.name)
    const index = names.indexOf(MIGRATION)
    expect(index).toBeGreaterThan(0)
    for (const name of names.slice(0, index)) cpSync(join(MIGRATIONS_DIR, name), join(earlier, name), { recursive: true })
    for (const name of names.slice(0, index + 1)) cpSync(join(MIGRATIONS_DIR, name), join(throughLinks, name), { recursive: true })
    await applyMigrations(database, earlier)
    const before = new Database(database)
    try {
      before.exec(`
        INSERT INTO clients (id, name, "secretHash", "updatedAt") VALUES ('fixture-ui', 'Fixture UI', 'fixture-hash', CURRENT_TIMESTAMP);
        INSERT INTO users (id, email, username, "displayName", "passwordHash", "updatedAt") VALUES ('fixture-user', 'user@example.com', 'fixture', 'Fixture User', 'fixture-hash', CURRENT_TIMESTAMP);
        INSERT INTO roles (id, name, label, permissions, "updatedAt") VALUES ('fixture-role', 'fixture-role', 'Fixture role', '["hivemem:read"]', CURRENT_TIMESTAMP);
        INSERT INTO user_role_assignments ("userId", "roleId") VALUES ('fixture-user', 'fixture-role');
        INSERT INTO sessions (id, "userId", "expiresAt") VALUES ('fixture-session', 'fixture-user', '2099-01-01 00:00:00');
      `)
    } finally {
      before.close()
    }

    expect((await applyMigrations(database, throughLinks)).appliedNow).toEqual([MIGRATION])
    const after = new Database(database)
    try {
      expect(after.prepare(`SELECT "secretHash", active, "installationId" FROM clients WHERE id = 'fixture-ui'`).get())
        .toMatchObject({ secretHash: 'fixture-hash', active: 1, installationId: null })
      expect(after.prepare(`SELECT "userId", "roleId" FROM user_role_assignments`).all())
        .toEqual([{ userId: 'fixture-user', roleId: 'fixture-role' }])
      expect(after.prepare(`SELECT "userId", "revokedAt" FROM sessions WHERE id = 'fixture-session'`).get())
        .toMatchObject({ userId: 'fixture-user', revokedAt: null })
      expect(after.prepare(`SELECT * FROM linked_installations`).all()).toEqual([])
      expect(after.prepare(`SELECT * FROM installation_role_assignments`).all()).toEqual([])
    } finally {
      after.close()
    }
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
