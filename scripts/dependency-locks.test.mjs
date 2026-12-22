import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

const read = (path) => JSON.parse(readFileSync(new URL('../' + path, import.meta.url), 'utf8'))

// Workspace installs use the root lock only. Standalone deployments also need the
// fixes declared in the server manifest, even when a package is nested under Prisma.
for (const prefix of ['', 'apps/iam-core/']) {
  test(prefix + 'package-lock.json honors exact dependency overrides', () => {
    const { overrides } = read(prefix + 'package.json')
    const { packages } = read(prefix + 'package-lock.json')
    for (const [name, version] of Object.entries(overrides)) {
      if (typeof version !== 'string' || !/^\d+\.\d+\.\d+$/.test(version)) continue
      for (const [path, entry] of Object.entries(packages)) {
        if (('/' + path).endsWith('/node_modules/' + name)) {
          assert.equal(entry.version, version, prefix + path + ' differs from its override')
        }
      }
    }
  })
}
