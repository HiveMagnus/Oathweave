import { beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../config/env.js', () => ({ env: {} }))
const access = vi.hoisted(() => vi.fn())
vi.mock('../db/client.js', () => ({
  prisma: { client: { findUnique: async () => ({ active: true, clientType: 'public', installationId: 'alpha' }) } },
}))
vi.mock('./installation-links.js', () => ({
  findInstallation: async () => ({ status: 'active', products: ['hivemem', 'chattermost'] }),
}))
vi.mock('./installation-access.js', () => ({ resolveInstallationAccess: access }))
vi.mock('./policy-registry.js', () => ({
  INSTALLATION_BROWSER_CLIENT_PREFIX: 'hivexui-agents--',
  installationBrowserClientId: (id: string) => 'hivexui-agents--' + id,
  policyRegistry: { browserPolicy: () => ({ audience: 'hivexui@alpha' }) },
}))
const { installationBrowserAccess } = await import('./installation-browser.js')
const token = (audience = 'hivemem@alpha') => installationBrowserAccess('reader', 'hivexui-agents--alpha', audience)

describe('linked memory browser permissions', () => {
  beforeEach(() => { access.mockReset() })
  it('passes explicitly assigned scopes to the linked resource only', async () => {
    const permissions = [
      'hivemem:memories:read', 'hivemem:memories:write', 'hivemem:memories:review',
      'hivemem:inference:compare', 'hivemem:inference:media',
      'hivemem:engineering:read', 'hivemem:engineering:write', 'hivemem:engineering:review',
      'hivemem:engineering:admin', 'hivemem:engineering:private',
    ]
    access.mockResolvedValue({ permissions: [...permissions, 'hivemem:unrelated:write', 'iam:users:write'] })
    expect((await token()).permissions.sort()).toEqual([...permissions].sort())
    expect((await token('hivexui@alpha')).permissions).toEqual([])
    expect((await token('chattermost@alpha')).permissions).toEqual([])
    await expect(token('hivemem@beta')).rejects.toMatchObject({ code: 'INVALID_TARGET' })
    access.mockResolvedValue({ permissions: ['hivemem:memories:read'] })
    expect((await token()).permissions).toEqual(['hivemem:memories:read'])
  })

  it('keeps converted wildcard grants limited to their previous memory permissions', async () => {
    access.mockResolvedValue({ permissions: ['*', 'hivemem:engineering:*'] })
    expect((await token()).permissions).toEqual(['hivemem:admin:all'])
    access.mockResolvedValue({ permissions: ['*', 'hivemem:engineering:read'] })
    expect((await token()).permissions).toEqual(['hivemem:admin:all', 'hivemem:engineering:read'])
    access.mockResolvedValue(null)
    await expect(token()).rejects.toMatchObject({ code: 'ACCESS_DENIED' })
  })
})
