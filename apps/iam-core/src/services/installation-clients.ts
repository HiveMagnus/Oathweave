import { createHash, timingSafeEqual } from 'node:crypto'
import { formatLinkAudience } from '@hivemagnus/hive-common/link'
import type { Prisma } from '../db/generated/index.js'
import { installationClientPrefix, policyRegistry } from './policy-registry.js'
import type { InstallationLink } from './installation-links.js'
import { applyOpsInstallationGrants } from './installation-ops-grants.js'

/** Only Agent-side APIs have confidential clients here. Each starts without operator permissions. */
export const AGENT_PRODUCTS = new Set(['emberpath', 'hivemem', 'hiveskills', 'chattermost', 'emberfold', 'hivexui'])
const LINK_HASH_PREFIX = 'link-sha256:'

export function installationProductClientId(installationId: string, product: string): string {
  return installationClientPrefix(installationId) + product
}

/** The installer creates a canonical base64url secret from 32 random bytes and sends only its digest. */
export function verifyInstallationClientSecret(storedHash: string, suppliedSecret: string): boolean {
  if (!storedHash.startsWith(LINK_HASH_PREFIX) || !/^[A-Za-z0-9_-]{43}$/.test(suppliedSecret)) return false
  if (Buffer.from(suppliedSecret, 'base64url').toString('base64url') !== suppliedSecret) return false
  const hash = storedHash.slice(LINK_HASH_PREFIX.length)
  if (!/^[0-9a-f]{64}$/.test(hash)) return false
  return timingSafeEqual(Buffer.from(hash, 'hex'), createHash('sha256').update(suppliedSecret).digest())
}

export async function provisionInstallationProductClients(tx: Prisma.TransactionClient, link: InstallationLink): Promise<void> {
  for (const product of link.products) {
    const clientId = installationProductClientId(link.id, product)
    const grant = policyRegistry.checkMachineGrant({
      clientId,
      audience: formatLinkAudience(product, link.id),
      installationId: link.id,
      issuer: 'browser',
      lifetimeSeconds: 900,
      permissions: [],
    })
    await tx.client.create({
      data: {
        id: clientId, name: clientId, installationId: link.id, clientType: 'confidential',
        secretHash: LINK_HASH_PREFIX + link.clientSecretHashes[product], grantTypes: '["client_credentials"]',
      },
    })
    await tx.machineClientAudienceGrant.create({
      data: { ...grant, permissions: JSON.stringify(grant.permissions) },
    })
  }
}

export async function replaceInstallationProductSecret(tx: Prisma.TransactionClient, link: InstallationLink, product: string, hash: string): Promise<void> {
  await tx.client.updateMany({
    where: { id: installationProductClientId(link.id, product), installationId: link.id },
    data: { secretHash: LINK_HASH_PREFIX + hash },
  })
}

export async function applyInstallationClientStatus(tx: Prisma.TransactionClient, link: InstallationLink): Promise<void> {
  const where = { installationId: link.id }
  const retired = link.status === 'revoked' || link.status === 'left'
  await tx.client.updateMany({ where, data: { active: link.status === 'active', ...(retired ? { secretHash: null } : {}) } })
  if (retired) {
    await tx.machineClientAudienceGrant.deleteMany({ where })
    await tx.browserClientPolicy.deleteMany({ where })
    await tx.tokenExchangePolicy.deleteMany({ where })
    await tx.installationRoleAssignment.deleteMany({ where })
  }
  await applyOpsInstallationGrants(tx, link)
}
