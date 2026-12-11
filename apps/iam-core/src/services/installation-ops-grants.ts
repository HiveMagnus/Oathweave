import { formatLinkAudience } from '@hivemagnus/hive-common/link'
import { env } from '../config/env.js'
import type { Prisma } from '../db/generated/index.js'
import type { InstallationLink } from './installation-links.js'
import { policyRegistry, PolicyRefusedError } from './policy-registry.js'

/** Grant configured Ops clients access to this link's actual product audiences. The grant rows
 * belong to Ops, never to a client the Agent installation owns. Lifecycle mutations use the same
 * transaction, and the caller refreshes Oathweave's in-process policy snapshot after commit. */
export async function applyOpsInstallationGrants(tx: Prisma.TransactionClient, link: InstallationLink): Promise<void> {
  if (link.status !== 'active') {
    await tx.machineClientAudienceGrant.deleteMany({
      where: { installationId: null, audience: { in: link.products.map(product => formatLinkAudience(product, link.id)) } },
    })
    return
  }
  for (const [clientId, products] of Object.entries(env.IAM_LINK_OPS_GRANTS_JSON)) {
    const selected = Object.entries(products).filter(([product]) => link.products.includes(product))
    if (selected.length === 0) continue
    const client = await tx.client.findUnique({ where: { id: clientId }, select: { installationId: true, clientType: true, active: true } })
    if (!client || client.installationId !== null || client.clientType !== 'confidential' || !client.active)
      throw new PolicyRefusedError('A configured linked-product client is not an active confidential Ops client')
    const existing = await tx.machineClientAudienceGrant.findMany({ where: { clientId } })
    const issuer = policyRegistry.machineIssuer(clientId)
    for (const [product, permissions] of selected) {
      const audience = formatLinkAudience(product, link.id)
      const grant = policyRegistry.checkMachineGrant({ clientId, audience, installationId: null, issuer, lifetimeSeconds: 300, permissions })
      policyRegistry.assertOneOwner(existing, grant)
      const data = { permissions: JSON.stringify(grant.permissions), lifetimeSeconds: grant.lifetimeSeconds, issuer, installationId: null }
      await tx.machineClientAudienceGrant.upsert({
        where: { clientId_audience: { clientId, audience } },
        create: { clientId, audience, ...data },
        update: data,
      })
    }
  }
}
