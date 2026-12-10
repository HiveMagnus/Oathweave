/**
 * Writes to the database layer of the policy registry (policy-registry.ts). Internal: no HTTP
 * route calls it yet; the installation join ceremony will.
 *
 * Every write is checked by the registry first (shape, reserved clients, the installation guard,
 * who owns the client, and the environment layer, which wins), and never moves a row from one owner to another: a row
 * an installation wrote is changed only by that installation, and a row without an installation
 * only by a caller that names none. After a write the registry is reloaded, so the change is in
 * force when the call returns. A refused write throws PolicyRefusedError and changes nothing.
 *
 * The caller decides who may write, and records the audit event with the actor it knows.
 */
import { env } from '../config/env.js'
import { prisma } from '../db/client.js'
import { browserIssuer } from './browser-policies.js'
import {
  policyRegistry,
  PolicyRefusedError,
  type BrowserClientPolicyInput,
  type BrowserClientPolicyRecord,
  type MachineAudienceGrant,
  type MachineAudienceGrantInput,
  type TokenExchangeGrant,
  type TokenExchangeGrantInput,
} from './policy-registry.js'

export { PolicyRefusedError }

function owner(installationId: string | null): string {
  return installationId === null ? 'this server' : `installation ${installationId}`
}

function assertSameOwner(existing: { installationId: string | null } | null, installationId: string | null, what: string): void {
  if (existing && existing.installationId !== installationId)
    throw new PolicyRefusedError(`${what} belongs to ${owner(existing.installationId)}; ${owner(installationId)} cannot change it`)
}

/** Tokens of a browser client, or of a machine client on the browser issuer, need a usable IAM_BROWSER_ISSUER. */
function assertBrowserIssuerUsable(): void {
  try {
    browserIssuer(env.JWT_ISSUER)
  } catch {
    throw new PolicyRefusedError('this policy needs the browser issuer: set IAM_BROWSER_ISSUER (or JWT_ISSUER) to an HTTPS issuer URL first')
  }
}

/** Grant a machine client one more audience for client_credentials, or change that grant. */
export async function grantMachineClientAudience(input: MachineAudienceGrantInput): Promise<MachineAudienceGrant> {
  const grant = policyRegistry.checkMachineGrant(input)
  if (grant.issuer === 'browser') assertBrowserIssuerUsable()
  await prisma.$transaction(async (tx) => {
    const rows = await tx.machineClientAudienceGrant.findMany({ where: { clientId: grant.clientId } })
    assertSameOwner(rows.find((row) => row.audience === grant.audience) ?? null, grant.installationId, `The grant of ${grant.audience} to ${grant.clientId}`)
    policyRegistry.assertOneOwner(rows, grant)
    // A client's tokens come from one issuer.
    const other = rows.find((row) => row.audience !== grant.audience && row.issuer !== grant.issuer)
    if (other) throw new PolicyRefusedError(`${grant.clientId} already uses the ${other.issuer} issuer; a grant cannot change it`)
    const data = { permissions: JSON.stringify(grant.permissions), lifetimeSeconds: grant.lifetimeSeconds, issuer: grant.issuer, installationId: grant.installationId }
    await tx.machineClientAudienceGrant.upsert({
      where: { clientId_audience: { clientId: grant.clientId, audience: grant.audience } },
      create: { clientId: grant.clientId, audience: grant.audience, ...data },
      update: data,
    })
  })
  await policyRegistry.refresh()
  return grant
}

/** Take an audience grant away. True when there was one. `installationId` must be its owner (null: this server). */
export async function revokeMachineClientAudience(clientId: string, audience: string, installationId: string | null = null): Promise<boolean> {
  const removed = await prisma.$transaction(async (tx) => {
    const existing = await tx.machineClientAudienceGrant.findUnique({ where: { clientId_audience: { clientId, audience } } })
    if (!existing) return false
    assertSameOwner(existing, installationId, `The grant of ${audience} to ${clientId}`)
    await tx.machineClientAudienceGrant.delete({ where: { id: existing.id } })
    return true
  })
  await policyRegistry.refresh()
  return removed
}

/** Set the browser policy of a public browser client the environment does not name. */
export async function setBrowserClientPolicy(input: BrowserClientPolicyInput): Promise<BrowserClientPolicyRecord> {
  const policy = policyRegistry.checkBrowserPolicy(input)
  assertBrowserIssuerUsable()
  await prisma.$transaction(async (tx) => {
    assertSameOwner(await tx.browserClientPolicy.findUnique({ where: { clientId: policy.clientId } }), policy.installationId, `The browser policy of ${policy.clientId}`)
    const data = { audience: policy.audience, permissions: JSON.stringify(policy.permissions), installationId: policy.installationId }
    await tx.browserClientPolicy.upsert({ where: { clientId: policy.clientId }, create: { clientId: policy.clientId, ...data }, update: data })
  })
  await policyRegistry.refresh()
  return policy
}

/** Remove a stored browser policy. True when there was one. `installationId` must be its owner (null: this server). */
export async function removeBrowserClientPolicy(clientId: string, installationId: string | null = null): Promise<boolean> {
  const removed = await prisma.$transaction(async (tx) => {
    const existing = await tx.browserClientPolicy.findUnique({ where: { clientId } })
    if (!existing) return false
    assertSameOwner(existing, installationId, `The browser policy of ${clientId}`)
    await tx.browserClientPolicy.delete({ where: { clientId } })
    return true
  })
  await policyRegistry.refresh()
  return removed
}

/** Let a client mint delegated tokens for one more audience by token exchange, or change that policy. */
export async function grantTokenExchangeAudience(input: TokenExchangeGrantInput): Promise<TokenExchangeGrant> {
  const grant = policyRegistry.checkTokenExchangeGrant(input)
  await prisma.$transaction(async (tx) => {
    const where = { clientId_audience: { clientId: grant.clientId, audience: grant.audience } }
    policyRegistry.assertOneOwner(await tx.tokenExchangePolicy.findMany({ where: { clientId: grant.clientId } }), grant)
    assertSameOwner(await tx.tokenExchangePolicy.findUnique({ where }), grant.installationId, `The token exchange policy of ${grant.clientId} for ${grant.audience}`)
    const data = {
      permissions: JSON.stringify(grant.permissions),
      lifetimeSeconds: grant.lifetimeSeconds,
      actors: JSON.stringify(grant.actors),
      subjectAudiences: JSON.stringify(grant.subjectAudiences),
      subjectTokenTypes: JSON.stringify(grant.subjectTokenTypes),
      installationId: grant.installationId,
    }
    await tx.tokenExchangePolicy.upsert({ where, create: { clientId: grant.clientId, audience: grant.audience, ...data }, update: data })
  })
  await policyRegistry.refresh()
  return grant
}

/** Remove a stored token-exchange policy. True when there was one. `installationId` must be its owner (null: this server). */
export async function revokeTokenExchangeAudience(clientId: string, audience: string, installationId: string | null = null): Promise<boolean> {
  const removed = await prisma.$transaction(async (tx) => {
    const existing = await tx.tokenExchangePolicy.findUnique({ where: { clientId_audience: { clientId, audience } } })
    if (!existing) return false
    assertSameOwner(existing, installationId, `The token exchange policy of ${clientId} for ${audience}`)
    await tx.tokenExchangePolicy.delete({ where: { id: existing.id } })
    return true
  })
  await policyRegistry.refresh()
  return removed
}

/** Remove every policy an installation owns (it left, or was removed). Returns how many rows went. */
export async function removeInstallationPolicies(installationId: string): Promise<number> {
  const [machine, browser, exchange] = await prisma.$transaction([
    prisma.machineClientAudienceGrant.deleteMany({ where: { installationId } }),
    prisma.browserClientPolicy.deleteMany({ where: { installationId } }),
    prisma.tokenExchangePolicy.deleteMany({ where: { installationId } }),
  ])
  await policyRegistry.refresh()
  return machine.count + browser.count + exchange.count
}
