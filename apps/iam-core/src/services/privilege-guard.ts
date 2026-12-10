import type { Context } from 'hono'
import { prisma } from '../db/client.js'
import { accountLockActive } from '../config/auth-limits.js'
import { ApiError, type Principal } from '../types/index.js'
import { clientCredentialsPermissionCeiling } from './token-service.js'
import { parsePermissionList, userEffectiveGrants, type RoleGrant } from './effective-grants.js'
import { isRouterDelegatedPrincipal, isRouterProxyPrincipal, legacyRouterOperatorHeader, MAX_OPERATOR_HEADER_BYTES, parseRouterOperatorClaim, ROUTER_PROXY_CLIENT_ID } from './router-operator.js'
import { ENROLLMENT_ACTOR, parseTokenExchangePolicies, TOKEN_EXCHANGE_GRANT } from './token-exchange-policy.js'
import { policyRegistry } from './policy-registry.js'

export { isRouterProxyPrincipal, routerOperatorAttributed } from './router-operator.js'

export { parsePermissionList }

/**
 * Privilege guard. Without it, anyone with iam:roles:write could grant themselves
 * SUPER_ADMIN, and anyone with iam:users:write could reset a SUPER_ADMIN's password.
 *
 * Rules, for everyone except unrestricted actors:
 * - You may only grant (through roles, groups or service accounts) permissions you hold.
 * - You may only manage (change, lock, reset, delete, re-key, map a system login to) an
 *   account whose permissions are all ones you hold.
 * - Only SUPER_ADMIN may grant SUPER_ADMIN or manage a SUPER_ADMIN account.
 * - Only SUPER_ADMIN may change sign-in (authorization_code) clients or the Router's client,
 *   because controlling them means controlling other people's sign-ins.
 * - Only SUPER_ADMIN may change a token-exchange client (one with the token-exchange grant, or
 *   named in IAM_TOKEN_EXCHANGE_POLICIES as an exchanging client or as an actor), because its
 *   secret mints tokens that act for other people.
 *
 * Unrestricted actors are SUPER_ADMIN holders (IAM roles also carry permissions for other
 * services, such as memory:read, which SUPER_ADMIN itself does not hold). Nothing a caller
 * writes makes it one.
 *
 * The Router's console reaches IAM in two ways, and neither takes authority from a header:
 * - For an operator who is an IAM user, the Router exchanges that person's token (RFC 8693) and
 *   calls with the result. The person is the subject, so the request is checked against the
 *   grants that person holds now, SUPER_ADMIN included; the Router is the actor on record.
 * - With its own client-credentials token (OS-mode operators, the Router's own reads) the request
 *   has the client's permissions and is never unrestricted. `x-hive-operator` names the operator
 *   for the audit trail (router-operator.ts); it can narrow the request, never widen it
 *   (routerClientActor below).
 *
 * IAM_LEGACY_ROUTER_OPERATOR_HEADER=true restores, for one release, the earlier rule that the
 * header decides who acts: see legacyRouterActor below.
 */

export const SUPER_ADMIN_ROLE = 'SUPER_ADMIN'

export interface Actor {
  readonly userId: string | undefined
  readonly unrestricted: boolean
  readonly permissions: ReadonlySet<string>
}

/** Permissions in `required` that `actor` does not hold. Empty for unrestricted actors. */
export function missingPermissions(actor: Actor, required: Iterable<string>): string[] {
  if (actor.unrestricted) return []
  return [...new Set(required)].filter((permission) => !actor.permissions.has(permission)).sort()
}

function deny(message: string): never {
  throw new ApiError(403, 'PRIVILEGE_ESCALATION', message)
}

function assertSubset(actor: Actor, required: Iterable<string>, action: string): void {
  const missing = missingPermissions(actor, required)
  if (missing.length > 0) deny(`Cannot ${action}: it needs permissions you do not hold (${missing.join(', ')})`)
}

function assertUnrestricted(actor: Actor, action: string): void {
  if (!actor.unrestricted) deny(`Cannot ${action}: only ${SUPER_ADMIN_ROLE} may do this`)
}

function toGrants(rows: ReadonlyArray<{ role: { name: string; permissions: string } }>): RoleGrant[] {
  return rows.map((row) => ({ name: row.role.name, permissions: parsePermissionList(row.role.permissions) }))
}

const ROLE_FIELDS = { select: { name: true, permissions: true } } as const

function actorFromGrants(userId: string | undefined, grants: readonly RoleGrant[]): Actor {
  return {
    userId,
    unrestricted: grants.some((grant) => grant.name === SUPER_ADMIN_ROLE),
    permissions: new Set(grants.flatMap((grant) => grant.permissions)),
  }
}

/** The person behind a request, with the grants they hold now (direct and group roles). */
async function personActor(userId: string, description: string): Promise<Actor> {
  const user = await prisma.user.findUnique({ where: { id: userId }, select: { id: true, active: true, lockedUntil: true } })
  if (!user || !user.active || accountLockActive(user.lockedUntil)) {
    throw new ApiError(403, 'FORBIDDEN', `${description} is not active`)
  }
  return actorFromGrants(user.id, await userEffectiveGrants(user.id))
}

export interface RouterOperator {
  readonly authMode: 'os' | 'iam-oidc' | undefined
  readonly iamSubject: string | undefined
}

/** The header as the deprecated rule reads it (legacyRouterActor). */
export function parseRouterOperator(raw: string | undefined): RouterOperator | null {
  if (!raw || raw.length > MAX_OPERATOR_HEADER_BYTES) return null
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch {
    return null
  }
  if (!value || typeof value !== 'object') return null
  const record = value as Record<string, unknown>
  const authMode = record['authMode'] === 'os' || record['authMode'] === 'iam-oidc' ? record['authMode'] : undefined
  const subject = record['iamSubject']
  const iamSubject = typeof subject === 'string' && subject.length > 0 && subject.length <= 200 ? subject : undefined
  return { authMode, iamSubject }
}

/**
 * Deprecated (IAM_LEGACY_ROUTER_OPERATOR_HEADER=true): the Router's header decides who acts.
 * Anyone holding the Router's client secret can write that header, so this makes the secret
 * worth a SUPER_ADMIN. It exists only so a Router that predates operator token exchange keeps
 * working until it is upgraded.
 */
async function legacyRouterActor(c: Context, principal: Principal): Promise<Actor> {
  const operator = parseRouterOperator(c.req.header('x-hive-operator'))
  if (operator?.authMode !== 'iam-oidc') {
    return { userId: undefined, unrestricted: true, permissions: new Set(principal.permissions) }
  }
  if (!operator.iamSubject) throw new ApiError(403, 'FORBIDDEN', 'The Router did not identify the IAM user behind this request')
  return personActor(operator.iamSubject, 'The IAM user behind this Router request')
}

/**
 * The Router's own client token: the client's permissions, never unrestricted, and never a
 * person (no `userId`, so the rule that people may manage their own account cannot be claimed).
 *
 * The header cannot add to that, but it may take away. A Router that predates operator token
 * exchange names the IAM user at its console here (`authMode: "iam-oidc"`); the request is then
 * limited to what both the client and that user hold, so running such a Router against this
 * server widens nobody's reach. Whoever forges the header gains nothing by it: leaving the claim
 * out yields the client's own permissions, which is the ceiling either way.
 */
async function routerClientActor(c: Context, principal: Principal): Promise<Actor> {
  const own = new Set(principal.permissions)
  const claim = parseRouterOperatorClaim(c.req.header('x-hive-operator'))
  if (claim?.authMode !== 'iam-oidc') return { userId: undefined, unrestricted: false, permissions: own }
  if (!claim.iamSubject) throw new ApiError(403, 'FORBIDDEN', 'The Router did not identify the IAM user behind this request')
  const person = await personActor(claim.iamSubject, 'The IAM user behind this Router request')
  return { userId: undefined, unrestricted: false, permissions: new Set([...own].filter((permission) => person.permissions.has(permission))) }
}

/** Who is really acting on this request, and with which permissions. */
export async function resolveActor(c: Context): Promise<Actor> {
  const principal = c.get('principal') as Principal | undefined
  if (!principal) throw new ApiError(401, 'UNAUTHORIZED', 'Authentication required')
  // A person acting through the Router's console: the verified subject of the exchanged token.
  if (isRouterDelegatedPrincipal(principal)) return personActor(principal.sub, 'The person this token acts for')
  if (isRouterProxyPrincipal(principal)) return legacyRouterOperatorHeader() ? legacyRouterActor(c, principal) : routerClientActor(c, principal)
  return {
    userId: principal.actorType === 'USER' ? principal.sub : undefined,
    unrestricted: principal.roles.includes(SUPER_ADMIN_ROLE),
    permissions: new Set(principal.permissions),
  }
}

async function roleGrants(roleIds: readonly string[]): Promise<RoleGrant[]> {
  if (roleIds.length === 0) return []
  const roles = await prisma.role.findMany({ where: { id: { in: [...roleIds] } }, select: { name: true, permissions: true } })
  return roles.map((role) => ({ name: role.name, permissions: parsePermissionList(role.permissions) }))
}

function assertMayHoldGrants(actor: Actor, grants: readonly RoleGrant[], action: string): void {
  if (grants.some((grant) => grant.name === SUPER_ADMIN_ROLE)) assertUnrestricted(actor, action)
  assertSubset(actor, grants.flatMap((grant) => grant.permissions), action)
}

export function assertMayGrantPermissions(actor: Actor, permissions: Iterable<string>, action: string): void {
  assertSubset(actor, permissions, action)
}

export async function assertMayAssignRoles(actor: Actor, roleIds: readonly string[], action: string): Promise<void> {
  assertMayHoldGrants(actor, await roleGrants(roleIds), action)
}

/** A role may only be edited or deleted by someone who holds everything it grants. */
export async function assertMayManageRole(actor: Actor, roleId: string, action: string): Promise<void> {
  assertMayHoldGrants(actor, await roleGrants([roleId]), action)
}

export async function assertMayManageUser(actor: Actor, userId: string, action: string): Promise<void> {
  if (actor.unrestricted || actor.userId === userId) return
  assertMayHoldGrants(actor, await userEffectiveGrants(userId), action)
}

export async function assertMayManageGroup(actor: Actor, groupId: string, action: string): Promise<void> {
  if (actor.unrestricted) return
  assertMayHoldGrants(actor, toGrants(await prisma.groupRoleAssignment.findMany({ where: { groupId }, include: { role: ROLE_FIELDS } })), action)
}

export async function assertMayManageServiceAccount(actor: Actor, serviceAccountId: string, action: string): Promise<void> {
  if (actor.unrestricted) return
  assertMayHoldGrants(actor, toGrants(await prisma.serviceAccountRoleAssignment.findMany({ where: { serviceAccountId }, include: { role: ROLE_FIELDS } })), action)
}

let exchangeParties: { raw: string | undefined; ids: ReadonlySet<string> } | undefined

/** Client IDs IAM_TOKEN_EXCHANGE_POLICIES names: the exchanging clients and the actors they may present. */
function tokenExchangeParties(): ReadonlySet<string> {
  const raw = process.env['IAM_TOKEN_EXCHANGE_POLICIES']
  if (exchangeParties && exchangeParties.raw === raw) return withStoredParties(exchangeParties.ids)
  const ids = new Set<string>([ENROLLMENT_ACTOR])
  try {
    for (const [clientId, policy] of Object.entries(parseTokenExchangePolicies(raw))) {
      ids.add(clientId)
      for (const audience of Object.values(policy.audiences)) for (const actor of audience.actors) ids.add(actor)
    }
  } catch {
    // The server does not start with an invalid value; here it only means no extra names.
  }
  exchangeParties = { raw, ids }
  return withStoredParties(ids)
}

/** The same, with the clients and actors the policy registry's database layer names. */
function withStoredParties(ids: ReadonlySet<string>): ReadonlySet<string> {
  const stored = policyRegistry.databaseTokenExchangeParties()
  return stored.length === 0 ? ids : new Set([...ids, ...stored])
}

/** Changing a client's secret, redirect URIs or grants: see the rules at the top of this file. */
export function assertMayManageClient(actor: Actor, client: { id?: string; name: string; grantTypes: unknown }, action: string): void {
  if (actor.unrestricted) return
  const grantTypes = parsePermissionList(client.grantTypes)
  // The device grant signs people in too.
  if (client.name === ROUTER_PROXY_CLIENT_ID || grantTypes.includes('authorization_code') || grantTypes.includes('urn:ietf:params:oauth:grant-type:device_code')) assertUnrestricted(actor, action)
  // A token-exchange client mints tokens that act for other people; so does a client the policy
  // lets present itself as the actor.
  const parties = tokenExchangeParties()
  if (grantTypes.includes(TOKEN_EXCHANGE_GRANT) || parties.has(client.name) || (client.id !== undefined && parties.has(client.id))) assertUnrestricted(actor, action)
  assertSubset(actor, clientCredentialsPermissionCeiling(client.name), action)
  // Stored audience grants are keyed by the client's identifier.
  if (client.id !== undefined && client.id !== client.name) assertSubset(actor, policyRegistry.machineGrants(client.id).flatMap((grant) => grant.permissions), action)
}
