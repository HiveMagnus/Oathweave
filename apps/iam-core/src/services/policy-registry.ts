/**
 * The policy registry: what machine clients, browser clients and token-exchange clients may do,
 * read from two layers.
 *
 *   1. The environment layer, exactly as before: the built-in policies, and
 *      IAM_MACHINE_CLIENT_POLICIES, IAM_BROWSER_CLIENT_POLICIES and IAM_TOKEN_EXCHANGE_POLICIES,
 *      parsed once when the server starts (client-policies.ts, browser-policies.ts,
 *      token-exchange-environment.ts). It wins wherever both layers name the same thing.
 *   2. The database layer on top: rows of `machine_client_audience_grants`,
 *      `browser_client_policies` and `token_exchange_policies`, written through policy-store.ts
 *      and effective without a restart.
 *
 * With an empty database layer every answer is the environment layer's, unchanged.
 *
 * Readers are synchronous: the database layer is held in memory. `refresh()` loads it (at start,
 * after every write through policy-store.ts, and on a timer for writes by another process).
 *
 * The installation guard. A database row with an `installationId` belongs to one linked
 * installation (an Agent server). Such a row can never carry an `iam:*` permission, and never an
 * audience other than `<product>@<that installation id>` or `hive-registry`. The guard runs when
 * a row is written and again whenever the layer is loaded, so a row that reaches the table some
 * other way grants nothing. Environment policies are not subject to it.
 *
 * Who owns a client. An installation's machine and token-exchange policies can name only that
 * installation's own clients: a client whose id starts with `<installation id>_` (an
 * installation id has no underscore, so the prefix names exactly one installation). The actors
 * an installation's token-exchange policy lists are held to the same rule. Such a row is also
 * refused for a client the environment gives a policy, and all stored policies of one kind for
 * a client have one owner (the oldest row's). An installation's browser client is exactly
 * `hivexui-agents--<installation id>`: one id per installation, which no other installation can
 * name, and which a row of this server cannot take either. So one installation cannot add an
 * audience to another's client, to an environment client or to a client of this server, decide
 * its issuer, make its requests ambiguous, or take a client id that belongs to another
 * installation (also after that installation is removed). Checked on write and on load, like
 * the guard.
 *
 * People's tokens. A stored machine audience grant is for that client's own client_credentials
 * tokens. It never changes the audience or the issuer of a person's token for the client: those
 * come from the browser policy or the environment machine policy (token-service.ts
 * audienceForClient, browser-policies.ts issuerForClient).
 *
 * The loaded database layer itself is held in stored-policies.ts, a module with no imports of
 * its own, so that browser-policies.ts can read it without importing this one. This module does
 * not load the database client until `refresh()` runs.
 */
import { z } from 'zod'
import {
  browserClientPolicySchema,
  EMPTY_STORED_POLICIES,
  machineAudienceGrantSchema,
  replaceStoredPolicies,
  storedPolicies,
  tokenExchangeGrantSchema,
  type BrowserClientPolicyRecord,
  type MachineAudienceGrant,
  type TokenExchangeGrant,
} from './stored-policies.js'
import { browserClientPolicies, browserIssuer, issuerForClient } from './browser-policies.js'
import { builtinClientPolicies, clientCredentialsPolicy, machineClientPolicies, type ClientCredentialsPolicy } from './client-policies.js'
import { BUILTIN_TOKEN_EXCHANGE_POLICIES, tokenExchangePolicies } from './token-exchange-environment.js'
import { ENROLLMENT_ACTOR, SUBJECT_TOKEN_TYPES, type SubjectTokenTypeName, type TokenExchangePolicy } from './token-exchange-policy.js'

export {
  browserClientPolicySchema,
  machineAudienceGrantSchema,
  tokenExchangeGrantSchema,
  type BrowserClientPolicyInput,
  type BrowserClientPolicyRecord,
  type MachineAudienceGrant,
  type MachineAudienceGrantInput,
  type TokenExchangeGrant,
  type TokenExchangeGrantInput,
} from './stored-policies.js'

/** The database layer as stored: unvalidated values, in the order they were created. */
export interface DatabasePolicyRows {
  readonly machineGrants?: readonly unknown[]
  readonly browserPolicies?: readonly unknown[]
  readonly tokenExchangeGrants?: readonly unknown[]
}

// ── The installation guard ──

/** A policy the registry refuses: it breaks the installation guard, or collides with a reserved or environment policy. */
export class PolicyRefusedError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'PolicyRefusedError'
  }
}

/** The one audience every installation may be granted besides its own products. */
export const REGISTRY_AUDIENCE = 'hive-registry'
const PRODUCT_NAME = /^[a-z0-9][a-z0-9-]*$/

/** `<product>@<installationId>` for exactly this installation, or `hive-registry`. */
export function installationAudienceAllowed(audience: string, installation: string): boolean {
  if (audience === REGISTRY_AUDIENCE) return true
  const parts = audience.split('@')
  return parts.length === 2 && PRODUCT_NAME.test(parts[0]!) && parts[1] === installation
}

/** Why an installation-owned policy is refused, or undefined when it passes (or has no installation). */
export function installationGuardViolation(policy: { installationId: string | null; audiences: readonly string[]; permissions: readonly string[] }): string | undefined {
  const installation = policy.installationId
  if (installation === null) return undefined
  const identity = policy.permissions.find((entry) => entry === 'iam' || entry.startsWith('iam:'))
  if (identity !== undefined) return `a policy of installation ${installation} can never carry an iam:* permission (${identity})`
  const foreign = policy.audiences.find((audience) => !installationAudienceAllowed(audience, installation))
  if (foreign !== undefined) return `a policy of installation ${installation} can name only <product>@${installation} or ${REGISTRY_AUDIENCE} as an audience, not ${foreign}`
  return undefined
}

/** The id prefix of the clients an installation owns: `<installation id>_`. */
export function installationClientPrefix(installation: string): string {
  return `${installation}_`
}

/** The id of an installation's own browser client. */
export const INSTALLATION_BROWSER_CLIENT_PREFIX = 'hivexui-agents--'
export function installationBrowserClientId(installation: string): string {
  return `${INSTALLATION_BROWSER_CLIENT_PREFIX}${installation}`
}

/** Whether this client id is one the installation owns. */
export function installationOwnsClient(clientId: string, installation: string): boolean {
  const prefix = installationClientPrefix(installation)
  return clientId.length > prefix.length && clientId.startsWith(prefix)
}

function ownerName(installationId: string | null): string {
  return installationId === null ? 'this server' : `installation ${installationId}`
}

// ── Effective policies ──

export type PolicySource = 'builtin' | 'environment' | 'database'

export interface BrowserPolicy {
  readonly audience: string
  readonly permissions: readonly string[]
}

/** The answer to "what may this machine client's client_credentials token carry, for this audience?" */
export type MachinePolicyResolution =
  | { readonly ok: true; readonly policy: ClientCredentialsPolicy | undefined; readonly source: PolicySource | undefined }
  | { readonly ok: false; readonly reason: 'audience_required' | 'audience_not_granted' }

/** A token-exchange audience entry. `subject` is set on database entries: what they accept, in place of the policy's own lists. */
export type TokenExchangeAudience = TokenExchangePolicy['audiences'][string] & {
  readonly subject?: { readonly audiences: readonly string[]; readonly tokenTypes: readonly SubjectTokenTypeName[] }
}

export interface EffectiveTokenExchangePolicy {
  readonly subjectAudiences: readonly string[]
  readonly subjectTokenTypes: readonly SubjectTokenTypeName[]
  readonly audiences: Readonly<Record<string, TokenExchangeAudience>>
  /** True while the client runs on its built-in policy (no environment policy in its place). */
  readonly builtin: boolean
}

/** Audiences an identity-enrollment delegation (the `oathweave-enrollment` actor) may be addressed to. */
const ENROLLMENT_DELEGATION_AUDIENCES: readonly string[] = Object.freeze(['emberpath', 'hivemem'])

function own<T>(record: Readonly<Record<string, T>>, key: string): T | undefined {
  return Object.hasOwn(record, key) ? record[key] : undefined
}

function describe(error: unknown): string {
  if (error instanceof z.ZodError) return error.issues.map((issue) => `${issue.path.join('.') || 'policy'}: ${issue.message}`).join('; ')
  return error instanceof Error ? error.message : String(error)
}

export class PolicyRegistry {
  #loads = 0
  #applied = 0
  #warned = new Set<string>()

  // ── Checks shared by loading and writing ──

  /** Validate a machine audience grant against its shape, the reserved clients, the guard and the environment layer. */
  checkMachineGrant(input: unknown): MachineAudienceGrant {
    const grant = this.#parse(machineAudienceGrantSchema, input)
    this.#refuseReserved(grant.clientId)
    this.#guard({ installationId: grant.installationId, audiences: [grant.audience], permissions: grant.permissions })
    const fixed = clientCredentialsPolicy(grant.clientId)
    this.#refuseForeignClient(grant, fixed !== undefined)
    if (fixed && fixed.audience === grant.audience) throw new PolicyRefusedError(`the environment policy of ${grant.clientId} already sets audience ${grant.audience}; it wins`)
    if (fixed && fixed.issuer !== grant.issuer) throw new PolicyRefusedError(`${grant.clientId} uses the ${fixed.issuer} issuer by its environment policy; a grant cannot change it`)
    return grant
  }

  /** Validate a browser client policy against its shape, the guard and the environment layer. */
  checkBrowserPolicy(input: unknown): BrowserClientPolicyRecord {
    const policy = this.#parse(browserClientPolicySchema, input)
    this.#guard({ installationId: policy.installationId, audiences: [policy.audience], permissions: policy.permissions })
    if (Object.hasOwn(browserClientPolicies, policy.clientId)) throw new PolicyRefusedError(`${policy.clientId} has an environment browser policy; it wins`)
    // The browser client of an installation is named after it, and only it may hold that name.
    if (policy.installationId !== null && policy.clientId !== installationBrowserClientId(policy.installationId))
      throw new PolicyRefusedError(`the browser client of installation ${policy.installationId} is ${installationBrowserClientId(policy.installationId)}, not ${policy.clientId}`)
    if (policy.installationId === null && policy.clientId.startsWith(INSTALLATION_BROWSER_CLIENT_PREFIX))
      throw new PolicyRefusedError(`${policy.clientId} is the name of an installation's browser client; this server cannot take it`)
    return policy
  }

  /** Validate a token-exchange grant against its shape, the reserved clients, the guard and the environment layer. */
  checkTokenExchangeGrant(input: unknown): TokenExchangeGrant {
    const grant = this.#parse(tokenExchangeGrantSchema, input)
    this.#refuseReserved(grant.clientId)
    this.#guard({ installationId: grant.installationId, audiences: [grant.audience, ...grant.subjectAudiences], permissions: grant.permissions })
    const fixed = own(tokenExchangePolicies, grant.clientId)
    this.#refuseForeignClient(grant, fixed !== undefined)
    const installation = grant.installationId
    const foreignActor = installation === null ? undefined : grant.actors.find((actor) => !installationOwnsClient(actor, installation))
    if (foreignActor !== undefined)
      throw new PolicyRefusedError(`a policy of installation ${installation} can name only its own clients (${installationClientPrefix(installation!)}<name>) as actors, not ${foreignActor}`)
    if (fixed && Object.hasOwn(fixed.audiences, grant.audience)) throw new PolicyRefusedError(`the environment policy of ${grant.clientId} already sets audience ${grant.audience}; it wins`)
    return grant
  }

  #parse<Schema extends z.ZodType>(schema: Schema, input: unknown): z.infer<Schema> {
    const parsed = schema.safeParse(input)
    if (!parsed.success) throw new PolicyRefusedError(describe(parsed.error))
    return parsed.data
  }

  /** The built-in clients and the enrollment actor keep the policies the server gives them. */
  #refuseReserved(clientId: string): void {
    if (clientId === 'hive-router' || clientId === ENROLLMENT_ACTOR || Object.hasOwn(builtinClientPolicies, clientId) || Object.hasOwn(BUILTIN_TOKEN_EXCHANGE_POLICIES, clientId))
      throw new PolicyRefusedError(`${clientId} is a built-in client; its policy cannot be extended`)
  }

  /** An installation's policy names only that installation's own clients, never one the environment gives a policy. */
  #refuseForeignClient(policy: { clientId: string; installationId: string | null }, environment: boolean): void {
    const installation = policy.installationId
    if (installation === null) return
    if (environment) throw new PolicyRefusedError(`${policy.clientId} has an environment policy; installation ${installation} cannot add to it`)
    if (!installationOwnsClient(policy.clientId, installation))
      throw new PolicyRefusedError(`a policy of installation ${installation} can name only its own clients (${installationClientPrefix(installation)}<name>), not ${policy.clientId}`)
  }

  /** All stored policies of one kind for a client have one owner: the first row's. */
  assertOneOwner(existing: readonly { installationId: string | null }[], policy: { clientId: string; installationId: string | null }): void {
    const other = existing.find((entry) => entry.installationId !== policy.installationId)
    if (other) throw new PolicyRefusedError(`${policy.clientId} has policies of ${ownerName(other.installationId)}; ${ownerName(policy.installationId)} cannot add to them`)
  }

  #guard(policy: { installationId: string | null; audiences: readonly string[]; permissions: readonly string[] }): void {
    const violation = installationGuardViolation(policy)
    if (violation !== undefined) throw new PolicyRefusedError(violation)
  }

  // ── The database layer ──

  /**
   * Replace the database layer with these rows. A row that fails its checks is left out (it
   * grants nothing) and named in the returned list; the rest take effect.
   */
  replaceDatabaseLayer(rows: DatabasePolicyRows): string[] {
    const refused: string[] = []
    const machineGrants = new Map<string, MachineAudienceGrant[]>()
    for (const row of rows.machineGrants ?? []) {
      try {
        const grant = this.checkMachineGrant(row)
        const existing = machineGrants.get(grant.clientId) ?? []
        this.assertOneOwner(existing, grant)
        // A client's tokens come from one issuer: the first grant decides it for a client that
        // has no environment policy.
        if (existing.length > 0 && existing[0]!.issuer !== grant.issuer) throw new PolicyRefusedError(`${grant.clientId} already uses the ${existing[0]!.issuer} issuer`)
        if (existing.some((entry) => entry.audience === grant.audience)) throw new PolicyRefusedError(`${grant.clientId} already has a grant for ${grant.audience}`)
        machineGrants.set(grant.clientId, [...existing, grant])
      } catch (error) {
        refused.push(`machine client audience grant ${label(row)}: ${describe(error)}`)
      }
    }
    const browserPolicies = new Map<string, BrowserClientPolicyRecord>()
    for (const row of rows.browserPolicies ?? []) {
      try {
        const policy = this.checkBrowserPolicy(row)
        if (browserPolicies.has(policy.clientId)) throw new PolicyRefusedError(`${policy.clientId} already has a browser policy`)
        browserPolicies.set(policy.clientId, policy)
      } catch (error) {
        refused.push(`browser client policy ${label(row)}: ${describe(error)}`)
      }
    }
    const tokenExchangeGrants = new Map<string, TokenExchangeGrant[]>()
    for (const row of rows.tokenExchangeGrants ?? []) {
      try {
        const grant = this.checkTokenExchangeGrant(row)
        const existing = tokenExchangeGrants.get(grant.clientId) ?? []
        this.assertOneOwner(existing, grant)
        if (existing.some((entry) => entry.audience === grant.audience)) throw new PolicyRefusedError(`${grant.clientId} already has a policy for ${grant.audience}`)
        tokenExchangeGrants.set(grant.clientId, [...existing, grant])
      } catch (error) {
        refused.push(`token exchange policy ${label(row)}: ${describe(error)}`)
      }
    }
    replaceStoredPolicies({ machineGrants, browserPolicies, tokenExchangeGrants })
    return refused
  }

  /** Forget the database layer: every answer is the environment layer's again. */
  clearDatabaseLayer(): void {
    replaceStoredPolicies(EMPTY_STORED_POLICIES)
  }

  /**
   * Load the database layer from the three tables. Rows that fail their checks are reported once
   * each and grant nothing. Throws when the tables cannot be read; the layer then stays as it was.
   */
  async refresh(): Promise<void> {
    const load = ++this.#loads
    const { prisma } = await import('../db/client.js')
    const order = [{ createdAt: 'asc' as const }]
    const [machine, browser, exchange] = await Promise.all([
      prisma.machineClientAudienceGrant.findMany({ orderBy: [...order, { id: 'asc' }] }),
      prisma.browserClientPolicy.findMany({ orderBy: [...order, { clientId: 'asc' }] }),
      prisma.tokenExchangePolicy.findMany({ orderBy: [...order, { id: 'asc' }] }),
    ])
    // Rows of a later refresh are already in force: these are older. A later refresh that has
    // not finished, or that failed, does not stop these from taking effect.
    if (load < this.#applied) return
    this.#applied = load
    const refused = this.replaceDatabaseLayer({
      machineGrants: machine.map((row) => ({ clientId: row.clientId, audience: row.audience, permissions: json(row.permissions), lifetimeSeconds: row.lifetimeSeconds, issuer: row.issuer, installationId: row.installationId })),
      browserPolicies: browser.map((row) => ({ clientId: row.clientId, audience: row.audience, permissions: json(row.permissions), installationId: row.installationId })),
      tokenExchangeGrants: exchange.map((row) => ({
        clientId: row.clientId,
        audience: row.audience,
        permissions: json(row.permissions),
        lifetimeSeconds: row.lifetimeSeconds,
        actors: json(row.actors),
        subjectAudiences: json(row.subjectAudiences),
        subjectTokenTypes: json(row.subjectTokenTypes),
        installationId: row.installationId,
      })),
    })
    for (const message of refused) {
      if (this.#warned.has(message)) continue
      this.#warned.add(message)
      console.warn(`[policy-registry] Ignored a stored policy: ${message}`)
    }
  }

  // ── Machine clients (client_credentials) ──

  /** The client's database grants that take effect: every one but an audience its environment policy already sets. */
  machineGrants(clientId: string): readonly MachineAudienceGrant[] {
    const grants = storedPolicies().machineGrants.get(clientId)
    if (!grants) return []
    const fixed = clientCredentialsPolicy(clientId)
    return fixed ? grants.filter((grant) => grant.audience !== fixed.audience) : grants
  }

  #grantPolicy(clientId: string, grant: MachineAudienceGrant): ClientCredentialsPolicy {
    return { audience: grant.audience, permissions: grant.permissions, lifetimeSeconds: grant.lifetimeSeconds, issuer: this.machineIssuer(clientId) }
  }

  /**
   * The policy for a client_credentials request. Without `audience` it is the client's
   * environment (or built-in) policy, else its only database grant, else none: what a client
   * with no policy at all has always had. With `audience` it is the policy that grants exactly
   * that audience, and a request for any other is refused. A client that has no audience at all
   * (no environment audience, no grants) has nothing to choose from: its `audience` is ignored,
   * as it was before audiences could be granted.
   */
  machineClientPolicy(clientId: string, audience?: string): MachinePolicyResolution {
    const fixed = clientCredentialsPolicy(clientId)
    const grants = this.machineGrants(clientId)
    const fixedSource: PolicySource = Object.hasOwn(builtinClientPolicies, clientId) ? 'builtin' : 'environment'
    if (audience === undefined || (fixed?.audience === undefined && grants.length === 0)) {
      if (fixed) return { ok: true, policy: fixed, source: fixedSource }
      if (grants.length > 1) return { ok: false, reason: 'audience_required' }
      return grants.length === 1 ? { ok: true, policy: this.#grantPolicy(clientId, grants[0]!), source: 'database' } : { ok: true, policy: undefined, source: undefined }
    }
    if (fixed && fixed.audience === audience) return { ok: true, policy: fixed, source: fixedSource }
    const grant = grants.find((entry) => entry.audience === audience)
    return grant ? { ok: true, policy: this.#grantPolicy(clientId, grant), source: 'database' } : { ok: false, reason: 'audience_not_granted' }
  }

  /** The policy when no audience is asked for, or undefined when the client has none or must name one. */
  defaultMachineClientPolicy(clientId: string): ClientCredentialsPolicy | undefined {
    const resolved = this.machineClientPolicy(clientId)
    return resolved.ok ? resolved.policy : undefined
  }

  /** Every audience the client may request, its environment audience first. */
  machineAudiences(clientId: string): string[] {
    const fixed = clientCredentialsPolicy(clientId)?.audience
    return [...(fixed !== undefined ? [fixed] : []), ...this.machineGrants(clientId).map((grant) => grant.audience)]
  }

  /** Every permission any client_credentials token of this client could carry, over all its audiences. */
  machinePermissionCeiling(clientId: string): string[] {
    const fixed = clientCredentialsPolicy(clientId)?.permissions ?? []
    const grants = this.machineGrants(clientId)
    if (grants.length === 0) return [...fixed]
    return [...new Set([...fixed, ...grants.flatMap((grant) => grant.permissions)])]
  }

  /** Which issuer the client's client_credentials tokens carry: its environment policy's, else its grants'. */
  machineIssuer(clientId: string): 'native' | 'browser' {
    return clientCredentialsPolicy(clientId)?.issuer ?? storedPolicies().machineGrants.get(clientId)?.[0]?.issuer ?? 'native'
  }

  /** The issuer the client's stored grants decide, or undefined when its environment policy does (or it has no grant). */
  storedMachineIssuer(clientId: string): 'native' | 'browser' | undefined {
    if (clientCredentialsPolicy(clientId)) return undefined
    return storedPolicies().machineGrants.get(clientId)?.[0]?.issuer
  }

  /** Machine clients whose environment policy selects the browser issuer. */
  environmentBrowserIssuedMachineClients(): string[] {
    return Object.keys(machineClientPolicies).filter((id) => machineClientPolicies[id]!.issuer === 'browser')
  }

  /** Machine clients whose client_credentials tokens carry the browser issuer. */
  browserIssuedMachineClients(): string[] {
    const fixed = this.environmentBrowserIssuedMachineClients()
    const stored = [...storedPolicies().machineGrants.keys()].filter((id) => !fixed.includes(id) && this.machineGrants(id).length > 0 && this.machineIssuer(id) === 'browser')
    return [...fixed, ...stored]
  }

  // ── Browser clients ──

  /** The browser policy of a client: from the environment, else from the database. */
  browserPolicy(clientId: string): BrowserPolicy | undefined {
    return own<BrowserPolicy>(browserClientPolicies, clientId) ?? this.databaseBrowserPolicy(clientId)
  }

  /** The database layer's browser policy of a client the environment does not name. */
  databaseBrowserPolicy(clientId: string): BrowserPolicy | undefined {
    if (Object.hasOwn(browserClientPolicies, clientId)) return undefined
    return storedPolicies().browserPolicies.get(clientId)
  }

  isBrowserClient(clientId: string | undefined): boolean {
    return clientId !== undefined && this.browserPolicy(clientId) !== undefined
  }

  /** Browser clients the environment names: the ones a start-up check may rely on. */
  environmentBrowserClientIds(): string[] {
    return Object.keys(browserClientPolicies)
  }

  browserClientIds(): string[] {
    const fixed = this.environmentBrowserClientIds()
    return [...fixed, ...[...storedPolicies().browserPolicies.keys()].filter((id) => !fixed.includes(id))]
  }

  // ── Token exchange ──

  /** The token-exchange policy of a client: its environment (or built-in) policy, with database audiences added. */
  tokenExchangePolicy(clientId: string): EffectiveTokenExchangePolicy | undefined {
    const fixed = own(tokenExchangePolicies, clientId)
    const grants = (storedPolicies().tokenExchangeGrants.get(clientId) ?? []).filter((grant) => !fixed || !Object.hasOwn(fixed.audiences, grant.audience))
    if (!fixed && grants.length === 0) return undefined
    const builtin = fixed !== undefined && own(BUILTIN_TOKEN_EXCHANGE_POLICIES, clientId) === fixed
    if (fixed && grants.length === 0) return { subjectAudiences: fixed.subjectAudiences, subjectTokenTypes: fixed.subjectTokenTypes, audiences: fixed.audiences, builtin }
    const audiences: Record<string, TokenExchangeAudience> = { ...fixed?.audiences }
    for (const grant of grants) {
      audiences[grant.audience] = {
        permissions: grant.permissions,
        lifetimeSeconds: grant.lifetimeSeconds,
        actors: grant.actors,
        subject: { audiences: grant.subjectAudiences, tokenTypes: grant.subjectTokenTypes },
      }
    }
    return {
      // Without an environment policy these only word the refusal of a request that names no
      // granted audience: each database audience carries its own lists.
      subjectAudiences: fixed?.subjectAudiences ?? [],
      subjectTokenTypes: fixed?.subjectTokenTypes ?? SUBJECT_TOKEN_TYPES.filter((type) => grants.some((grant) => grant.subjectTokenTypes.includes(type))),
      audiences,
      builtin,
    }
  }

  tokenExchangeEnabled(): boolean {
    return Object.keys(tokenExchangePolicies).length > 0 || storedPolicies().tokenExchangeGrants.size > 0
  }

  /** Client IDs the database layer names for token exchange: the exchanging clients and the actors they may present. */
  databaseTokenExchangeParties(): string[] {
    const ids = new Set<string>()
    for (const [clientId, grants] of storedPolicies().tokenExchangeGrants) {
      ids.add(clientId)
      for (const grant of grants) for (const actor of grant.actors) ids.add(actor)
    }
    return [...ids]
  }

  // ── What a presented token may say ──

  /** Issuers of id_tokens this server signs: native, and each browser client's. */
  browserClientIssuers(nativeIssuer: string): string[] {
    const fixed = this.environmentBrowserClientIds()
    return [...new Set([nativeIssuer, ...fixed.map((id) => issuerForClient(id, nativeIssuer)), ...this.#storedBrowserIssuer(this.browserClientIds().length > fixed.length, nativeIssuer)])]
  }

  /** Every `iss` an access token this server signs may carry. */
  acceptedIssuers(nativeIssuer: string): string[] {
    const fixed = [...this.environmentBrowserClientIds(), ...this.environmentBrowserIssuedMachineClients()]
    const stored = [...this.browserClientIds(), ...this.browserIssuedMachineClients()].some((id) => !fixed.includes(id))
    return [...new Set([
      nativeIssuer,
      ...fixed.map((id) => issuerForClient(id, nativeIssuer)),
      ...((process.env.IAM_ENROLLMENT_PRODUCTS_JSON || process.env.IAM_ENROLLMENT_INSTALLATIONS_JSON) ? [issuerForClient(ENROLLMENT_ACTOR, nativeIssuer)] : []),
      // Linked enrollment uses the configured browser issuer without legacy enrollment env.
      ...this.#storedBrowserIssuer(stored || Boolean(process.env.IAM_BROWSER_ISSUER), nativeIssuer),
    ])]
  }

  /**
   * The browser issuer, when a database-layer client uses it. It is checked when such a policy
   * is written; if the configuration changed since, those clients' tokens stop verifying and
   * nobody else's do.
   */
  #storedBrowserIssuer(used: boolean, nativeIssuer: string): string[] {
    if (!used) return []
    try {
      return [browserIssuer(nativeIssuer)]
    } catch {
      return []
    }
  }

  /** Audiences an identity-enrollment delegation may be addressed to. */
  enrollmentDelegationAudiences(): readonly string[] {
    return ENROLLMENT_DELEGATION_AUDIENCES
  }
}

/** A stored JSON column. Text that is not JSON becomes null, which no row shape accepts. */
function json(value: string): unknown {
  try {
    return JSON.parse(value) ?? null
  } catch {
    return null
  }
}

function label(row: unknown): string {
  const record = (typeof row === 'object' && row !== null ? row : {}) as Record<string, unknown>
  const text = (value: unknown) => (typeof value === 'string' ? value.slice(0, 100) : '?')
  return `${text(record['clientId'])} for ${text(record['audience'])}`
}

export const policyRegistry = new PolicyRegistry()
