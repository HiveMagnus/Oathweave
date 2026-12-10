/**
 * The database layer of the policy registry, as held in memory: the shapes of its rows, and the
 * rows that are in force. policy-registry.ts checks rows and puts them here; this module imports
 * no other policy module, so browser-policies.ts (which the registry imports) can read it.
 * Everything else asks the registry.
 */
import { z } from 'zod'
import { SUBJECT_TOKEN_TYPES } from './token-exchange-policy.js'

const permission = z.string().regex(/^[a-z0-9-]+(?::[a-z0-9-]+)+$/)
const audienceName = z.string().min(1).max(200)
const machineClientId = z.string().regex(/^[a-zA-Z0-9_-]{1,100}$/)
const browserClientId = z.string().max(100).regex(/^hivexui-[a-z0-9-]+$/)
/** The same shape as an enrollment installation namespace (enrollment-runtime.ts). */
const installationId = z.string().min(1).max(64).regex(/^[a-z0-9][a-z0-9-]*$/).nullable().default(null)

/** One audience a machine client may request with client_credentials. */
export const machineAudienceGrantSchema = z.object({
  clientId: machineClientId,
  audience: audienceName,
  permissions: z.array(permission).max(100).default([]),
  lifetimeSeconds: z.number().int().min(60).max(3600).default(900),
  issuer: z.enum(['native', 'browser']).default('native'),
  installationId,
}).strict()
export type MachineAudienceGrant = z.infer<typeof machineAudienceGrantSchema>
export type MachineAudienceGrantInput = z.input<typeof machineAudienceGrantSchema>

/** The audience and permission ceiling of one public browser client. */
export const browserClientPolicySchema = z.object({
  clientId: browserClientId,
  audience: audienceName,
  permissions: z.array(permission).max(100),
  installationId,
}).strict()
export type BrowserClientPolicyRecord = z.infer<typeof browserClientPolicySchema>
export type BrowserClientPolicyInput = z.input<typeof browserClientPolicySchema>

/** One audience a client may mint delegated tokens for, and the subject tokens it accepts for it. */
export const tokenExchangeGrantSchema = z.object({
  clientId: machineClientId,
  audience: audienceName,
  permissions: z.array(permission).min(1).max(100),
  lifetimeSeconds: z.number().int().min(30).max(900).default(300),
  actors: z.array(machineClientId).max(50).default([]),
  subjectAudiences: z.array(audienceName).max(20).default([]),
  subjectTokenTypes: z.array(z.enum(SUBJECT_TOKEN_TYPES)).min(1).max(SUBJECT_TOKEN_TYPES.length).default(['access_token']),
  installationId,
}).strict()
export type TokenExchangeGrant = z.infer<typeof tokenExchangeGrantSchema>
export type TokenExchangeGrantInput = z.input<typeof tokenExchangeGrantSchema>

export interface StoredPolicies {
  readonly machineGrants: ReadonlyMap<string, readonly MachineAudienceGrant[]>
  readonly browserPolicies: ReadonlyMap<string, BrowserClientPolicyRecord>
  readonly tokenExchangeGrants: ReadonlyMap<string, readonly TokenExchangeGrant[]>
}

export const EMPTY_STORED_POLICIES: StoredPolicies = Object.freeze({ machineGrants: new Map(), browserPolicies: new Map(), tokenExchangeGrants: new Map() })

let current: StoredPolicies = EMPTY_STORED_POLICIES

/** The rows in force. They passed the registry's checks. */
export function storedPolicies(): StoredPolicies {
  return current
}

/** For policy-registry.ts only: put checked rows in force. */
export function replaceStoredPolicies(next: StoredPolicies): void {
  current = next
}
