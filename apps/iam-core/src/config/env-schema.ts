import { z } from 'zod'
import { installationOpsGrantsSchema } from './installation-ops-grants.js'
import { browserDiscoveryConfigurationSchema, discoveryMetadataUrl } from './browser-discovery.js'
import { parseClientPolicies } from '../services/client-policy-schema.js'
import { parseTokenExchangePolicies } from '../services/token-exchange-policy.js'
import { parseMachineClientSecrets } from '../services/machine-client-secrets.js'

/**
 * Side-effect-free environment schema. `config/env.ts` parses `process.env`
 * with it at import time; the CLI validates with it before importing any
 * server module so configuration errors never surface as stack traces.
 */
export const envSchema = z.object({
  NODE_ENV: z
    .enum(['development', 'production', 'test'])
    .default('development'),
  PORT: z.coerce.number().default(4200),
  HOST: z.string().default('0.0.0.0'),
  MAX_REQUEST_BODY_BYTES: z.coerce
    .number()
    .int()
    .min(1024)
    .max(10 * 1024 * 1024)
    .default(1024 * 1024),
  TRUSTED_PROXY_IPS: z.string().default(''),
  // Read X-Real-IP from a trusted proxy that sends no X-Forwarded-For. Off by default: a proxy
  // that does not overwrite the header passes the caller's own value through.
  TRUST_X_REAL_IP: z
    .enum(['true', 'false'])
    .default('false')
    .transform((value) => value === 'true'),

  DATABASE_URL: z.string().min(1),
  REDIS_URL: z.string().default('redis://localhost:6379'),
  REDIS_PREFIX: z.string().default('hive-iam'),

  JWT_PRIVATE_KEY_PATH: z.string().min(1),
  JWT_PUBLIC_KEY_PATH: z.string().min(1),
  JWT_PREVIOUS_PUBLIC_KEY_PATHS: z.string().default(''),
  JWT_ISSUER: z.string().default('https://hive:4200'),
  IAM_BROWSER_ISSUER: z.string().optional(),
  IAM_BROWSER_AUTHORIZATION_URL: z.string().optional(),
  IAM_BROWSER_API_BASE_URL: z.string().optional(),
  // Public HTTPS URL this server's /api/v1 routes are reached at; native discovery metadata uses it.
  IAM_PUBLIC_URL: z.string().optional(),
  IAM_LINK_CA_SHA256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  IAM_LINK_OPS_GRANTS_JSON: installationOpsGrantsSchema,
  // HTTPS page where a person enters a device sign-in's user code (RFC 8628 verification_uri).
  IAM_DEVICE_VERIFICATION_URL: z.string().optional(),
  JWT_ACCESS_TTL: z.coerce.number().default(900),
  JWT_REFRESH_TTL: z.coerce.number().default(604800),

  COOKIE_SECRET: z.string().min(32),

  TLS_CERT_PATH: z.string().optional(),
  TLS_KEY_PATH: z.string().optional(),

  CORS_ORIGIN: z.string().default('https://localhost'),
  WEBAUTHN_RP_NAME: z.string().min(1).default('Oathweave'),
  WEBAUTHN_RP_ID: z
    .string()
    .regex(/^[A-Za-z0-9.-]+$/)
    .default('localhost'),
  WEBAUTHN_RP_ORIGIN: z
    .url()
    .refine((value) => new URL(value).protocol === 'https:')
    .default('https://localhost'),
  OATHWEAVE_SUITE_BOOTSTRAP_FILE: z.string().regex(/^\//).optional(),
  IAM_ENROLLMENT_INSTALLATION_ID: z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/).optional(),
  IAM_ENROLLMENT_PRODUCTS_JSON: z.string().optional(),
  IAM_ENROLLMENT_INSTALLATIONS_JSON: z.string().optional(),
  IAM_RECOVERY_OUTBOX_DIRECTORY: z
    .string()
    .regex(/^\/(?:[^/]+\/)*[^/]+$/)
    .optional(),

  AUDIT_LOG_DIR: z.string().optional(),
  AUDIT_MAX_AGE_DAYS: z.coerce.number().default(365),
  AUDIT_FLUSH_INTERVAL_MS: z.coerce.number().default(5000),
  AUDIT_BATCH_SIZE: z.coerce.number().default(100),

  // Whole numbers above zero: the Redis sliding window (HiveCommon) refuses anything else.
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(900000),
  RATE_LIMIT_MAX_ATTEMPTS: z.coerce.number().int().positive().default(5),
  // Testing only. Exactly `true` or `false`, so a typo fails closed at startup.
  RELAX_AUTH_LIMITS: z
    .enum(['true', 'false'])
    .default('false')
    .transform((value) => value === 'true'),

  // Ceiling on argon2 computations (passwords, client secrets, API keys, recovery codes) running
  // at once, each about 64 MiB, and on how many more may wait before a request is refused (503).
  ARGON2_MAX_CONCURRENCY: z.coerce.number().int().min(1).max(64).default(4),
  ARGON2_MAX_QUEUE: z.coerce.number().int().min(1).max(10_000).default(64),

  // Sign in with a discoverable passkey alone (user verification required). `false` keeps
  // passkeys a second factor after the password.
  IAM_PASSWORDLESS_PASSKEYS: z
    .enum(['true', 'false'])
    .default('true')
    .transform((value) => value === 'true'),

  // The Swagger UI page at /api/docs loads its assets from a public CDN. Unset: on outside
  // production, off in production. The OpenAPI document is served either way.
  IAM_API_DOCS_UI: z
    .enum(['true', 'false'])
    .optional()
    .transform((value) => (value === undefined ? undefined : value === 'true')),

  // Owner-only file holding the key store's key-encryption key (64 hexadecimal characters).
  // Only the path is configuration; the key itself is read when a key is created, rotated or
  // used to sign, and is never logged. Keep the file out of anything that backs up the database.
  IAM_KEY_STORE_KEK_FILE: z.string().regex(/^\/(?:[^/]+\/)*[^/]+$/).optional(),

  IAM_AGENT_SECRET: z.string().min(16),
  IAM_MACHINE_CLIENT_POLICIES: z.string().optional(),
  IAM_MACHINE_CLIENT_SECRETS: z.string().optional(),
  IAM_TOKEN_EXCHANGE_POLICIES: z.string().optional(),

  // Deprecated, for one release: true lets the `x-hive-operator` header of a `hive-router` client
  // token decide who acts, as before operator token exchange (services/privilege-guard.ts). Read
  // where it is used (services/router-operator.ts); validated here.
  IAM_LEGACY_ROUTER_OPERATOR_HEADER: z
    .enum(['true', 'false'])
    .default('false')
    .transform((value) => value === 'true'),
}).superRefine((source, context) => {
  try {
    parseTokenExchangePolicies(source.IAM_TOKEN_EXCHANGE_POLICIES)
  } catch {
    context.addIssue({ code: 'custom', path: ['IAM_TOKEN_EXCHANGE_POLICIES'], message: 'must be a JSON object of valid token exchange policies' })
  }
  let policies: ReturnType<typeof parseClientPolicies> | undefined
  try {
    policies = parseClientPolicies(source.IAM_MACHINE_CLIENT_POLICIES)
  } catch {
    context.addIssue({ code: 'custom', path: ['IAM_MACHINE_CLIENT_POLICIES'], message: 'must be a JSON object of valid machine client policies' })
  }
  if (policies && Object.values(policies).some((policy) => policy.issuer === 'browser')) {
    let browserIssuer: URL | undefined
    try { browserIssuer = new URL(source.IAM_BROWSER_ISSUER ?? '') } catch { browserIssuer = undefined }
    if (browserIssuer?.protocol !== 'https:' || browserIssuer.username || browserIssuer.password || browserIssuer.hash || browserIssuer.search)
      context.addIssue({ code: 'custom', path: ['IAM_MACHINE_CLIENT_POLICIES'], message: 'a policy with "issuer":"browser" needs IAM_BROWSER_ISSUER set to an HTTPS issuer URL' })
  }
  if (policies) {
    try {
      parseMachineClientSecrets(source.IAM_MACHINE_CLIENT_SECRETS, policies)
    } catch (error) {
      context.addIssue({ code: 'custom', path: ['IAM_MACHINE_CLIENT_SECRETS'], message: error instanceof Error ? error.message : 'is invalid' })
    }
  }
  if (source.IAM_DEVICE_VERIFICATION_URL !== undefined && !discoveryMetadataUrl.safeParse(source.IAM_DEVICE_VERIFICATION_URL).success)
    context.addIssue({ code: 'custom', path: ['IAM_DEVICE_VERIFICATION_URL'], message: 'must be an HTTPS URL without credentials, query, fragment or whitespace' })
  if (source.IAM_PUBLIC_URL !== undefined && !discoveryMetadataUrl.safeParse(source.IAM_PUBLIC_URL).success)
    context.addIssue({ code: 'custom', path: ['IAM_PUBLIC_URL'], message: 'must be an HTTPS URL without credentials, query, fragment or whitespace' })
  if (source.IAM_BROWSER_AUTHORIZATION_URL === undefined && source.IAM_BROWSER_API_BASE_URL === undefined) return
  const result = browserDiscoveryConfigurationSchema.safeParse(source)
  if (!result.success) for (const issue of result.error.issues) context.addIssue({code:'custom',path:issue.path,message:issue.message})
})

export type Env = z.infer<typeof envSchema>

const FIX_HINTS: Record<string, string> = {
  COOKIE_SECRET:
    'set COOKIE_SECRET to a random string of at least 32 characters (for example `openssl rand -hex 32`)',
  IAM_AGENT_SECRET:
    'set IAM_AGENT_SECRET to a random string of at least 16 characters (for example `openssl rand -hex 32`)',
  DATABASE_URL:
    'set DATABASE_URL to a SQLite file URL such as file:/var/lib/hive-iam/iam.db',
  JWT_PRIVATE_KEY_PATH:
    'set JWT_PRIVATE_KEY_PATH to the RS256 private key (PEM) file',
  JWT_PUBLIC_KEY_PATH:
    'set JWT_PUBLIC_KEY_PATH to the RS256 public key (PEM) file',
}

type EnvIssue = z.core.$ZodIssue

function describeProblem(
  issue: EnvIssue,
  source: Record<string, string | undefined>,
  name: string,
): string {
  if (source[name] === undefined) return 'is not set'
  if (issue.code === 'too_small' && issue.origin === 'string')
    return `must contain at least ${String(issue.minimum)} characters`
  if (issue.code === 'too_small')
    return `must be at least ${String(issue.minimum)}`
  if (issue.code === 'too_big')
    return `must be at most ${String(issue.maximum)}`
  if (issue.code === 'invalid_value')
    return `must be one of ${issue.values.map(String).join(', ')}`
  if (issue.code === 'invalid_type' && issue.expected === 'number')
    return 'must be a number'
  return `is invalid (${issue.message})`
}

/**
 * One line per invalid variable: names the variable, the problem, and how to
 * fix it. Values are never echoed, because several of these are secrets.
 */
export function describeEnvIssues(
  issues: readonly EnvIssue[],
  source: Record<string, string | undefined> = process.env,
): string[] {
  const lines: string[] = []
  const seen = new Set<string>()
  for (const issue of issues) {
    const name = issue.path.map(String).join('.') || 'environment'
    if (seen.has(name)) continue
    seen.add(name)
    const hint = FIX_HINTS[name] ?? `set ${name} to a valid value`
    lines.push(
      `Configuration error: ${name} ${describeProblem(issue, source, name)}. Fix: ${hint} in the environment or env file.`,
    )
  }
  return lines
}

export type EnvValidation =
  | { ok: true; env: Env }
  | { ok: false; errors: string[] }

export function validateEnv(
  source: Record<string, string | undefined> = process.env,
): EnvValidation {
  const result = envSchema.safeParse(source)
  if (result.success) return { ok: true, env: result.data }
  return { ok: false, errors: describeEnvIssues(result.error.issues, source) }
}
