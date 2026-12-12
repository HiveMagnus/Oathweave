import { commonEnv } from '../release/runtime.js';
import { IAM_VERSION } from '../config/version.js'
import { DEFAULT_PORT, HEALTH_PATH, PACKAGE_NAME, REDIS_DOCKER_COMMAND } from './constants.js'

export interface EnvVarDoc {
  name: string
  required: boolean
  secret: boolean
  default?: string
  generate?: 'hex32' | 'base64url32'
  description: string
}

/**
 * What a fresh install needs, for `hive-iam-server env-schema`. The launcher
 * uses this to write env files and generate secrets. Tuning knobs (TTLs, rate
 * limits, audit batching) are left out; they keep their built-in defaults.
 */
export const ENV_VARS: EnvVarDoc[] = [
  { name: 'COOKIE_SECRET', required: true, secret: true, generate: 'hex32', description: 'Session cookie signing secret, at least 32 characters. Keep it stable across restarts.' },
  { name: 'IAM_AGENT_SECRET', required: true, secret: true, generate: 'hex32', description: 'Shared secret for agent audit ingest (x-agent-token), at least 16 characters.' },
  { name: 'SEED_ADMIN_PASSWORD', required: false, secret: true, generate: 'base64url32', description: 'Password of the initial SUPER_ADMIN account, at least 16 characters. Used only on first start (empty database); if unset, one is generated and written to initial-credentials.env (mode 0600) next to the database.' },
  { name: 'SEED_ADMIN_USERNAME', required: false, secret: false, default: 'admin', description: 'Username of the initial SUPER_ADMIN account (first start only).' },
  { name: 'SEED_ADMIN_EMAIL', required: false, secret: false, default: 'admin@iam.local', description: 'Email of the initial SUPER_ADMIN account (first start only).' },
  { name: 'SEED_HIVE_CLIENT_SECRET', required: false, secret: true, generate: 'hex32', description: 'Secret of the built-in hive control-plane client, at least 32 characters. First start only; generated into initial-credentials.env if unset.' },
  { name: 'SEED_HIVE_PUBLIC_URL', required: false, secret: false, description: 'Public URL of the Hive console (for example https://hive.example.com). Sets the redirect URIs of the built-in clients on first start.' },
  { name: 'IAM_BROWSER_ISSUER', required: false, secret: false, description: 'Explicit HTTPS issuer of configured suite browser clients; native JWT_ISSUER remains unchanged.' },
  { name: 'IAM_BROWSER_AUTHORIZATION_URL', required: false, secret: false, description: 'HTTPS interactive authorization portal on the browser issuer origin; configure together with IAM_BROWSER_API_BASE_URL for client-scoped discovery.' },
  { name: 'IAM_BROWSER_API_BASE_URL', required: false, secret: false, description: 'HTTPS browser API prefix on the browser issuer origin; metadata appends OAuth token, userinfo and JWKS paths.' },
  { name: 'IAM_PUBLIC_URL', required: false, secret: false, description: 'Public HTTPS URL clients reach this server at (its /api/v1 routes hang off it). Native discovery metadata names endpoints under it; without it an HTTPS JWT_ISSUER is used, and discovery answers 503 when none is set.' },
  { name: 'IAM_DEVICE_VERIFICATION_URL', required: false, secret: false, description: 'HTTPS page where a person enters a device sign-in code (RFC 8628 verification_uri), for example the console\'s device page. Without it the device authorization grant is off.' },
  { name: 'JWT_ISSUER', required: false, secret: false, default: 'hive-iam', description: 'Issuer (iss) of the tokens IAM signs. Hive Router expects hive-iam unless HIVE_ROUTER_IAM_ISSUER says otherwise.' },
  { name: 'IAM_MACHINE_CLIENT_POLICIES', required: false, secret: false, description: 'JSON object of machine clients and what their client_credentials tokens may carry: {"id":{"audience":"api","permissions":["api:read"],"lifetimeSeconds":900,"rotationOwner":"team"}}. Tokens carry JWT_ISSUER, or IAM_BROWSER_ISSUER for a policy with "issuer":"browser".' },
  { name: 'IAM_MACHINE_CLIENT_SECRETS', required: false, secret: true, description: 'JSON object mapping machine client IDs from IAM_MACHINE_CLIENT_POLICIES to their secrets (32 to 512 printable characters). Each start creates any missing client as a confidential client_credentials-only client and keeps its stored secret equal to this value; change it here and restart to rotate. A listed client with an IAM_TOKEN_EXCHANGE_POLICIES entry under its ID may also exchange tokens; its stored record stays client_credentials-only.' },
  { name: 'IAM_PASSWORDLESS_PASSKEYS', required: false, secret: false, default: 'true', description: 'Allow sign-in with a discoverable passkey alone (user verification required). false keeps passkeys a second factor after the password.' },
  { name: 'IAM_TOKEN_EXCHANGE_POLICIES', required: false, secret: false, description: 'JSON object of clients allowed RFC 8693 token exchange and what they may mint: {"service":{"subjectAudiences":["service"],"subjectTokenTypes":["access_token"],"audiences":{"downstream":{"permissions":["downstream:read"],"lifetimeSeconds":300,"actors":[]}}}}. subjectTokenTypes (access_token, refresh_token; default access_token) opts in to refresh-token subjects; actors lists machine clients whose client_credentials token may be sent as actor_token for that audience. oathweave-enrollment is reserved. A client listed in IAM_MACHINE_CLIENT_SECRETS needs nothing more than its entry here; any other client also needs the urn:ietf:params:oauth:grant-type:token-exchange grant on its stored record.' },
  { name: 'IAM_KEY_STORE_KEK_FILE', required: false, secret: false, description: 'Absolute path of an owner-only file holding the key store\'s key-encryption key: 64 hexadecimal characters (openssl rand -hex 32). Needed to create, rotate or sign with a key (keys commands); listing keys works without it. Private signing keys are stored in the database sealed under this key, so keep the file out of every backup that holds the database: a copy of both can sign.' },
  { name: 'CORS_ORIGIN', required: false, secret: false, default: 'https://localhost', description: 'Comma-separated browser origins allowed to call IAM, usually the Hive console URL.' },
  { name: 'PORT', required: false, secret: false, default: String(DEFAULT_PORT), description: 'Listen port.' },
  { name: 'HOST', required: false, secret: false, default: '127.0.0.1', description: 'Listen address. Use 0.0.0.0 to accept connections from other hosts (the Docker image does).' },
  { name: 'TLS_CERT_PATH', required: false, secret: false, description: 'PEM certificate (chain) for HTTPS. Set together with TLS_KEY_PATH; without both, IAM serves plain HTTP.' },
  { name: 'TLS_KEY_PATH', required: false, secret: false, description: 'PEM private key for HTTPS.' },
  { name: 'HIVE_HOME', required: false, secret: false, default: '~/.hive', description: 'Base directory for Hive data. IAM keeps its data in $HIVE_HOME/iam.' },
  { name: 'IAM_DATA_DIR', required: false, secret: false, default: '${HIVE_HOME}/iam', description: 'IAM data directory (SQLite database, signing keys, audit logs). Created with mode 0700.' },
  { name: 'DATABASE_URL', required: false, secret: false, default: 'file:${IAM_DATA_DIR}/iam.db', description: 'SQLite database file. Created and migrated automatically on start.' },
  { name: 'JWT_PRIVATE_KEY_PATH', required: false, secret: false, default: '${IAM_DATA_DIR}/keys/iam-private.pem', description: 'RS256 signing private key (PEM). When this and JWT_PUBLIC_KEY_PATH are both unset, a 4096-bit pair is generated on first start.' },
  { name: 'JWT_PUBLIC_KEY_PATH', required: false, secret: false, default: '${IAM_DATA_DIR}/keys/iam-public.pem', description: 'RS256 signing public key (PEM), published through JWKS.' },
  { name: 'AUDIT_LOG_DIR', required: false, secret: false, default: '${IAM_DATA_DIR}/audit-logs', description: 'Directory for the append-only daily JSONL audit files.' },
  { name: 'REDIS_URL', required: false, secret: false, default: 'redis://localhost:6379', description: 'Redis connection URL (queues, rate limits, WebAuthn ceremonies). Use redis://:PASSWORD@host:6379 when Redis requires a password.' },
  { name: 'REDIS_PREFIX', required: false, secret: false, default: 'hive-iam', description: 'Key prefix in Redis, so IAM can share a Redis instance.' },
  { name: 'WEBAUTHN_RP_ID', required: false, secret: false, default: 'localhost', description: 'WebAuthn relying-party ID: the host name users see, for example hive.example.com.' },
  { name: 'WEBAUTHN_RP_ORIGIN', required: false, secret: false, default: 'https://localhost', description: 'WebAuthn expected origin, for example https://hive.example.com.' },
  { name: 'NODE_ENV', required: false, secret: false, default: 'production', description: 'Runtime mode.' },
]

export function buildEnvSchemaDocument() {
  return {
    service: 'iam',
    package: PACKAGE_NAME,
    version: IAM_VERSION,
    defaultPort: DEFAULT_PORT,
    healthPath: HEALTH_PATH,
    dependencies: [
      {
        name: 'redis',
        envVar: 'REDIS_URL',
        default: 'redis://localhost:6379',
        docker: REDIS_DOCKER_COMMAND,
      },
    ],
    env: [...commonEnv(), ...ENV_VARS],
  }
}
