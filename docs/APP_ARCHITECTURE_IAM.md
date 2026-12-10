# Oathweave architecture

Oathweave (formerly Hive IAM) is the identity service of the Hive:Magnus suite. In a suite installation it runs as the container image `ghcr.io/hivemagnus/oathweave` with its own private Redis. The native systemd deployment described here runs it as the strict TypeScript `hive-iam.service` under `/opt/hive-iam`, exposes HTTPS on port `4200`, stores operational data in SQLite, and uses local Redis for audit queues and rate-limit support.

## Components

| Component | Location | Purpose |
| --- | --- | --- |
| IAM Core API | `apps/iam-core` | Hono HTTPS API for auth, users, roles, service accounts, clients, sessions, system users, audit, OAuth/OIDC, enrollments, browser sessions and health. |
| IAM SDK | `packages/iam-sdk` | Node/Hono helpers for local JWT verification and RBAC middleware. |
| Deploy script | `scripts/deploy-iam-core.sh` | Builds, packages, uploads, migrates, seeds when needed, and restarts `hive-iam.service`. |
| Browser contracts | `docs/browser-contracts.ts` | Zod request validators exported by `npm run contracts:browser` for browser consumers such as HiveXUI; `npm run check:browser` rejects drift. |
| Key store | `apps/iam-core/src/services/key-store.ts` | Named Ed25519 signing keys with versions, sealed under a key-encryption key kept outside the database; signing through the CLI, public keys through the API. See [KEY_STORE.md](KEY_STORE.md). |

## Runtime

- Service: `hive-iam.service`
- Host path: `/opt/hive-iam`
- HTTPS port: `4200`
- Database: SQLite at the deployed `DATABASE_URL`
- Queue/cache: local `redis-server`
- JWT signing: atomic root-only RS256 keyring releases under `/var/lib/hive-iam-keyring`
- TLS: deployed certificate/key under `/opt/hive-iam/certs`
- Audit logs: local append-only files plus database-backed audit query APIs

Readiness is `GET /api/v1/health/ready`; dependency detail is `GET /api/v1/health/dependencies`. The deploy script installs/enables Redis if missing before restarting IAM.

## Router Integration

In a native Hive Router deployment, the UI does not receive IAM access tokens from Router. Browser requests call Router endpoints under `/api/iam/*`. Router strips browser credentials and forwards the API call to IAM with a server-side token. Which token depends on who the console operator is:

- **An IAM user** (Router `HIVE_ROUTER_AUTH_MODE=iam-oidc`). The operator signed in to the console through the `hive-router` OIDC client. Router exchanges that person's token (RFC 8693 token exchange, `audience=oathweave`) for a five-minute token whose subject is the person and whose actor (`act.sub`) is `hive-router`. IAM authorizes the request as that person: the route permission must be one the person holds, and the privilege guard uses the grants the person holds when the request arrives, `SUPER_ADMIN` included. The policy for this exchange is built in (`BUILTIN_TOKEN_EXCHANGE_POLICIES` in `apps/iam-core/src/services/token-exchange.ts`): nothing has to be configured, the seeded client needs no extra grant type, and a `hive-router` entry in `IAM_TOKEN_EXCHANGE_POLICIES` replaces it. A `SUPER_ADMIN` is delegated every permission the policy lists.
- **Not an IAM user** (Router `HIVE_ROUTER_AUTH_MODE=os`), and Router's own reads. Router uses its `hive-router` client-credentials token. The request has exactly the client's own permissions (below) and is never treated as `SUPER_ADMIN`: it cannot grant `SUPER_ADMIN` or a role with a permission the client does not hold, cannot change an account that holds either, and cannot change a sign-in or token-exchange client.

Router names the console operator in the `x-hive-operator` header of requests made with its own token. The header is a claim Router writes itself, so it gives no authority; IAM records it in the audit trail (`detail.operator`, marked `claimedBy: "hive-router"`) and refuses a write that carries none. A Router that predates operator token exchange names an IAM user there (`authMode: "iam-oidc"`): the request is then limited to the permissions that both the client and that user hold, and still never acts as that user. Audit events of a request made with an exchanged token name the person as the actor and carry `clientId: "hive-router"` and `detail.act`.

`IAM_LEGACY_ROUTER_OPERATOR_HEADER=true` restores the earlier rule for one release: the header decides who acts, and a header that names no IAM user acts without restriction. Anyone who holds the `hive-router` client secret can write that header, so use it only while a Router that predates operator token exchange is still running.

The shared secret for this flow is stored in IAM env as `SEED_HIVE_ROUTER_CLIENT_SECRET` and in Router env as `HIVE_ROUTER_IAM_CLIENT_SECRET`. Current deploy behavior:

- A first install writes the seed value into `/opt/hive-iam/.env`.
- Existing hosts missing `SEED_HIVE_ROUTER_CLIENT_SECRET` fail deployment rather than silently replacing an unrecoverable credential. Recovery or rotation must use the audited IAM client lifecycle.
- Router deploy recovers the value from `HIVE_ROUTER_IAM_CLIENT_SECRET` or protected `/opt/hive-iam/.env` using sudo.
- `HIVE_ROUTER_IAM_PROXY_SCOPES` controls the permissions requested for `/api/iam/*`. IAM grants only those within the `hive-router` client policy (`apps/iam-core/src/services/client-policies.ts`): reads and writes of users, roles, groups, service accounts and clients, deletes of users and service accounts, `iam:policy:write`, `iam:audit:read`, `iam:sessions:revoke`, `iam:system:login` and `iam:tokens:introspect`.

Routine seed is metadata-idempotent and preserves every existing confidential
client hash even when a seed secret is supplied. Credential rotation is an
authenticated `POST /api/v1/clients/:id/rotate-secret` operation and records a
`client.secret_rotated` audit event.

## Built-in Clients

The seed (`apps/iam-core/prisma/seed.ts`) creates these confidential clients. Existing Argon2 secret hashes are never replaced by a routine seed.

| Client ID | Created when | Grants | Notes |
| --- | --- | --- | --- |
| `hive` | always | authorization code, refresh, client credentials | Redirect URI from `SEED_HIVE_PUBLIC_URL`. |
| `hive-router` | always | authorization code, refresh, client credentials, token exchange (built-in policy, audience `oathweave`) | Redirect URI from `SEED_HIVE_ROUTER_REDIRECT_URI`; proxy permissions are allowlisted in its client policy (see above). |
| `security-exporter` | `SEED_SECURITY_EXPORTER_CLIENT_SECRET` is set | client credentials | Audience `hive-router`; limited to `iam:audit:read` and `router:security-events:read`. |
| `example-portal` | `SEED_EXAMPLE_PORTAL_CLIENT_SECRET` is set | authorization code, refresh, client credentials | Example third-party OIDC client; audience `example-portal`, limited to `example-portal:read`. |

An authorization-code exchange (`POST /api/v1/oauth/token`) is always bound to its client. A confidential client, which every client in the table is, must send its secret (`client_secret` or HTTP Basic); without it the exchange answers `401 invalid_client`, also when the code carries a PKCE challenge. If the client started the flow with `code_challenge` it must send the matching `code_verifier` as well. A public client has no secret: `/oauth/authorize` refuses it without an S256 `code_challenge`, and the exchange requires the matching `code_verifier`. A confidential client that has no secret hash cannot exchange codes until one is set with `POST /api/v1/clients/:id/rotate-secret`.

Additional machine clients can be given an audience, permission allowlist and token lifetime through `IAM_MACHINE_CLIENT_POLICIES` (JSON). The built-in client IDs above cannot be overridden there.

### Run-time policies

Machine-client, browser-client and token-exchange policies come from two layers, read through one
policy registry (`apps/iam-core/src/services/policy-registry.ts`):

1. **The environment layer**: the built-in policies, `IAM_MACHINE_CLIENT_POLICIES`,
   `IAM_BROWSER_CLIENT_POLICIES` and `IAM_TOKEN_EXCHANGE_POLICIES`. It is read once at start, as
   before, and wins wherever both layers name the same thing.
2. **The database layer**: the tables `machine_client_audience_grants`, `browser_client_policies`
   and `token_exchange_policies`. A row takes effect without a restart. Agent server approval
   writes the link-owned machine and browser policies in the same transaction as activation.
   Leaving or revoking a link removes its policies. See [Agent server links](INSTALLATION_LINKS.md).
   With empty tables, the environment layer supplies all policy.

What the database layer can add, and what it cannot change:

- **More audiences for a machine client.** The client-credentials grant honours the `audience`
  form field: the token is addressed to that audience and carries only that grant's permissions
  and lifetime. Without the field a client gets its environment audience as before, or its only
  stored grant if it has no environment policy. A client with several stored grants and no
  environment policy must name one. A request for an audience the client was not granted answers
  `400 invalid_target` and is audited (`oauth.client_credentials_refused`). A client with no
  audience to choose from (no environment audience and no stored grant) has the field ignored, as
  before. A stored grant is for the client's own client-credentials tokens only: the audience and
  issuer of a person's token for that client (authorization code, device, refresh, token-exchange
  subject) come from its browser policy or environment machine policy alone. A stored grant cannot
  redefine the audience an environment policy sets, cannot change the client's issuer, and cannot
  extend a built-in client.
- **Browser clients the environment does not name** (`hivexui-…`), with an audience and a
  permission ceiling.
- **More token-exchange audiences for a client**, each with its own accepted subject audiences and
  subject token types. A client still needs the token-exchange grant on its record.

**The installation guard.** A row with an `installationId` belongs to one linked installation.
Such a row can never carry an `iam:*` permission, and never an audience other than
`<product>@<installationId>` or `hive-registry` (for token exchange this covers the accepted
subject audiences too). The guard runs when a row is written and again every time the layer is
loaded, so a row that reaches a table some other way grants nothing; it is logged once and
ignored. A row is changed or removed only by its owner.

**Who owns a client.** An installation's machine and token-exchange rows can name only that
installation's own clients: a client id that starts with `<installationId>_` (installation ids
have no underscore, so the prefix names one installation). Such a row is refused for a client the
environment gives a policy. All stored rows of one kind for a client have one owner, the oldest
row's; a row of another owner is refused. The actors an installation's token-exchange row lists
must be that installation's own clients as well. An installation's browser client is exactly
`hivexui-agents--<installationId>`: one id per installation, which no other installation can name
(also after the owner is removed) and which a row of this server cannot take. These rules hold on
write and on load, like the guard, so one installation can never add audiences to, decide the
issuer of, or change people's tokens for a client that is not its own. Rows without an `installationId` belong to
this server and are not subject to the guard. Environment policies are not subject to it either.

The server loads the database layer at start and reloads it after every write and every 30
seconds. If the tables cannot be read, the environment layer alone stays in force. A token issued
for a stored grant stays valid until it expires (at most the grant's lifetime) after the grant is
removed.

A client_credentials token carries the native `JWT_ISSUER`. A policy with `"issuer":"browser"` issues
that client's tokens on `IAM_BROWSER_ISSUER` instead (startup requires it to be an HTTPS issuer). Use it
for a service whose resource also verifies people on the browser issuer and relates the two, such as a
service that acts for a person by naming their subject. The token is still a `SERVICE_ACCOUNT` token
without a session, with the policy's audience and permissions, and Oathweave refuses a token of that
client on any other issuer. Oathweave grants only the permissions the request's `scope` names, so such
a service requests them explicitly.

```json
{"ardentstudio-magnus":{"audience":"magnus","permissions":["magnus:ardent"],"lifetimeSeconds":300,"rotationOwner":"hive-suite","issuer":"browser"}}
```

`IAM_MACHINE_CLIENT_SECRETS` (JSON, client ID to secret) makes such a client installation-owned. Every
start creates a listed client that does not exist yet, as a confidential client limited to the client
credentials grant with no redirect URIs, and keeps its stored Argon2id hash equal to the configured secret.
The configuration is the rotation owner: change the value and restart to rotate. Each listed client needs a
policy, so its tokens always carry an audience and an explicit permission allowlist. A client deactivated by
an administrator stays deactivated, and an existing registration that is not a client-credentials-only client
is never converted: startup stops with a configuration error instead. Product-to-product calls use this to
get short-lived resource tokens on demand, with no long-lived bearer token to renew.

A listed client that also has an entry under its ID in `IAM_TOKEN_EXCHANGE_POLICIES` may exchange a person's
token (RFC 8693), within that policy. The two settings are the whole authorization: both are read at start,
so the client exchanges from the start that finds the entry and stops at the start that finds either gone.
Nothing about it is stored. The client's record stays a client-credentials-only client, which is what
`GET /clients` shows for it and what every release that knows managed clients can start on. A client an
administrator deactivated exchanges nothing, and like every client that can mint tokens for other people it
can be changed through the API only by a `SUPER_ADMIN`. A client that is not listed in
`IAM_MACHINE_CLIENT_SECRETS` was registered by somebody: it exchanges only when an administrator gave its
record the token-exchange grant as well.

```json
{"ardentstudio-magnus":{"subjectAudiences":["ardentstudio"],"audiences":{"magnus":{"permissions":["magnus:view","magnus:operate","magnus:admin"],"lifetimeSeconds":120}}}}
```

## API Areas

- `/api/v1/auth`
- `/api/v1/mfa/webauthn`
- `/api/v1/users`
- `/api/v1/roles`
- `/api/v1/groups`
- `/api/v1/service-accounts`
- `/api/v1/clients`
- `/api/v1/tokens`
- `/api/v1/sessions`
- `/api/v1/system-users`
- `/api/v1/devices`
- `/api/v1/password-policy`
- `/api/v1/audit`
- `/api/v1/enrollments`
- `/api/v1/browser` (browser session and logout)
- `/api/v1/oauth/*`, including `/api/v1/oauth/.well-known/openid-configuration` and `/api/v1/oauth/jwks`
- `/api/v1/health`
- `/api/docs/openapi.json`, and the Swagger UI page at `/api/docs` (off in production unless `IAM_API_DOCS_UI=true`)

Generated OpenAPI snapshots for IAM live at [`openapi.json`](openapi.json). Run `npm run generate:openapi` from the repo root after intentional route/schema changes.

## Development Commands

From the repository root:

```bash
npm run typecheck
npm run build
npm test
```

From `apps/iam-core`:

```bash
npm run db:generate
npm run db:migrate
npm run db:seed
npm run reset:admin
```

Before a deploy also run the remaining CI gates from the repository root:

```bash
npm run check:openapi
npm run check:browser
npm run scan:secrets
npm run check:private
```

## Deployment

Deploy a native systemd installation from the repository root (see the
[README](../README.md#deployment) for the variables it reads):

```bash
npm run deploy:iam-core
```

The deploy script contains no literal secret defaults. On first install it takes `COOKIE_SECRET`, `IAM_AGENT_SECRET`, `SEED_ADMIN_PASSWORD`, `SEED_HIVE_CLIENT_SECRET` and `SEED_HIVE_ROUTER_CLIENT_SECRET` from the environment or generates them with `openssl rand`, writing them only to the root-protected target `.env`. It preserves an existing target `.env` unless a value is explicitly provisioned or a required Router client secret is missing. On first install it stores the initial admin credentials in a root-only file on the target rather than printing them in logs.

Privileged key-rotation helpers are allowlisted into
`/usr/local/libexec/hive-iam` with root ownership. The deployed application tree
is root-controlled; the runtime account can write only `prisma` and
`audit-logs`. Signing-key promotion changes one root-only release symlink and
rolls it back if IAM readiness or live JWKS validation fails.

To recover the built-in admin account on a deployed host:

```bash
cd /opt/hive-iam
IAM_RESET_PASSWORD=<known-password> npm run reset:admin
```
