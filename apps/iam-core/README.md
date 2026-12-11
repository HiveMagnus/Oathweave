# Oathweave server (`apps/iam-core`)

Oathweave is a self-hosted identity and access management server: OAuth 2.0 and
OpenID Connect, RS256-signed JWTs with a JWKS endpoint, role-based access
control, MFA (TOTP and WebAuthn/FIDO2), service accounts, sessions, and an
append-only audit trail. It is the identity service of the
[Hive](https://github.com/HiveMagnus/Hive) suite, and it also runs on its own.

> **How it is released.** Oathweave 2.x ships only as the container image
> `ghcr.io/cheftaco/oathweave`, tagged with its exact version. It is normally
> installed with the rest of the suite by `hive.sh`, the
> [Hive suite controller](https://github.com/HiveMagnus/Hive#install-the-suite),
> which writes its configuration and secrets and runs its Redis. The npm package
> `@hivemagnus/hive-iam-server` is the legacy Hive IAM 1.x line: `npm install` and
> `npx` resolve it to 1.2.2, not to this release. This workspace's package,
> `@hivemagnus/oathweave`, is not published on npm.

## Features

- RS256 access tokens, rotating refresh tokens, JWKS and OIDC discovery
- OAuth 2.0 Authorization Code + PKCE, Client Credentials and Device Authorization (RFC 8628) flows,
  and Token Exchange (RFC 8693) delegation for suite services (`IAM_TOKEN_EXCHANGE_POLICIES`)
- Users, roles, groups, service accounts and per-client permission allowlists
- TOTP and WebAuthn/FIDO2 multi-factor authentication, step-up and device trust
- Passwordless sign-in with a discoverable passkey (`POST /api/v1/mfa/webauthn/passwordless/options`,
  then `/passwordless/authenticate`); `IAM_PASSWORDLESS_PASSKEYS=false` turns it off
- Argon2id password hashing, password policy and breach checks
- Append-only daily JSONL audit files plus queryable audit APIs
- Liveness and readiness endpoints; SQLite storage, no external database

## Run the container image

The image is published for `linux/amd64` and `linux/arm64` with build provenance.
It runs as the unprivileged `node` user, keeps all state in the `/data` volume
(`/data/iam`), listens on `0.0.0.0:4200` inside the container, and has a readiness
health check. Its entry point is the server CLI, so the commands under
[Commands](#commands) are passed as arguments to `docker run`. It needs Redis 7 or
later (queues, rate limiting, WebAuthn ceremonies); the database is SQLite inside
`/data`.

This example runs Oathweave and a password-protected Redis on a private Docker
network and publishes Oathweave on loopback only:

```bash
# 1. Secrets (keep both files private)
umask 077
printf 'REDIS_PASSWORD=%s\n' "$(openssl rand -hex 32)" > redis.env
. ./redis.env
cat > iam.env <<EOF
HIVE_AUTO_MIGRATE=true
COOKIE_SECRET=$(openssl rand -hex 32)
IAM_AGENT_SECRET=$(openssl rand -hex 32)
SEED_ADMIN_PASSWORD=$(openssl rand -base64 24)
REDIS_URL=redis://:$REDIS_PASSWORD@oathweave-redis:6379
HIVE_HEALTH_URL=http://localhost:4200/api/v1/health/ready
EOF

# 2. Redis
docker network create oathweave
docker run -d --name oathweave-redis --network oathweave --env-file redis.env \
  -v oathweave-redis:/data redis:7.4.7-alpine \
  sh -c 'exec redis-server --requirepass "$REDIS_PASSWORD" --appendonly yes'

# 3. Check, then start
docker run --rm --network oathweave --env-file iam.env ghcr.io/hivemagnus/oathweave:2.11.0 check
docker run -d --name oathweave --network oathweave -p 127.0.0.1:4200:4200 \
  -v oathweave-data:/data --env-file iam.env ghcr.io/hivemagnus/oathweave:2.11.0

# 4. Once it reports healthy
curl http://127.0.0.1:4200/api/v1/health/ready
curl http://127.0.0.1:4200/api/v1/oauth/.well-known/openid-configuration  # needs IAM_PUBLIC_URL
```

This serves plain HTTP, so keep it on loopback or behind a TLS-terminating reverse
proxy. `HIVE_HEALTH_URL` points the image's health check at that plain HTTP
listener; its default is HTTPS. To serve HTTPS directly, mount the certificate and
key read-only under `/config`, set `TLS_CERT_PATH` and `TLS_KEY_PATH` (see
[TLS](#tls)) and drop the `HIVE_HEALTH_URL` override. `HIVE_AUTO_MIGRATE=true` lets
this first start create and migrate the database; see the migration notes below
before you keep it for later starts.

On the first start the server:

1. creates its data directory, `${HIVE_HOME:-~/.hive}/iam` (mode 0700; `/data/iam`
   in the image), holding
   `iam.db` (SQLite), `keys/` and `audit-logs/`;
2. generates a 4096-bit RS256 signing key pair in `keys/` unless you configured
   `JWT_PRIVATE_KEY_PATH` and `JWT_PUBLIC_KEY_PATH`;
3. applies the database migrations;
4. creates the built-in roles, the initial `SUPER_ADMIN` account and the
   built-in `hive` and `hive-router` OIDC clients.

Later starts refuse pending migrations unless `HIVE_AUTO_MIGRATE=true`. Explicit migration
never provisions accounts or signing keys. Backups include SQLite, scoped Redis and protected
files; missing existing databases or signing keys must be restored rather than regenerated.

## First admin account

The initial administrator is provisioned only for a new database. An existing empty database
is never reseeded automatically:

| Variable | Default | Notes |
| --- | --- | --- |
| `SEED_ADMIN_USERNAME` | `admin` | Log in with the username or the email |
| `SEED_ADMIN_EMAIL` | `admin@iam.local` | |
| `SEED_ADMIN_PASSWORD` | generated | At least 16 characters |

If `SEED_ADMIN_PASSWORD` (or `SEED_HIVE_CLIENT_SECRET` /
`SEED_HIVE_ROUTER_CLIENT_SECRET`) is unset, a random value is generated and
written to `initial-credentials.env` (mode 0600) next to the database
(`/data/iam/initial-credentials.env` in the container's volume). Values
are never printed to the log. Store them, change the password after the first
login, then delete the file. These variables are ignored once the account and
clients exist; changing them later changes nothing.

Log in through the API:

```bash
curl -X POST http://127.0.0.1:4200/api/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"<SEED_ADMIN_PASSWORD>"}'
```

Lost the password? Run
`IAM_RESET_PASSWORD='<new password>' hive-iam-server reset-admin --env-file iam.env`.

## Configuration

Configuration comes from environment variables, optionally loaded from
`--env-file <path>` (variables already set in the environment win). An empty
value (`NAME=`) counts as unset. Relative paths resolve against the current
directory; prefer absolute paths.

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `COOKIE_SECRET` | yes | | Session cookie secret, 32+ characters |
| `IAM_AGENT_SECRET` | yes | | Agent audit-ingest secret, 16+ characters |
| `PORT` | | `4200` | Listen port |
| `HOST` | | `127.0.0.1` | Listen address; `0.0.0.0` for remote access |
| `REDIS_URL` | | `redis://localhost:6379` | `redis://:PASSWORD@host:6379` for an authenticated Redis |
| `JWT_ISSUER` | | `hive-iam` | Token issuer; Hive Router expects `hive-iam` |
| `CORS_ORIGIN` | | `https://localhost` | Comma-separated browser origins, usually the URL of the UI (HiveXUI) |
| `SEED_HIVE_PUBLIC_URL` | | | Public URL of the UI, e.g. `https://hive.example.com`; sets the built-in clients' redirect URIs on first start |
| `SEED_HIVE_ROUTER_CLIENT_SECRET` | | generated | `hive-router` client secret; give Hive Router the same value as `HIVE_ROUTER_IAM_CLIENT_SECRET` |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | | | Serve HTTPS with these PEM files |
| `HIVE_HOME` | | `~/.hive` | Hive base directory |
| `IAM_DATA_DIR` | | `$HIVE_HOME/iam` | IAM data directory |
| `DATABASE_URL` | | `file:$IAM_DATA_DIR/iam.db` | SQLite database file |
| `JWT_PRIVATE_KEY_PATH` / `JWT_PUBLIC_KEY_PATH` | | `$IAM_DATA_DIR/keys/iam-*.pem` | RS256 signing key pair |
| `AUDIT_LOG_DIR` | | `$IAM_DATA_DIR/audit-logs` | Daily JSONL audit files |
| `WEBAUTHN_RP_ID` / `WEBAUTHN_RP_ORIGIN` | | `localhost` / `https://localhost` | WebAuthn relying party, e.g. `hive.example.com` / `https://hive.example.com` |
| `IAM_PUBLIC_URL` | | | Public HTTPS URL of this server; discovery metadata names endpoints under it (falls back to an HTTPS `JWT_ISSUER`; 503 otherwise) |
| `TRUSTED_PROXY_IPS` | | | Reverse proxies whose `X-Forwarded-For` is believed: comma-separated addresses, CIDR ranges, IPv4 wildcards (`10.*.*.*`) or the presets `loopback`, `private`, `linklocal`. See [Client addresses](#client-addresses) |
| `IAM_KEY_STORE_KEK_FILE` | | | Absolute path of an owner-only file with the [key store](../../docs/KEY_STORE.md)'s key-encryption key (64 hexadecimal characters). Keep it out of backups that hold the database |

`hive-iam-server env-schema` prints the full list as JSON. Further options
(token lifetimes, rate limits, previous signing keys for rotation,
`IAM_MACHINE_CLIENT_POLICIES`, `IAM_MACHINE_CLIENT_SECRETS`, `IAM_TOKEN_EXCHANGE_POLICIES`, the
deprecated `IAM_LEGACY_ROUTER_OPERATOR_HEADER`) are described in [`.env.example`](.env.example).

A missing or invalid setting, or an unreachable Redis, stops the server with a
single line naming the variable or dependency and the fix, and exit code 1.

## Client addresses

Rate limits, client and account IP allowlists, session risk and the audit trail all use the
client address. Without `TRUSTED_PROXY_IPS` that is the socket peer and forwarding headers are
ignored. Behind a reverse proxy, list the proxy's address in `TRUSTED_PROXY_IPS`; otherwise every
request appears to come from the proxy.

When the socket peer is a trusted proxy, `X-Forwarded-For` is read from the right: entries that are
themselves trusted proxies are skipped, and the first one that is not is the client. Entries to
its left were sent by that client and are never used, so a caller cannot choose its own address by
sending the header. List **every** proxy tier the request passes through (for example a load
balancer in front of the reverse proxy): a tier that is not listed is taken to be the client.
`X-Real-IP` is not read by default, because a proxy that does not overwrite it passes the
caller's own value through. With `TRUST_X_REAL_IP=true` it is read when a trusted proxy sends no
`X-Forwarded-For`. The server warns once when it ignores a forwarding header for want of
configuration: from a private peer while `TRUSTED_PROXY_IPS` is empty, or an `X-Real-IP` from a
trusted proxy while `TRUST_X_REAL_IP` is off.
The walk is HiveCommon's `resolveClientAddress()` (`@hivemagnus/hive-common/rate-limit`): it
reads at most 32 entries from the right, and addresses are normalised, so an IPv4-mapped peer
(`::ffff:192.0.2.1`) counts as `192.0.2.1` and IPv6 is lowercase and compressed. The list is
parsed by HiveCommon `trustedProxies()`; an entry it cannot use (`10.*`, a host name, an IPv6
range such as `::/0` that would also cover IPv4 peers) is left out with a startup warning
`TRUSTED_PROXY_IPS: ignoring "<entry>"` and the rest of the list still applies.

## TLS

Without `TLS_CERT_PATH` and `TLS_KEY_PATH` the server speaks plain HTTP. That is
fine on loopback or behind a TLS-terminating reverse proxy (set
`TRUSTED_PROXY_IPS` to the proxy's address). To serve HTTPS directly, point both
variables at PEM files; `check` verifies that they exist, match, and have not
expired, and `start` refuses to fall back to HTTP when they are configured but
unusable.

```bash
TLS_CERT_PATH=/etc/hive-iam/tls/server.crt
TLS_KEY_PATH=/etc/hive-iam/tls/server.key
HOST=0.0.0.0
```

## Commands

The CLI is installed as `oathweave` and, for compatibility, `hive-iam-server`. In the
container image it is the entry point: pass the command after the image name, for
example `docker run --rm --network oathweave -v oathweave-data:/data --env-file iam.env ghcr.io/hivemagnus/oathweave:2.11.0 migrate --plan`.

```text
hive-iam-server [start]   Start the server; startup migration requires explicit opt-in
hive-iam-server migrate   Back up and apply schema migrations; --plan is read-only
hive-iam-server check     Validate config, TLS, data directory, signing keys and Redis
hive-iam-server env-schema  Print the environment variables as JSON
hive-iam-server reset-admin Reset the admin password from IAM_RESET_PASSWORD
hive-iam-server issue-reset-token  Issue a one-use recovery token for one account (digest only)
hive-iam-server keys list|create|rotate|disable|sign  The key store (see docs/KEY_STORE.md)
hive-iam-server upgrade|rollback   Delegate to the owner-run Hive launcher (see Managed upgrades)
Options: --env-file <path> (repeatable), --no-migrate, --relax-auth-limits, --help, --version
```

`hive-iam-server --help` prints the full usage, including the `issue-reset-token` flags.

`check` writes nothing and starts no listeners; it exits 0 when everything is
usable and 1 otherwise, so it works as a pre-start gate. `start --no-migrate`
refuses to start while migrations are pending, for operators who migrate as a
separate step.

### Failed sign-ins

Only failed attempts are counted, and they never lock an account. After the password
policy's `lockoutAttempts` wrong passwords or second-factor codes from one client address for
one account (default 5), that address is refused for that account for `lockoutDurationMin`
minutes (default 15), whatever it presents; the account's owner keeps signing in from any
other address, with the password, a passkey or a second factor. An IPv6 address counts as its
/64 network. Failures from other addresses only slow the account's next password sign-ins, by
3 seconds at most. A correct sign-in forgets the failures of its own address, and they are
forgotten in any case once `lockoutDurationMin` has passed. Independently, one address is
refused after `RATE_LIMIT_MAX_ATTEMPTS` failed sign-ins in `RATE_LIMIT_WINDOW_MS` (default 5 in
15 minutes), whatever accounts it names; correct sign-ins do not use up that budget. Only an
administrator's lock (`POST /users/:id/lock`) refuses an account everywhere; unlocking also
clears the account's failure counts. Set `TRUSTED_PROXY_IPS` when a reverse proxy is in front,
otherwise every client shares the proxy's address and its budget.

`start --relax-auth-limits`, or `RELAX_AUTH_LIMITS=true` for containers, is for
testing only. Sign-in, MFA, passkey and step-up throttles stay enabled with a
ceiling of 10000 attempts per window, and failed passwords or MFA codes are not
counted at all. Failure locks left on an account by an older release are
ignored while the mode is on; administrator locks, the password recovery
throttles and all credential checks still apply. Nothing is written to the
stored password policy or to accounts, so removing the flag restores normal
behaviour on the next start. The server prints a warning at startup, and every
`/api/v1/health` response reports the mode in the public `authLimitsRelaxed`
boolean.

## Docker

Release images are described in [Run the container image](#run-the-container-image).
To build one yourself from a clone, run `docker build -t oathweave:local .` from the
repository root; the build uses the root [`Dockerfile`](../../Dockerfile) and this
source, not an npm package.

[`docker/compose.yml`](docker/compose.yml) is the Compose example from the legacy 1.x
line. It builds or pulls `ghcr.io/cheftaco/hive-iam-server` and does not run
Oathweave 2.x.

## Health

- `GET /api/v1/health/live`: process liveness, no dependencies
- `GET /api/v1/health/ready`: SQLite and Redis readiness (503 when degraded)
- `GET /api/v1/health/dependencies`: per-dependency detail

## API areas

`/api/v1/auth`, `/api/v1/mfa/webauthn`, `/api/v1/users`, `/api/v1/roles`,
`/api/v1/groups`, `/api/v1/service-accounts`, `/api/v1/clients`,
`/api/v1/tokens`, `/api/v1/sessions`, `/api/v1/system-users`,
`/api/v1/devices`, `/api/v1/password-policy`, `/api/v1/audit`,
`/api/v1/enrollments`, `/api/v1/browser`, `/api/v1/hive/events`, `/api/v1/keys`, `/api/v1/oauth/*` (including `/.well-known/openid-configuration` and `/jwks`).

For generic OAuth 2.0 / OpenID Connect relying parties, discovery is also served at the issuer
(`/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server`, under an
HTTPS `JWT_ISSUER`'s path too) and advertises `revocation_endpoint` (`/api/v1/oauth/revoke`),
`introspection_endpoint` (`/api/v1/oauth/introspect`) and `end_session_endpoint`
(`/api/v1/oauth/logout`, RP-initiated logout). These take standard client authentication
(`client_secret_basic` or `client_secret_post`). For the metadata to validate in a relying party,
set `JWT_ISSUER` and `IAM_PUBLIC_URL` to the same HTTPS URL. id_tokens carry `auth_time`, `sid`,
and the `profile` (`preferred_username`, `name`) and `email` (`email`, `email_verified`) claims
the granted scope asks for; UserInfo follows the same scope. Users list and end their own
sessions with `GET /api/v1/auth/sessions` and `DELETE /api/v1/auth/sessions/:id`.

The device authorization grant (RFC 8628) signs a person in on a CLI or headless agent without
the device seeing a password. Give the client the
`urn:ietf:params:oauth:grant-type:device_code` grant and set `IAM_DEVICE_VERIFICATION_URL` to the
page where people enter the code. The device calls `POST /api/v1/oauth/device_authorization`,
shows `user_code` and `verification_uri`, and polls `POST /api/v1/oauth/token`; the page reads the
request with `GET /api/v1/oauth/device?user_code=` and approves or denies it with
`POST /api/v1/oauth/device` for the signed-in person.
The OpenAPI document is served at `/api/docs/openapi.json`. The Swagger UI page at `/api/docs`
loads its script from a public CDN (one pinned version), so with `NODE_ENV=production` it
answers 404 unless `IAM_API_DOCS_UI=true` is set.

Token exchange (RFC 8693) lets a suite service that holds a person's token trade it at
`POST /api/v1/oauth/token` (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
`subject_token`, `subject_token_type`, `audience`, optional `scope`) for a short-lived token
addressed to one downstream service, narrowed to the permissions `IAM_TOKEN_EXCHANGE_POLICIES`
lists for that audience which the person still holds. Only confidential clients with the
token-exchange grant and a policy may exchange. A client the installation manages
(`IAM_MACHINE_CLIENT_SECRETS`) needs only the policy entry: the two settings together are its
authorization, nothing is added to its stored record (the client list shows `client_credentials`
alone for it), and removing the entry stops the exchange at the next start. A client registered
by hand needs the grant on its own record as well. The token:

- names the person (`sub`), the client it was issued to (`clientId`) and who acts for the person
  (`act.sub`, RFC 8693 §4.1); it shares the person's session, so signing out revokes it;
- never carries a permission the policy does not list for that audience or the person no longer
  holds, never outlives the policy's `lifetimeSeconds` (at most 900) nor the subject or actor
  token, has no refresh token and cannot be exchanged again (a token with `act` is refused as
  subject or actor);
- carries no `auth_time`, so a downstream step-up check never treats it as a recent sign-in.

A token with `audience=oathweave` is for administering this server: it reaches the routes that
ask for a permission (users, roles, groups, service accounts, system logins, clients, sessions,
audit, password policy, the revocation feed), `GET /auth/me`, UserInfo and `POST /auth/logout`.
It is refused (`401 INVALID_AUDIENCE`) on the routes that act as the signed-in person without
asking for a permission (password, factors, passkeys, devices, own sessions,
`/oauth/authorize`). Of identity enrollment it may read the inventory, nothing else.

Subject token types:

| `subject_token_type` | Accepted when |
| --- | --- |
| `urn:ietf:params:oauth:token-type:access_token` | A person's session token issued to the client, or addressed to one of the policy's `subjectAudiences` (default) |
| `urn:ietf:params:oauth:token-type:refresh_token` | The policy lists it in `subjectTokenTypes`, and the refresh token is live, issued to this client, with an active session. It is not rotated; a rotated one is refused |
| `urn:ietf:params:oauth:token-type:id_token` | Never: an ID token proves a sign-in to its client, travels in browser URLs (`id_token_hint`) and logs, and carries none of the person's authority |
| `jwt`, `saml1`, `saml2` and anything else | Never: Oathweave exchanges only the tokens it issued, named by their type |

Delegation with an actor (RFC 8693 §4.1): send `actor_token` (a machine client's
client_credentials token, addressed to the caller like a subject token) with
`actor_token_type=urn:ietf:params:oauth:token-type:access_token`. When the policy lists that
client in the audience's `actors`, the new token says `act: {"sub": "<actor>", "act": {"sub":
"<caller>"}}`: the actor acts now, relayed by the caller. The caller's own token as actor gives
`act: {"sub": "<caller>"}`, as without one. People are never actors, an inactive client's token is
refused, and the token never outlives the actor token. Introspection returns `act`.

```json
{"gateway": {"subjectAudiences": ["gateway"], "subjectTokenTypes": ["access_token", "refresh_token"],
  "audiences": {"memory": {"permissions": ["memory:read"], "lifetimeSeconds": 120, "actors": ["agent-runner"]}}}}
```

A refused subject or actor token answers `400 invalid_request` (RFC 8693 §2.2.2) with a description
that names the token; an unknown audience is `invalid_target` and no delegable permission
`invalid_scope`.

Every exchange is audited: `oauth.token_exchange_delegated` (the audience, permissions, session,
subject token type and `act`) or, for an authenticated client, `oauth.token_exchange_refused`
(the error and reason, never a token). Identity enrollment mints its product delegations with the
same engine and a built-in policy for the server-owned `oathweave-enrollment` actor (see
[`docs/IDENTITY_ENROLLMENT.md`](../../docs/IDENTITY_ENROLLMENT.md)); no configured policy may use
that name.

One exchange policy is built in. The model gateway's `hive-router` client may exchange the token
of a person who signed in to its console (the access or the refresh token, issued to
`hive-router`) for a five-minute token with `audience=oathweave`, so identity administration
through the gateway's console runs as that person and is recorded with the gateway as the actor:

```json
{"hive-router": {"subjectTokenTypes": ["access_token", "refresh_token"],
  "audiences": {"oathweave": {"permissions": ["<the hive-router client policy's permissions>"], "lifetimeSeconds": 300}}}}
```

It needs no setting and no token-exchange entry in the seeded client's grant types; a
`hive-router` entry in `IAM_TOKEN_EXCHANGE_POLICIES` replaces it, and a client turned off with
`PATCH /clients/hive-router {"active": false}` exchanges nothing. A `SUPER_ADMIN` is delegated
every permission the policy lists. The gateway's own client token never acts for a person: see
[Router Integration](../../docs/APP_ARCHITECTURE_IAM.md#router-integration).

Services that trust Oathweave tokens verify them locally with the Oathweave verifier in
[`@hivemagnus/hive-common`](https://github.com/HiveMagnus/HiveCommon).

### Re-authentication: `prompt`, `max_age` and `auth_time`

The authorization endpoint (`GET` and `POST /api/v1/oauth/authorize`, which the browser sign-in
portal uses) honours these OpenID Connect parameters. Discovery lists them in
`prompt_values_supported`.

| Parameter | Behaviour |
| --- | --- |
| `prompt=login` (or `select_account`) | Always needs a sign-in completed for this request. A live SSO session is not enough. |
| `max_age=N` (seconds) | Reuses the session only if its last authentication is at most N seconds old; otherwise asks for a sign-in. `max_age=0` works like `prompt=login`. |
| `prompt=consent` | Shows the consent step even for a first-party client. |
| `prompt=none` | Never asks the user for anything. When a sign-in or consent would be needed, it returns `login_required` or `consent_required` to the client's callback. |

When a sign-in is needed, the endpoint answers `401` with `error: "LOGIN_REQUIRED"`, a `reason`
(`no_session`, `prompt_login` or `max_age`) and a signed `loginTicket`. The ticket is bound to
this exact request (client, redirect URI, state, nonce and PKCE challenge) and is valid for 10
minutes. The person signs in with any method: password, password and TOTP, a recovery code,
password and passkey, or a passwordless passkey. The caller then repeats the same request with
the ticket (`loginTicket` in the POST body, `login_ticket` in the GET query). Only a session
authenticated after the ticket was issued satisfies `prompt=login`: a new sign-in, or a step-up
verification of the same session. Repeating the request with the old session's cookie gets
`LOGIN_REQUIRED` again.

A step-up keeps the session and its user: `POST /api/v1/auth/step-up` takes the password with the
account's second factor (`totpCode`, or a passkey `assertion`), or a user-verified passkey
`assertion` alone (options from `POST /api/v1/auth/step-up/options`, bound to the session; the
passkey must be the session user's). The passkey-alone form follows `IAM_PASSWORDLESS_PASSKEYS`
and answers `400 PASSWORD_REQUIRED` when it is off. A new sign-in can be a different account, so
a relying party that re-authenticates a known person also checks that `sub` is unchanged.

Claims a relying party checks in the ID token:

- `auth_time` is in seconds since the epoch: the session's latest interactive authentication.
  That is its sign-in, or its last step-up verification (`POST /api/v1/auth/step-up`) if later.
  After a forced sign-in it is the time of that sign-in, not of the earlier session. Enforce
  recency on the server: for `prompt=login`, require `auth_time` no earlier than when you started
  the request; for `max_age`, require `now - auth_time <= max_age`.
- `nonce` is echoed exactly. `sid` is the session the code was issued for; after a forced sign-in
  it is the new session.
- `sub` is whoever signed in. A different account can sign in during a forced sign-in, so check
  that `sub` is the user you expected.
- Oathweave does not issue `amr` or `acr`.

Error responses for the client's callback carry `error`, `error_description`, `state` and `iss`
(RFC 9207). `prompt=none` returns `login_required` or `consent_required`. A cancelled sign-in
(`POST /api/v1/oauth/authorize/cancel`, browser only, no sign-in needed) returns
`access_denied`, and so does a declined consent. The browser API returns these as JSON with
`redirectTo`, the registered callback with the error added. A `GET` with `prompt=none`
redirects there directly.

### Key store

Oathweave holds named Ed25519 signing keys with versions; the Hive suite controller signs backup
exports with one. Private keys are stored sealed under a key-encryption key that lives in a file
outside the database (`IAM_KEY_STORE_KEK_FILE`) and must stay out of backups. Keys are created,
rotated, disabled and used to sign with the `keys` commands on the server; the API only lists
them and their public keys (`GET /api/v1/keys`, `GET /api/v1/keys/{name}`, permission
`iam:keys:read`). The design, the commands, the signed message format and what to do on upgrade,
rotation and restore are in [docs/KEY_STORE.md](../../docs/KEY_STORE.md).

### Session revocation feed

`GET /api/v1/hive/events?after=<cursor>&limit=<n>` serves every session that ended as a
HiveEvent v1 page (`{ data, nextCursor }`, oldest first, `nextCursor` null on the last page), so a
service that caches session checks can drop them at once instead of when the cache entry
expires. It needs a token with `iam:tokens:introspect` (the `SERVICE` role, or a machine client
policy that grants it) or `iam:sessions:revoke`. Events are kept for seven days.

| `type` | When | `sourceRef` |
| --- | --- | --- |
| `session.revoked` | One session ended: sign-out (API, browser or RP-initiated logout), a user ending one of their sessions, an administrator's revocation, refresh-token or authorization-code reuse (`warning`), token revocation, a password change, reset or rotation, a deactivated or deleted user | `session:<sid>` |
| `user.sessions_revoked` | Every session of a user ended: password reset or administrator rotation, revoke-all, deactivation, deletion. Follows the `session.revoked` events of those sessions | `user:<sub>` |

`<sid>` is the value of the `sid` claim of ID tokens and the `sessionId` claim of access tokens;
`subject.actorId` is the user's `sub`. Events carry identifiers only, never a token, password
or address. The cursor is opaque; after restoring an older database backup, start followers from
no cursor. `followOathweaveRevocations()` in `@hivemagnus/hive-common/oathweave` (the release
after 0.7.0) follows this feed and calls the verifier's `invalidateSession()` and `invalidateSubject()`.

## Development

From a clone of the repository:

```bash
npm ci
bash scripts/generate-keys.sh
cd apps/iam-core
cp .env.example .env        # then replace every change_me value
npm run db:migrate
npm run db:seed
npm run dev
```

```bash
npm run typecheck
npm test
npm run build      # also compiles the CLI (dist/cli.js) and the seed (dist/prisma)
npm run db:generate  # after changing prisma/schema.prisma
```

## Production deploy (repository maintainers)

The repository's own systemd deploy does not use the CLI. From the workspace
root:

```bash
bash scripts/deploy-iam-core.sh
```

It installs to `/opt/hive-iam`, runs `node dist/index.js` under the `hive-iam`
unit with an explicit `.env`, migrates with `prisma migrate deploy` and seeds
through `scripts/run-db-release-gate.sh`. `npm run deploy:iam-core` is a shortcut for
the deploy script. IAM deploys preserve existing secrets and bootstrap
`SEED_HIVE_ROUTER_CLIENT_SECRET` only on first install. An existing host with no
recoverable Router secret fails deployment instead of silently replacing the
credential hash.

The seed itself never invents a confidential-client credential and never
rotates an existing Argon2 hash; first-install values come from the deploy
script (or, for the container image and CLI, from the first-start bootstrap
described above). Rotate an existing client only with authenticated
`POST /api/v1/clients/:id/rotate-secret`; this produces a
`client.secret_rotated` audit event and requires a replacement secret of at
least 32 characters.

## Managed upgrades

A Hive suite installation upgrades Oathweave with the suite controller (`./hive.sh upgrade`; see
the [Hive README](https://github.com/HiveMagnus/Hive#upgrading)). The rest of this section is for
installations enrolled with the retired npm `hive` launcher: use `hive upgrade --dry-run`, then
`hive upgrade` for the enrolled release bundle. This server's
`upgrade` and `rollback` commands delegate to the same owner-run launcher. `migrate --plan --json`
is read-only; migration requires a verified backup. Set `HIVE_AUTO_MIGRATE=true` explicitly for
startup migrations outside a managed install. Slow or one-way automatic migrations are refused.
`check --json` reports configuration without initializing state. No upgrade rotates signing keys
or reseeds existing accounts. See [UPGRADING.md](https://github.com/HiveMagnus/Hive/blob/v1.2.2/UPGRADING.md)
for adoption, compatibility, recovery, update notices and container controls.

**Native discovery in a suite install.** The suite controller sets a non-URL `JWT_ISSUER`
(`oathweave-<installation>`) and, so far, no `IAM_PUBLIC_URL`, so
`/api/v1/oauth/.well-known/openid-configuration` and the issuer `.well-known` paths answer 503
`DISCOVERY_UNCONFIGURED`. No suite product reads native discovery: they are configured with
`OATHWEAVE_JWKS_URL` and `OATHWEAVE_USERINFO_URL`, HiveXUI reads `/oauth/jwks` directly, and
`/oauth/jwks`, sign-in, UserInfo and every grant work without `IAM_PUBLIC_URL`. To publish native
discovery for native clients, the controller should set `IAM_PUBLIC_URL` to the Oathweave
endpoint the suite products reach, `https://oathweave:4200` by default (the endpoint it already
uses for `OATHWEAVE_JWKS_URL`, without `/api/v1/oauth/jwks`). Do not use the ingress origin: the
ingress serves `/api/v1` at `/api/oathweave`, and `IAM_PUBLIC_URL` always names the URL `/api/v1`
hangs off. Oathweave refuses to start when `IAM_PUBLIC_URL` is not an HTTPS URL.

## License

Apache-2.0. See [LICENSE](LICENSE).
