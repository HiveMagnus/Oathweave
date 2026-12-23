# Changelog

## [Unreleased]

## [2.15.1] - 2026-12-23

### Security

- Update Hono to 4.13.28 so HEAD requests to the audit stream release the heartbeat
  and stop database polling (GHSA-mw99-gmf7-9h45).

## [2.15.0] - 2026-12-22

### Added

- Linked HiveMem browser tokens now pass through specifically assigned review,
  inference and engineering permissions. Wildcard roles retain their previous
  linked ceiling and grant none of these explicit scopes.

### Changed

- The server bundles only product migration helpers and the legacy upgrade client. Existing
  managed installations still delegate upgrade and rollback to their pinned launcher. The local
  helpers share HiveCommon's lock, backup gate and storage marker behavior.

### Fixed

- Health now reports the installed Oathweave release. The migration history belongs to
  this product and preserves the released migration IDs, order and checksums.
- Update the Prisma MySQL driver and the audit queue dependencies while
  preserving queued jobs and the existing SQLite migration history.

## [2.14.0] - 2026-12-17

### Changed

- **Single-installation (non-linked) enrollment no longer returns `iamApiKey`.** Enrollment and
  rotation return only `routerApiKey` (Emberpath) and `memoryToken` (HiveMem) in `secrets`, and no
  longer create an IAM service account. Nothing ever accepted that IAM key, so no working
  integration loses access. Linked Hive 4 enrollments already returned only these two credentials
  and are unchanged. Role IDs in the request are still checked against the operator's own grants,
  but nothing is assigned. Service accounts from earlier enrollments are left as they are, and
  Disable still deactivates them. Clients that read `iamApiKey` from `secrets` must stop doing so.
  See [identity enrollment](docs/IDENTITY_ENROLLMENT.md).
- **The audit live tail (`GET /api/v1/audit/stream`) starts at the current end of the log**, or
  after the event named in `Last-Event-ID`, instead of replaying the whole log. Read earlier events
  from `GET /api/v1/audit`. The tail no longer skips rows that share a timestamp, and it stops
  reading the database when the client disconnects.
- **Trusted devices are records only.** A trusted device is a record for the user and
  administrators; it does not change sign-in or MFA. The unused trust check is removed, and the
  docs no longer list device trust as a sign-in feature.
- The SQLite storage boundary and the response security headers now come from
  `@hivemagnus/hive-common`, pinned exactly at 0.14.0. The embedded SQLite minimum and the eight
  security headers and their values are unchanged.
- Cleanup: IAM events are published over one Redis connection (a failed connection is no longer
  replaced by two new clients on every later publish), health answers read the release fields of
  `package.json` once, and audit statistics use two grouped queries instead of five. The unused
  `ky` dependency and no-op audit settings in the example environment file are removed.

### Fixed

- **The WebAuthn related-origins document and native OpenID discovery are sent with their
  five-minute public caching** (`public, max-age=300`) on success. The security headers used to
  replace it with `no-store`. Their errors and every other answer still send
  `Cache-Control: no-store`.
- The JWKS and `/auth/public-key` answers now set the `no-store` they were already sent with,
  instead of a `max-age=3600` that was always overwritten: a shared cache must never hide a
  rotated signing key.
- Patch Vite in the standalone SDK's development-only lock. The image is not affected.

## [2.13.1] - 2026-12-16

- Refresh the Node HTTP adapter to 2.1.13 and pin the queue dependency on semver 7.8.6. Refresh the development-only Vite lock.
- Remove the development-only Prisma CLI and schema engines from production images. The image build now checks offline database initialization and generated-client queries.

## [2.13.0] - 2026-12-12

- Retire the built-in gateway proxy and operator header. Migrations disable the old client. Move administration to Oathweave before upgrading, remove old seed settings and retain a verified pre-upgrade backup. Suite installations that use this proxy must stay on their pinned versions.

## [2.12.0] - 2026-12-11

- Support a separate HTTPS authorization portal with host-bound browser sessions, related-origin passkeys, and an operator-reviewed exact callback for an existing linked Agent.

## [2.11.0] - 2026-12-10

**Upgrade notes.** Two database migrations, applied on start under `HIVE_AUTO_MIGRATE=true` or by
`migrate`; a Hive suite upgrade to this release needs `--allow-migrations`:

- `20261210000000_runtime_policies` adds three empty tables (`machine_client_audience_grants`,
  `browser_client_policies`, `token_exchange_policies`) and changes no existing table or row.
  Oathweave 2.10.1 and older refuse to start on a database that has it (unknown migration). Roll
  back by restoring the pre-migration backup.
- `20261210000100_installation_links` adds the linked installations, keys, join tokens, signed
  request nonces and scoped role assignments. Existing clients gain a nullable link owner.
  To roll back after applying either migration, restore the pre-migration backup.

Existing configuration, credentials and sessions continue to work. The Agent server join
endpoints require Ops link configuration before they can enroll a server.

### Added

- **Agent server links.** Ops operators issue single-use join tokens and approve an Agent server
  after comparing the Ed25519 key fingerprint. The linked server signs its later requests to
  read its configuration, obtain its own Registry writer credential, rotate credentials or
  leave. See [Agent server links](docs/INSTALLATION_LINKS.md).
- **Scoped browser and enrollment access.** New links require per-installation role assignments.
  The public Agents UI client rotates a session-bound refresh token to request one local product
  audience at a time. Linked enrollment issues product-only delegations for the same server.

- **Run-time policies.** Machine-client, browser-client and token-exchange policies can now also
  be stored in the database, on top of `IAM_MACHINE_CLIENT_POLICIES`, `IAM_BROWSER_CLIENT_POLICIES`
  and `IAM_TOKEN_EXCHANGE_POLICIES`, and take effect without a restart. The environment settings
  win wherever both name the same thing. Link approval provisions installation-owned policies. See
  [Run-time policies](docs/APP_ARCHITECTURE_IAM.md#run-time-policies).
- **`audience` on the client-credentials grant.** A machine client that has been granted further
  audiences names one in the `audience` form field and receives a token for it, with that grant's
  permissions and lifetime. Without the field the token is the same as before.

### Changed

- A client-credentials request that sends an `audience` the client was not granted is now refused
  with `400 invalid_target`. Before, the field was ignored and the token carried the client's
  configured audience. Sending the client's own configured audience, or no audience, is unchanged.
  A client that has no audience to choose from (no configured audience and no stored grant, such
  as the built-in `hive-router` client or a client without a policy) still has the field ignored.

- Rebuilds the suite container images with Node.js 26.15.0.

## [2.10.1] - 2026-12-04

Upgrade to image `ghcr.io/cheftaco/oathweave:2.10.1`. No database migration. Upgrade every resource server that accepts this issuer's access tokens before making this issuer live.

### Fixed

- Access tokens with large role or permission lists use signed, compressed claims to stay within the
  bearer transport budget. The issuer refuses tokens that still do not fit. Deploy consumers with
  compressed-claim support before upgrading the issuer. Smaller tokens retain their existing claims.

## [2.10.0] - 2026-12-03

**Upgrade notes.** Replace the image with `ghcr.io/cheftaco/oathweave:2.10.0`. One database
migration, applied on start under `HIVE_AUTO_MIGRATE=true` or by `migrate`; a Hive suite upgrade
to this release needs `--allow-migrations`:

- `20261203000000_key_store` adds the `signing_keys` and `signing_key_versions` tables of the
  [key store](docs/KEY_STORE.md) and gives the built-in `SUPER_ADMIN`, `IAM_ADMIN` and `OPERATOR`
  roles `iam:keys:read`. Oathweave 2.9.3 and older refuse to start on a database that has it
  (unknown migration), so roll back only by restoring the pre-migration backup.

Apart from that migration, nothing this release stores stops 2.9.3 from starting. One
exception concerns only installations that ran a build of this release from before it was
published: such a build stored the token-exchange grant on a managed machine client that had an
`IAM_TOKEN_EXCHANGE_POLICIES` entry. Starting this release once puts the record back and says so
(`token exchange grant removed from the stored record`).

What changes for operators:

- **Key store.** New and unused until a key is created. Signing needs a key-encryption key in an
  owner-only file named by the new optional setting `IAM_KEY_STORE_KEK_FILE` (64 hexadecimal
  characters, `openssl rand -hex 32`), or passed on standard input to one `keys` command. Keep
  that file out of every backup that holds the database. Under the Hive suite the controller
  creates and keeps it.

- **Sign-in limits.** Failed sign-ins no longer lock an account (see Security). An account
  locked by failed sign-ins under an older release stays locked until that lock runs out (15
  minutes by default, one day at most) or an administrator unlocks it. The stored password
  policy's `lockoutAttempts` and `lockoutDurationMin` keep their meaning per client address,
  and `RATE_LIMIT_MAX_ATTEMPTS` now counts failed sign-ins only. A consumer of the
  `auth.lockout` event receives it when one address becomes refused for an account
  (`ipAddress` names it), not when the account is locked.
- **Audit history.** Audit rows older than `AUDIT_MAX_AGE_DAYS` (default 365) are now deleted
  from the database, as the audit files already are, a bounded number per hour. Set a larger
  value before upgrading to keep more history in the database. Anonymous reads no longer add
  `api.request` audit rows.
- **Reverse proxies that send `X-Real-IP` but no `X-Forwarded-For`.** Have the proxy send
  `X-Forwarded-For`, or set `TRUST_X_REAL_IP=true`, before upgrading; otherwise every client
  is seen as the proxy (one shared rate-limit budget, and per-account or per-client address
  allowlists stop matching). The suite ingress sends `X-Forwarded-For` and is not affected.
- **API browser.** The Swagger UI page at `/api/docs` answers 404 when `NODE_ENV=production`;
  set `IAM_API_DOCS_UI=true` to keep it. `/api/docs/openapi.json` is unchanged.
- **System logins.** Turning sudo on for a system login needs `iam:system:sudo`, and a login
  cannot be mapped to `root` or another reserved Linux account. Existing logins are unchanged.
- **Clients.** Managing a token-exchange client needs `SUPER_ADMIN`. Running the seed again no
  longer re-enables a built-in client that was turned off.
- **Model gateway console (Emberpath `/api/iam/*` and actor onboarding).** The `x-hive-operator`
  header no longer decides who acts (see Security). Upgrade Oathweave first, then Emberpath, or
  both together as the suite does. Nothing has to be configured: the token-exchange policy for
  the built-in `hive-router` client is built in.
  - *Emberpath in `iam-oidc` mode.* Emberpath releases after 2.13.2 exchange the operator's
    token and work as before. An older Emberpath keeps running until it is upgraded, with the
    permissions that both the `hive-router` client and the operator it names hold: nobody's
    reach grows, and its operators can no longer grant or change anything that needs
    `SUPER_ADMIN` or a permission the client does not hold. A newer Emberpath in
    front of an older Oathweave refuses identity administration (the exchange is refused)
    until Oathweave is upgraded.
  - *Emberpath in `os` mode.* Console operators act with the `hive-router` client's own
    permissions and are no longer treated as `SUPER_ADMIN`. They can still read everything,
    and create or change users, service accounts, groups and roles whose permissions the
    client holds (the seeded `IAM_ADMIN`, `OPERATOR`, `VIEWER` and `SERVICE` roles). They can
    no longer grant `SUPER_ADMIN`, `DEPLOY_AGENT` or any role with a permission outside the
    client policy (other products' permissions, `iam:system:sudo`, `iam:system:deploy`),
    change, lock, unlock, reset, delete or sign out an account that holds one, or create,
    change, re-key or delete a sign-in or token-exchange client. Do those as a `SUPER_ADMIN`
    signed in to Oathweave (HiveXUI, or the API).
  - *One release of compatibility.* `IAM_LEGACY_ROUTER_OPERATOR_HEADER=true` restores the old
    rule and logs a warning at start. It is deprecated and will be removed in the next minor
    release; with it the `hive-router` client secret is again worth a `SUPER_ADMIN`.
- **Token exchange to this API.** A token-exchange token with `audience=oathweave` now reaches
  the administration routes only (see Security). A service of your own that used such a token
  on `/auth/*` self-service routes, on passkey or device routes, or to enroll identities must
  use the person's own token there.
- **Discovery.** `grant_types_supported` always lists the token-exchange grant.
- **Managed machine clients and token exchange.** A client listed in
  `IAM_MACHINE_CLIENT_SECRETS` that has an entry under its ID in `IAM_TOKEN_EXCHANGE_POLICIES`
  may exchange tokens from the next start (see Added). An installation that names such a
  client in both settings today could not use the exchange and now can after the restart;
  nothing has to be done by hand, and nothing is added to the client's stored record.
- **New optional settings:** `ARGON2_MAX_CONCURRENCY` (4), `ARGON2_MAX_QUEUE` (64),
  `TRUST_X_REAL_IP` (`false`), `IAM_API_DOCS_UI` (unset), `IAM_KEY_STORE_KEK_FILE` (unset),
  `IAM_LEGACY_ROUTER_OPERATOR_HEADER` (`false`, deprecated). No existing setting is renamed.

### Added

- **Key store.** Oathweave now holds named Ed25519 signing keys with versions, so an installation
  can sign things with a key it alone holds; the Hive suite controller signs backup exports with
  one. `keys create`, `rotate`, `list`, `sign` and `disable` are commands on the server (one JSON
  line each). A private key is generated in Oathweave, stored only sealed (AES-256-GCM) under a
  key-encryption key that stays outside the database, and never returned; rotating or disabling
  erases the private keys it retires, and every version's public key stays listed for
  verification. `keys sign` signs a framed message that names the key, a context and a SHA-256
  digest, which OpenSSL verifies without Oathweave running. `--rotate-if-sealed` rotates, visibly,
  when the stored key was sealed under another key-encryption key, as after a restore onto a new
  host. Each create, rotate, sign and disable records an audit event (`key.created`,
  `key.rotated`, `key.signed`, `key.disabled`) or does not happen. See
  [docs/KEY_STORE.md](docs/KEY_STORE.md).
- **`GET /api/v1/keys` and `GET /api/v1/keys/{name}`** list keys with every version's public key
  (JWK and PEM) and fingerprint, for callers with the new permission `iam:keys:read`. The API is
  read-only: no route creates, rotates, disables or signs. The browser contracts gain
  `IamSigningKey`, `IamSigningKeyVersion`, `IamSigningKeysResponse` and `IamSigningKeyResponse`.
- **A managed machine client can use token exchange.** A client the installation manages
  through `IAM_MACHINE_CLIENT_SECRETS` could not exchange a person's token (RFC 8693): the
  exchange needs the token-exchange grant on the stored client, and a managed client with any
  grant besides `client_credentials` stops the start. The exchange now accepts a managed client
  that has an entry under its ID in `IAM_TOKEN_EXCHANGE_POLICIES` without that grant, as it
  does the built-in `hive-router` client: the two settings, both the operator's own, are the
  authorization. Nothing is stored for it. The client's record stays a
  `client_credentials`-only client (that is what `GET /clients` shows), so an older release
  starts on the same database, and removing the policy entry or the client from
  `IAM_MACHINE_CLIENT_SECRETS` stops the exchange at the next start with nothing left behind.
  Everything else is as before: the policy is the ceiling of what such a client may mint, a
  deactivated client exchanges nothing, a managed client has no redirect URIs and no other
  grant (a record with either stops the start), a managed client without a policy entry
  exchanges nothing, and a client registered by hand exchanges only with the grant on its own
  record. Changing such a client through the API needs `SUPER_ADMIN`, as for every client a
  token-exchange policy names.

### Changed

- `@hivemagnus/hive-common` is now `^0.12.1` (from `^0.11.1`). Oathweave uses its `/contracts`,
  `/events`, `/rate-limit` and `/secrets` modules, which are the same code in both versions, so
  nothing changes at runtime. HiveCommon 0.12.1 bounds how much its token verifier reads from a
  JWKS endpoint; Oathweave issues tokens and verifies them with its own key, and does not use
  that verifier.

### Security

- **The `hive-router` client secret is no longer worth a `SUPER_ADMIN`.** A request made with
  the built-in `hive-router` client's token took its authority from the `x-hive-operator`
  header, which the token's holder writes: unless the header said the operator was an
  Oathweave user, the request was unrestricted, and if it did, the request acted as whichever
  user the header named. Whoever held that client secret could therefore create a
  `SUPER_ADMIN`, or act as one. The header now grants nothing. A request with the client's own
  token has at most the client policy's permissions and is never unrestricted, and the header
  is recorded in the audit trail as the gateway's claim (`detail.operator`, with
  `claimedBy: "hive-router"`); a write without it is still refused. A header that names an
  Oathweave user, as older gateways send for such operators, can only narrow the request to
  what that user also holds; it never makes the request act as that user.
- **Console operators who are Oathweave users act through token exchange.** The model gateway
  trades the token of the person signed in to its console for a five-minute token for this API
  (`audience=oathweave`, RFC 8693) and calls with that. The request is authorized as that
  person, with the grants they hold when it arrives, and audit events name the person as the
  actor with `clientId: "hive-router"` and `detail.act`. The policy is built in for the
  `hive-router` client (its client policy's permissions, cut to the ones the person holds; a
  `SUPER_ADMIN` is delegated all of them) and accepts the access or refresh token issued to
  that client. A `hive-router` entry in `IAM_TOKEN_EXCHANGE_POLICIES` replaces it, and a
  client that was turned off exchanges nothing. Changing the password policy through the
  console needs a console sign-in from the last 15 minutes, which the server now reads from
  the person's session instead of from the header.
- **A delegated token reaches the administration routes only.** A token-exchange token with
  `audience=oathweave` was accepted on every route, so the service it was delegated to could
  also act as the person on their own account: change the password, add a passkey, read or end
  their other sessions, or authorize another client in their name. Such a token now reaches
  only the routes that ask for a permission it must carry (users, roles, groups, service
  accounts, system logins, clients, sessions, audit, password policy, the revocation feed),
  plus `GET /auth/me`, UserInfo and `POST /auth/logout`; elsewhere it gets
  `401 INVALID_AUDIENCE`. Of identity enrollment it reads the inventory only (`GET /enrollments`
  and `GET /enrollments/installations`): enrolling mints further delegations, which do not
  chain, and receipts hold new credentials. No suite product uses such a token today.
- **Audit events name who a request acts through.** Every audit event written for a request
  made with a delegated (token-exchange) token carries the client it was issued to and the
  actor chain (`detail.act`), including `api.request`.
- **Failed sign-ins can no longer lock somebody else out.** Five wrong passwords from anywhere
  used to lock the account for every sign-in method, the passkey and the second factor
  included, so anyone who knew a username could keep its owner out; the failure count also
  survived the lock, so one more wrong password locked it again. Failures are now counted per
  account and client address: after `lockoutAttempts` failures, that address is refused for
  that account for `lockoutDurationMin` minutes and nobody else is. Failures from other
  addresses only delay the account's next password sign-ins, by at most 3 seconds. A correct
  sign-in forgets its own address's failures, every count ends with its window, and
  `POST /users/:id/unlock` and a completed password reset clear the account's counts. Failed
  sign-ins no longer write `lockedUntil`; only `POST /users/:id/lock` does, and that lock
  still refuses every sign-in. `failedAttempts` on a user is now informational (failed
  attempts since the last sign-in).
- **Anonymous requests can no longer fill the audit table.** Every `/api/v1` request wrote an
  `api.request` row into the identity database, whoever sent it, and the table was never
  pruned, so a request loop could fill the disk that also holds users and sessions. Reads by a
  caller nobody identified no longer add a row; other anonymous requests add at most 20 rows a
  minute per client address (an IPv6 /64) and 300 a minute in total. Requests of a signed-in
  user or an authenticated client, and the events sign-in, token and recovery routes record
  themselves, are recorded as before, and every request stays in the access log.
- **The audit table has a retention.** Rows older than `AUDIT_MAX_AGE_DAYS` are deleted hourly
  in batches (at most 100 000 rows per run), the same age at which the daily audit files are
  removed. A value below 1 prunes nothing from the table.
- **The workspace SDK verifier accepts access tokens only.** `IamVerifier.verify()`
  (`packages/iam-sdk`, not published) accepted any JWT signed with the server's key, so a
  sign-in challenge issued before the second factor, the browser session cookie, an
  authorization ticket or an ID token passed as an access token. It now pins RS256, refuses a
  token that states a `purpose`, and requires `sub`, a known `actorType` and the `roles` and
  `permissions` arrays every access token carries (a token without them used to be read as
  having none).
- **Access-token verification names its algorithm and refuses purpose tokens.** The server
  verifies access tokens with RS256 only, and a token that states a `purpose` (the sign-in
  challenge, the authorization ticket, the browser session cookie) is never accepted as an
  access token, whatever else it carries. Tokens the server issues are unaffected.
- **Token-exchange clients are reserved for `SUPER_ADMIN`.** Somebody with
  `iam:clients:write` could create a client with the token-exchange grant, or rotate the secret
  of one named in `IAM_TOKEN_EXCHANGE_POLICIES`, and so mint tokens that act for other people.
  Creating, changing, re-keying or deleting a client that has the token-exchange grant, or that
  the policies name as an exchanging client or as an actor, now needs `SUPER_ADMIN`, like
  sign-in clients. Other callers get `403 PRIVILEGE_ESCALATION`.
- **Turning sudo on for a system login needs `iam:system:sudo`.** `POST /system-users` and
  `PATCH /system-users/:id` let anyone with `iam:users:write` set `sudoEnabled`, so the
  permission that stands for sudo on hosts was never asked for. Turning it on now needs
  `iam:system:sudo` (or `SUPER_ADMIN`); other callers get `403 PRIVILEGE_ESCALATION`. Logins
  that already have sudo keep it, and turning it off needs nothing extra.
- **A system login cannot be mapped to a reserved Linux account.** `POST /system-users` refuses
  `root` and the accounts a distribution or its services own (`daemon`, `www-data`, `sshd`,
  `systemd-*` and the like) with 400. Existing mappings are not changed.
- **Running the seed again no longer turns a disabled client back on.** The seed set
  `active: true` on the built-in `hive-router`, `security-exporter` and `example-portal`
  clients every time it ran, undoing an administrator's `PATCH /clients/:id {"active": false}`.
  It now sets `active` only when it creates a client. To turn one back on, use
  `PATCH /clients/:id {"active": true}`.
- **The API browser page is off in production.** `/api/docs` served a page on the identity
  origin that loads `swagger-ui-dist` from a public CDN with no version pin and no content
  security policy. In production the page now answers 404 unless `IAM_API_DOCS_UI=true`; when
  it is served, the CDN bundle is pinned to one version and a content security policy limits
  the page to that CDN and this server. `/api/docs/openapi.json` is always served.
- **Changing the password and step-up count wrong passwords.** `POST /auth/password` checked
  the current password with no limit, and `POST /auth/step-up` only had its per-address request
  limit, so a stolen session could be used to guess the account's password. Wrong passwords,
  codes and passkeys on both routes are now counted like failed sign-ins (per account and
  client address, by the stored lockout policy); an address that failed too often gets
  `429 RATE_LIMITED` there. `POST /auth/password` also allows five wrong current passwords per
  address in five minutes, and records `auth.password_change.failed`.
- **Authorization codes are stored as digests.** The `authorization_codes` table held each
  code as issued, so a copy of the table (a backup, a read-only query) held codes that could
  be exchanged for ten minutes. It now holds `sha256:<digest>`; a presented value of that form
  is never accepted. No migration: codes issued just before the upgrade stay exchangeable until
  they expire.
- **`X-Real-IP` is no longer read by default.** A trusted proxy that sent no `X-Forwarded-For`
  had its `X-Real-IP` believed, but most proxies pass a caller's own `X-Real-IP` through unless
  told to overwrite it, which let a caller behind such a proxy choose the address rate limits,
  allowlists and the audit trail use. The header is now read only with `TRUST_X_REAL_IP=true`
  (new, default `false`). The server warns once when a trusted proxy sends only `X-Real-IP`
  while that is off, and once when a request from a private address carries a forwarding
  header while `TRUSTED_PROXY_IPS` is empty.
- **Asking for password recovery again no longer voids the token already sent.** Each
  `POST /auth/forgot-password` marked the account's earlier tokens used, so anyone who knew an
  address could keep its owner's recovery mail from working. Pending tokens now stay valid
  until used or expired; an account has at most three pending, and a further request issues
  nothing and answers the same. A completed reset ends the account's other pending tokens.
- **`POST /auth/forgot-password` takes as long for an unknown address.** Issuing and delivering
  a token made the answer for a registered address measurably slower. Every answer now takes
  at least 400 ms.
- **The per-address sign-in limit counts failures only.** The limiters on `POST /auth/login`,
  `POST /auth/mfa/challenge` and the two passkey sign-in routes counted every request, so
  somebody signing in correctly several times in a window was refused. A request is still
  counted when it arrives and is taken back when the sign-in succeeds; refused and failed
  requests stay counted. `RATE_LIMIT_MAX_ATTEMPTS` and `RATE_LIMIT_WINDOW_MS` are unchanged.

- **Rate limits group IPv6 clients by /64.** The request limiters and the failed
  client-authentication counters keyed on the full address, so one IPv6 host (which usually
  holds a whole /64) got a fresh budget for every address it used. Both now key IPv6 clients on
  their /64 network; IPv4 clients are keyed as before. Existing Redis counters under the old
  per-address keys simply run out.
- **A ceiling on concurrent argon2 work.** Password, client-secret, API-key and recovery-code
  checks (about 64 MiB each) now run at most `ARGON2_MAX_CONCURRENCY` at a time (default 4);
  up to `ARGON2_MAX_QUEUE` more (default 64) wait in order and further requests are answered
  `503 SERVER_BUSY` instead of queueing without limit. Both settings are new and optional.

### Fixed

- `PATCH /system-users/:id` with `authorizedHosts` answered 500: the list was not stored in the
  form the column holds. It is saved now.

## [2.9.3] - 2026-12-03

**Upgrade notes.** No database migration and no settings change. Replace the image with
`ghcr.io/cheftaco/oathweave:2.9.3`; rolling back to 2.9.2 is safe (same schema). Replies of
`GET /users/:id`, `POST /users` and `PATCH /users/:id` no longer contain `mfaSecret`,
`mfaBackupCodes`, `allowedIps` or `lastLoginIp`; a client that read those fields must stop.

### Security

- User replies carry an explicit set of columns. `GET /users/:id`, `POST /users` and
  `PATCH /users/:id` returned the stored row with only the password hash removed, so a caller
  with `iam:users:read` received the account's TOTP secret (`mfaSecret`), its backup-code
  hashes, its sign-in address allowlist and its last sign-in address. Those five columns are no
  longer returned to anyone. After upgrading, have accounts that use an authenticator app set
  it up again (turn two-step sign-in off and on), because a secret read before the upgrade
  still works.

## [2.9.2] - 2026-12-02

**Upgrade notes.** No database migration and no settings change. Replace the image with
`ghcr.io/cheftaco/oathweave:2.9.2`; rolling back to 2.9.1 is safe (same schema).

### Security

- Security: OpenSSL 4.0.4 in the image (CVE-2026-107494, CVE-2026-124709). No behaviour change.
  The image now builds on the `hive-node-runtime` 26.13.1-2 base image, which requires
  `openssl-4.0`, `openssl-4.0-libssl` and `openssl-4.0-libcrypto` 4.0.4-r0 or later.

## [2.9.1] - 2026-12-01

**Upgrade notes.** No database migration and no settings change. Replace the image with
`ghcr.io/cheftaco/oathweave:2.9.1`; rolling back to 2.9.0 is safe (same schema).

### Security

- **The container image and the package lock now carry `cross-spawn` 7.1.2
  (GHSA-ghv9-86vm-4v8m, CVE-2026-137199).** `cross-spawn` 7.0.6 could pass unescaped arguments
  to a shell when spawning batch files, a command injection that affects Windows only. The image
  runs on Linux and was not exploitable, but it shipped the locked 7.0.6 in `/app/node_modules`,
  which scanners report as critical. Both package locks now resolve 7.1.2, which fixes it; no
  code changed.

## [2.9.0] - 2026-11-29

**Upgrade notes.** Replace the image with `ghcr.io/cheftaco/oathweave:2.9.0`. No database
migration: a Hive suite upgrade needs no `--allow-migrations` for this release, and rolling back
to 2.8.0 is safe (same schema). Two behaviour changes to check before upgrading:

- **Rejected token-exchange subject tokens now answer `invalid_request`.** A `subject_token`
  that is invalid, expired, revoked, not a person's, already delegated or not issued to the
  client used to answer `400 invalid_grant`; it now answers `400 invalid_request` (RFC 8693
  §2.2.2), and the description names the token. A client that matches on `invalid_grant` for
  these refusals must match `invalid_request` instead. No suite product calls token exchange
  today (see Changed).
- **A policy keyed `oathweave-enrollment` in `IAM_TOKEN_EXCHANGE_POLICIES` is refused at
  startup.** That name is reserved for identity enrollment, and such a policy could never mint a
  token its own verifier accepted. Rename or remove it before replacing the image, or the server
  stops at startup. Every other policy keeps its meaning: an existing policy accepts
  access-token subjects only and names no actors, as before.

### Added

- **Token exchange: actor tokens (RFC 8693 §4.1).** A client may send `actor_token` (a machine
  client's client_credentials token, addressed to the caller) with `actor_token_type`
  `urn:ietf:params:oauth:token-type:access_token`. When the audience's policy lists that client in
  the new `actors` setting, the token names it as the current actor and the caller as the prior
  one: `act: {"sub": "<actor>", "act": {"sub": "<caller>"}}`. People, delegated tokens, inactive
  clients and unlisted actors are refused; the token never outlives the actor token.
- **Token exchange: refresh-token subjects.** A policy that lists `refresh_token` in the new
  `subjectTokenTypes` (default `["access_token"]`) may exchange a live refresh token issued to the
  client itself. The refresh token is not rotated; a rotated or revoked one, another client's, and
  one whose session ended are refused.
- **Token exchange: refused types say why.** `id_token` subject tokens are refused: an ID token
  proves a sign-in to its client, travels in browser URLs and logs, and carries none of the
  person's authority. `jwt`, `saml1` and `saml2` are refused as well, each with its reason.
- **Every exchange is audited.** Refusals for an authenticated client are now recorded as
  `oauth.token_exchange_refused` (error, reason, audience and subject token type, never a
  token); `oauth.token_exchange_delegated` now also records the subject token type, `act` and
  lifetime.
- Introspection returns `act` for delegated tokens.

### Changed

- **Token exchange refusals of a presented token are `invalid_request`** (RFC 8693 §2.2.2). A
  `subject_token` that is invalid, expired, revoked, not a person's, already delegated or not
  issued to the client answered `400 invalid_grant`; it now answers `400 invalid_request`, as
  every `actor_token` refusal does, and the description names the token (including which one
  expired). The other errors (`invalid_client`, `unauthorized_client`, `invalid_target`,
  `invalid_scope`) are unchanged. No suite product calls token exchange today.
- **Identity enrollment delegations use the token-exchange engine.** The `oathweave-enrollment`
  tokens are minted by the same code as RFC 8693 exchanges, with a built-in policy that keeps
  their behaviour: `clientId` `oathweave-enrollment`, `delegationVersion` 1, exact audience,
  60 seconds, exactly the requested permissions (a `*` grant does not count; `hivemem:admin:all`
  covers explicit HiveMem permissions), `auth_time`, no `scope`, `email` or `username`. They now
  also carry `act: {"sub": "oathweave-enrollment"}` and are audited as
  `oauth.token_exchange_delegated`. An operator whose token is itself delegated (has `act`) can
  no longer enroll: delegated tokens never delegate again.
- Access tokens whose `act` claim is not one Oathweave issues (an object with a non-empty `sub`,
  optional `client_id`, at most one nested `act`) are refused.
- CI runs on Node 26.13.1, the runtime the image ships, as well as Node 24.22.3.
- CI fails when a document names a version that is no longer current (`npm run check:doc-versions`,
  tests in `npm test`): Oathweave image tags, links into a Hive suite release, and
  "Hive X.Y.Z pins …" claims, which name no version because the signed suite release manifest is
  their only source. `CHANGELOG.md` and the retired 1.x launcher's documents are exempt.

### Fixed

- The pre-push hook also skips commits the push target already has when the remote branch
  exists, so a branch rebased onto, or merged with, a main that holds an already-published
  flagged commit can be pushed. New commits in the push are still checked. Repository tooling
  only; nothing to do when upgrading.
- The private-data check (`scripts/check-private-data.sh`) fails closed. A commit-message input
  large enough to fill a pipe, such as a new branch's whole history at pre-push, passed even when
  it named a private term: `grep -q` exited early and the resulting SIGPIPE read as "no match". An
  unreadable denylist, message file or staged file, or an invalid pattern, now stops the check
  (exit 2) instead of passing.
- The pre-push hook checks outgoing commits only: a new branch is compared with the push target's
  remote-tracking branches, so a commit that removes an already-published term can be pushed
  without bypassing the hooks.
- The private-data check also checks commit-message lines that start with `#` (git keeps them with
  `-m`), lists files NUL-separated so non-ASCII names are checked, validates each `.private-terms`
  line as a pattern of its own, strips carriage returns from it, exits 2 when it is a directory or
  a dangling link, and reports an unreadable file without its name. The pre-push hook counts only
  the push target's tracking branches as published; a push to a URL rather than a configured
  remote checks the whole history.
- `scripts/privacy-fail-closed.test.sh` (run in CI) covers 50 MB messages, 3000-commit pushes and
  a removal-only push with a test-only term. Repository tooling only; nothing to do when upgrading.

## [2.8.0] - 2026-11-28

**Upgrade notes.** Replace the image with `ghcr.io/cheftaco/oathweave:2.8.0`. No database
migration: a Hive suite upgrade needs no `--allow-migrations` for this release, and rolling back
to 2.7.0 is safe (same schema). Before and after upgrading, operators check two settings:

- **`TRUSTED_PROXY_IPS`: entries are now dropped with a warning.** Each entry HiveCommon refuses
  is left out of the trusted list, and the server still starts. After the upgrade, look in the
  startup log for lines `TRUSTED_PROXY_IPS: ignoring "<entry>": <reason>`: each names an entry
  that is no longer trusted. Most are entries that never matched (they now only warn), but a CIDR
  with trailing characters such as `10.0.0.0/8x` was trusted before and is not now, and an
  IPv4-mapped range such as `::ffff:10.0.0.0/8` is ignored; write `10.0.0.0/8`. If a needed proxy
  entry is dropped, requests through it are rate-limited, allowlisted and audited by the proxy's
  own address. Fix or remove every entry named (see Changed).
- **`RATE_LIMIT_WINDOW_MS` and `RATE_LIMIT_MAX_ATTEMPTS` must be whole numbers above zero.**
  Any other value (a decimal such as `5.5`, `0`, a negative number, or text) stops the server at
  startup with a line naming the variable. Check both before replacing the image (the 2.8.0
  image's `check` command reports a bad value). The defaults
  (900000 and 5) and the suite's settings are unaffected.

Rate limits keep their Redis keys, limits and 429 responses. A Redis command that answers with an
error now fails the request with `500 INTERNAL_ERROR` instead of letting it through.

### Changed

- **Client addresses use HiveCommon.** `@hivemagnus/hive-common` is now `^0.11.1`, and the
  trusted-proxy walk behind every rate limit, IP allowlist, session risk check and audit record
  is HiveCommon `resolveClientAddress()` (`/rate-limit`). `TRUSTED_PROXY_IPS` keeps its name and
  format (exact addresses, CIDR ranges, IPv4 wildcards), empty `X-Forwarded-For` entries are still
  skipped and `X-Real-IP` is still read only when a trusted proxy sent no `X-Forwarded-For`.
  Two differences: addresses are normalised (an IPv4-mapped peer such as `::ffff:192.0.2.1` is
  recorded as `192.0.2.1`, IPv6 is lowercase and compressed), and at most 32 entries of a
  forwarded chain are read, so a chain of more than 32 trusted hops ends at the 32nd. Only a
  server listening on an IPv6 socket (`HOST=::`) sees IPv4-mapped peers; there, each user's first
  sign-in after the upgrade may count once as a new address for session risk. The container image
  and the suite listen on `0.0.0.0` and are not affected.
- **The Redis rate limiter is HiveCommon's.** Oathweave's own sliding window is replaced by
  HiveCommon `createRedisSlidingWindowStore()` (`/rate-limit`, 0.11.0) with the same window,
  limits, Redis keys (`<REDIS_PREFIX>:rl:*`, still cleared by `scripts/reset-iam-locks.sh`),
  429 body (`{"error":"RATE_LIMITED",...}`) and whole-window `Retry-After`. Refused attempts still
  count. Two differences:
  - each key's sorted set now keeps at most the newest `max + 1` entries, so a flood of refused
    requests no longer grows Redis memory with every attempt. Which requests are allowed or
    refused is unchanged;
  - a Redis command that answers with an error (or an unreadable reply) now fails the request
    with `500 INTERNAL_ERROR`. Before, such a reply was read as a count of zero and the request
    was let through. A Redis that cannot be reached behaves as before.
- **`TRUSTED_PROXY_IPS` is parsed by HiveCommon `trustedProxies()`**, which now accepts IPv4
  wildcards, so Oathweave's own matcher for it is gone (the client and account IP allowlists keep
  theirs). Exact addresses, CIDR ranges and wildcards such as `10.*.*.*` match as before. Entries
  HiveCommon refuses never stop the server: each is left out with a startup warning
  (`TRUSTED_PROXY_IPS: ignoring "<entry>": <reason>`). Differences:
  - entries that never matched any address (`10.*`, `10.*.*.*` with a `/8` prefix, `010.*.*.*`,
    `10.0.0.0/33`, a host name) are still ignored, now with that warning;
  - a CIDR prefix with trailing characters (`10.0.0.0/8x`, `10.0.0.0/+8`) used to be read as
    its leading digits and trusted; it is now ignored with the warning. Write it as `10.0.0.0/8`;
  - a range written as an IPv4-mapped IPv6 network (`::ffff:10.0.0.0/8`) is ignored with the
    warning; write the IPv4 range (`10.0.0.0/8`). IPv6 ranges, `::/0` included, still match IPv6
    peers only;
  - the HiveCommon presets `loopback`, `private` (RFC 1918 and IPv6 unique-local) and
    `linklocal` are accepted. A list that contained one of these words used to trust nothing
    for it.

## [2.7.0] - 2026-11-26

**Upgrade notes.** Replace the image with `ghcr.io/cheftaco/oathweave:2.7.0`. No database
migration and no new settings: a Hive suite upgrade needs no `--allow-migrations` for this
release, and rolling back to 2.6.0 is safe (same schema). Sign-in and authorization requests
without `prompt` or `max_age` are unchanged.

- **Re-authentication for relying parties.** The authorization endpoint honours `prompt` and
  `max_age`; a required sign-in answers `401 LOGIN_REQUIRED` with a `loginTicket` (see Added).
  HiveXUI 0.14.0 needs this release for its re-authentication and passkey sign-in.
- **Validation order.** `POST /api/v1/oauth/authorize` now validates the client and redirect URI
  before checking the sign-in, so an invalid request without a session answers `400` where it
  answered `401`. Its `401 LOGIN_REQUIRED` body now also carries `message`, `reason` and
  `loginTicket`.
- **Step-up contract.** `StepUpRequest.password` is optional: a user-verified passkey assertion
  alone is accepted while `IAM_PASSWORDLESS_PASSKEYS` is on (the default). Browser clients
  re-vendor `docs/browser-contracts.ts`. An installation that wants passkeys to stay a second
  factor only sets `IAM_PASSWORDLESS_PASSKEYS=false`, which also turns off passwordless sign-in.
- **Smoke test.** `scripts/test-iam-api.sh` takes `HIVE_SESSION_COOKIE_FILE` instead of
  `DEPLOY_USER`/`DEPLOY_PASSWORD` (see Changed).

### Added

- **`prompt` and `max_age` on the authorization endpoint** (GET, and the POST the browser
  sign-in portal uses). `prompt=login` (and `select_account`, and `max_age=0`) needs a sign-in
  completed for the request, so a live SSO session is not enough. `max_age=N` reuses the session
  only if its last authentication is at most N seconds old. `prompt=consent` forces the consent
  step. `prompt=none` returns `login_required` or `consent_required` to the client's callback.
  A needed sign-in answers `LOGIN_REQUIRED` with a `loginTicket` bound to the request. After a
  sign-in by any method (password, TOTP, recovery code, passkey or passwordless passkey), the
  same request with the ticket gets a code whose ID token's `auth_time` is that sign-in.
  Discovery lists `prompt_values_supported`.
- **Cancelled sign-in returns to the client.** `POST /api/v1/oauth/authorize/cancel` (browser,
  no sign-in needed) returns `error=access_denied` with the state and `iss` for the registered
  callback as `redirectTo`. A declined consent's `ACCESS_DENIED` also carries `redirectTo`.
- **Step-up with a passkey alone.** `POST /api/v1/auth/step-up` accepts a user-verified passkey
  assertion without the password (options from `POST /api/v1/auth/step-up/options`), the same
  strength passwordless sign-in accepts, so a passkey-only account can complete a re-authentication
  (`prompt=login`, `max_age`) on its own session: the step-up time becomes the ID token's
  `auth_time`. The ceremony is bound to the session and the passkey must belong to the session's
  user, so it re-authenticates only the person already signed in. The password expiry policy does
  not apply, as no password is used. With `IAM_PASSWORDLESS_PASSKEYS=false` it answers
  `400 PASSWORD_REQUIRED` and the password stays required.
- Browser contracts `BrowserLoginRequiredResponse`, `BrowserAuthorizationErrorResponse` and
  `AuthorizeCancelRequest`. The README documents the re-authentication parameters and the ID
  token claims a relying party checks.

### Changed

- **The HiveXUI proxy smoke test no longer takes a password.** `scripts/test-iam-api.sh` used to
  read `DEPLOY_USER`/`DEPLOY_PASSWORD` and post them to the console's password sign-in, which
  relayed them to Oathweave. It now uses an existing admin session: sign in to HiveXUI in a
  browser, save the session cookie as `name=value` in an owner-only file and pass it as
  `HIVE_SESSION_COOKIE_FILE`.

### Fixed

- A refused step-up passkey assertion (for example one without user verification) answers `401
  INVALID_CREDENTIALS` instead of a server error.
- A native `POST /api/v1/oauth/authorize` with `consent: "deny"` no longer issues a code. It
  answers `403 ACCESS_DENIED` with `redirectTo`, as the browser flow already did.

## [2.6.0] - 2026-11-26

**Upgrade notes.** Replace the image with `ghcr.io/cheftaco/oathweave:2.6.0`. This release
applies a database migration (see **Migrations** below) and cannot be rolled back without the
pre-migration backup.

- **Deactivation ends sign-ins.** Deactivating a user (`PATCH /api/v1/users/:id` with
  `active: false`) now also revokes their sessions and refresh tokens: reactivating the account
  no longer revives sign-ins from before, so the person signs in again.
- **Browser sign-out revokes refresh tokens.** `POST /api/v1/browser/logout` now also revokes the
  session's refresh tokens.
- **New revocation feed.** `GET /api/v1/hive/events` (below) is new and needs no configuration;
  suite products follow it with HiveCommon's `followOathweaveRevocations()` (HiveCommon 0.8.0).
- Passwords, tokens and sign-in are otherwise unchanged; there are no new settings.

**Migrations.** One database migration, applied on start under `HIVE_AUTO_MIGRATE=true` or by
`migrate`; a Hive suite upgrade to this release needs `--allow-migrations`:

- `20261126000400_revocation_events` adds the `revocation_events` table. Oathweave 2.5.0 and
  older refuse to start on a database that has it (unknown migration), so roll back only by
  restoring the pre-migration backup.

### Added

- **Session revocation feed.** `GET /api/v1/hive/events` serves session revocations as
  HiveEvent v1 in cursor pages: `session.revoked` (`sourceRef` `session:<sid>`, the tokens' `sid`
  / `sessionId` claim) for sign-out, a user ending a session, administrator revocation,
  refresh-token and authorization-code reuse, token revocation, and password change, reset and
  rotation; `user.sessions_revoked` (`sourceRef` `user:<sub>`) when every session of a user ends
  (password reset or rotation, revoke-all, deactivation, deletion). `subject.actorId` is the user.
  Events hold identifiers only. Readable with `iam:tokens:introspect` or `iam:sessions:revoke`;
  kept seven days and pruned hourly. Each revocation records its event in the same transaction,
  once however often the session is revoked. Suite products follow it with HiveCommon's
  `followOathweaveRevocations()` (HiveCommon 0.8.0 and later).

### Changed

- Dependabot now opens one grouped weekly pull request (group `hivemagnus`) for `@hivemagnus/*` package updates, so suite package bumps arrive together. Repository configuration only; nothing to do when upgrading.
- **Deactivating a user revokes their sessions.** `PATCH /api/v1/users/:id` with
  `active: false` now revokes every session and refresh token of the user, as deletion,
  password resets and administrator rotation already did.
- **Browser sign-out revokes the session's refresh tokens** as other sign-outs do.
- **Deleting a user revokes their sessions first**, so the revocations are recorded before the
  sessions are removed with the account.

### Security

- The repository privacy checks (`scripts/check-private-data.sh` and `scripts/scan-secrets.sh`) now report a finding as `path:line: rule` and never print the matching text or the line around it, so a failing check cannot copy a private term or a credential into a public CI log. A path that itself contains a private term is shown as `(path redacted)`. Exit codes are unchanged, and `scripts/privacy-output.test.sh` (run in CI) plants fake values and checks they stay out of the output. Repository tooling only; nothing to do when upgrading.

## [2.5.0] - 2026-11-26

**Upgrade notes.** Replace the image with `ghcr.io/cheftaco/oathweave:2.5.0`. This release
applies database migrations (see **Migrations** below) and cannot be rolled back without the
pre-migration backup.

- **Lockout.** Account lockout now follows the stored password policy (`lockoutAttempts`,
  default 5, and `lockoutDurationMin`, default 15) instead of `RATE_LIMIT_MAX_ATTEMPTS` and
  `RATE_LIMIT_WINDOW_MS`, which keep setting the per-address sign-in throttle; an installation
  that changed those variables to tune lockout should set the policy
  (`PATCH /api/v1/password-policy`) instead.
- **Native discovery needs `IAM_PUBLIC_URL`.** It no longer derives URLs from the request: set
  `IAM_PUBLIC_URL` to the server's public HTTPS URL (unless `JWT_ISSUER` already is one), or
  `GET /api/v1/oauth/.well-known/openid-configuration` answers 503. Hive suite installs (non-URL
  `JWT_ISSUER` `oathweave-<installation>`) are affected only in that native discovery answers
  503: nothing in the suite reads it, and `/oauth/jwks`, sign-in, UserInfo and every grant work
  without `IAM_PUBLIC_URL`. The suite controller should set `IAM_PUBLIC_URL` to the Oathweave
  endpoint the suite products use, `https://oathweave:4200` by default (not the ingress origin,
  which serves `/api/v1` at `/api/oathweave`); see the README's "Managed upgrades".
- **Introspection and revocation are scoped to the issuing client.** `POST /tokens/introspect`
  and `POST /tokens/revoke` act only on tokens issued to the calling client unless its machine
  client policy grants `iam:tokens:introspect` or `iam:tokens:revoke`; introspection's `scope`
  member is now the token's OAuth scope rather than its permissions (still in `permissions`).
- **A client's `allowedIps` now also applies at the token endpoint.**
- **`hive-router` writes need an operator.** A write made with the built-in `hive-router`
  client's token must name the console operator in `x-hive-operator` (the model gateway always
  does); without it the token is read-only.
- **id_token and UserInfo claims follow the granted scope.** A relying party that requests only
  `openid` no longer receives `email` or `preferred_username` (HiveXUI requests
  `openid profile`, the model gateway `openid profile email`). Tokens issued without a scope,
  such as native sign-in, keep every claim.
- **Relying-party tokens are audience-bound.** A person's access token issued to a client other
  than a HiveXUI browser-policy client (the authorization code and device grants) now carries an
  `aud`: the audience the client's machine policy names, otherwise the client's id. Oathweave
  accepts it only at `GET /oauth/userinfo` and `POST /auth/logout`; anything else answers 401
  `INVALID_AUDIENCE`. Native sign-in tokens, service tokens and the `hivexui-oathweave` token are
  unchanged. An integration that called the management API with a token from its own
  authorization code or device sign-in must call it with a native sign-in, a
  `hivexui-oathweave` or a service token instead (no suite product does).
- **New settings, all optional.** `IAM_PUBLIC_URL` (above), `IAM_DEVICE_VERIFICATION_URL` (the
  device grant is off until it is set), `IAM_TOKEN_EXCHANGE_POLICIES` (token exchange is off
  without a policy) and `IAM_PASSWORDLESS_PASSKEYS` (on by default; `false` turns passwordless
  passkey sign-in off).

**Migrations.** Four database migrations, applied on start under `HIVE_AUTO_MIGRATE=true` or by
`migrate`; a Hive suite upgrade to this release needs `--allow-migrations`:

- `20261126000000_drop_legacy_encrypted_password` drops the always-NULL
  `users.encryptedPassword` column. This one is one-way: older releases cannot open the
  migrated database, so roll back only by restoring the pre-migration backup.
- `20261126000100_authorization_code_session` adds `authorization_codes.issuedSessionId`.
- `20261126000200_token_scope_and_auth_time` adds `refresh_tokens.scope` and
  `authorization_codes.authTime`.
- `20261126000300_device_authorization` adds the `device_authorizations` table.

### Security

- **A relying party's token no longer manages Oathweave.** Tokens from the authorization code and
  device grants for clients without a browser policy had no audience and carried every
  permission of the person, and the management API accepted them like a native sign-in, so a
  third-party relying party holding an administrator's token could act as that administrator.
  They are now addressed to their client (`aud`) and reach only UserInfo and sign-out here, so
  they also cannot approve other device codes, authorize other clients or change the password.
- **Deleting or changing a group needs standing over its roles.** `DELETE /groups/:id` and
  `PATCH /groups/:id` now apply the privilege guard that already covered group members and
  roles, so a holder of `iam:groups:write` can no longer delete the group that grants
  `SUPER_ADMIN` (taking it from every member) unless they hold what the group grants.
- **System login honours group roles.** `POST /system-users/check` (the PAM agent) read only
  directly assigned roles, so `iam:system:login` granted through a group was denied; it now uses
  the same direct-plus-group grants as sign-in.
- **Refresh retries no longer sign people out.** Reuse detection had no grace, so two refreshes
  racing (two tabs, a retried request after a lost response) revoked the whole session. A refresh
  token sent again within 10 seconds of its rotation is now answered with the pair that rotation
  already issued, provided that successor is still unused and every refresh check still passes
  (`token.refresh_retry` audit event); nothing new is minted, so a copied token used in the window
  gets the same successor as its holder and the next use of the other copy is still detected as a
  replay. After the window, or once the successor was used, reuse revokes the session as before.
  The successor is held in Redis for the window only, sealed with a key derived from the consumed
  token, which is never stored; without Redis the window is off.
- **The `hive-router` client token is read-only without an operator.** A `client_credentials`
  token for `hive-router` can hold IAM user, role, client and policy writes, and with no
  `x-hive-operator` header it was treated as unrestricted. A write (any method but GET, HEAD and
  OPTIONS) with it is now refused with `ROUTER_OPERATOR_REQUIRED` unless the header names an
  operator. SECURITY.md describes what this secret controls.
- **A replayed authorization code revokes what it issued.** The code's exchange now records the
  session its tokens belong to; a second exchange by the same client (with its secret or PKCE
  verifier) revokes that session, so the first exchange's access and refresh tokens stop working
  (RFC 6749 §4.1.2). A replay that fails the client checks revokes nothing.
- **Revocation and introspection are limited to the issuing client (RFC 7009 §2.1, RFC 7662
  §2.2).** Any authenticated client could revoke any user's token, which ended that user's whole
  session, and could read any token's email, roles and permissions. A client now revokes and
  introspects the tokens issued to it; `iam:tokens:revoke` and `iam:tokens:introspect` in its
  permission ceiling (the built-in `hive-router` client holds `iam:tokens:introspect`) reach other
  tokens. Other tokens introspect as `{"active":false}` and refuse revocation with
  `unauthorized_client`. Introspection adds the standard `exp`, `iat`, `iss`, `aud`, `jti` and
  `scope` members and is not cached.
- **Native discovery no longer trusts request headers.** Its endpoint URLs came from
  `X-Forwarded-Host`/`Host` and were cached publicly for a day, so a forged header could poison a
  shared cache. URLs now come from `IAM_PUBLIC_URL` or an HTTPS `JWT_ISSUER`, and the document is
  cached for five minutes.
- **The stored lockout policy is enforced.** `lockoutAttempts` and `lockoutDurationMin` were
  editable and published but ignored. Relaxed mode (`RELAX_AUTH_LIMITS`) still looks past failure
  locks (now up to the policy's 24-hour maximum) and enforces administrator locks.
- **Sign-in timing no longer reveals usernames.** An unknown, locked or disabled account returned
  before any password hashing; each now costs one password verification, like a wrong password.
- **Signing another user out needs standing over that user.** `DELETE /sessions/:id` and
  `DELETE /sessions/user/:userId` apply the privilege guard used for other user management, so a
  holder of `iam:sessions:revoke` can no longer sign out a `SUPER_ADMIN`.
- **Client address allowlists apply at the token endpoint**, not only to introspection and
  revocation.
- **Passkey sign-in and browser sessions carry group roles.** The passkey MFA step and the browser
  SSO session built roles and permissions from directly assigned roles only.

### Added

- **Device authorization grant (RFC 8628)** for CLIs and headless agents: a client with the
  `urn:ietf:params:oauth:grant-type:device_code` grant requests a code pair at
  `POST /oauth/device_authorization`, a signed-in person reviews and approves or denies the user
  code (`GET` / `POST /oauth/device`), and the device polls the token endpoint
  (`authorization_pending`, `slow_down`, `access_denied`, `expired_token`). Device codes are
  256-bit and stored as digests, user codes are eight consonants, both live ten minutes and
  exchange once; code entry is rate-limited. Discovery advertises the endpoint when it is on.
  Managing a client with this grant needs `SUPER_ADMIN`, as for sign-in clients. Expired codes and
  device sign-ins are pruned hourly.
- **Token exchange (RFC 8693), first slice: delegation for people.** A confidential client with
  the `urn:ietf:params:oauth:grant-type:token-exchange` grant and an `IAM_TOKEN_EXCHANGE_POLICIES`
  entry trades a person's access token that was issued to it (or addressed to one of its
  `subjectAudiences`) for a token for one listed `audience`: permissions narrowed to that
  audience's list and the person's current grants, `act.sub` naming the client, the person's
  session, at most the policy's lifetime (default 300 s) and never past the subject token. No
  refresh tokens, `actor_token` or chained exchanges yet. Oathweave's own API refuses such a
  token unless its audience is `oathweave`. Discovery lists the grant when a policy exists.
- **Standard endpoints for generic relying parties.** Discovery at the issuer root
  (`/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`), RFC 7009
  `POST /oauth/revoke` and RFC 7662 `POST /oauth/introspect` with `client_secret_basic` /
  `client_secret_post`, and OpenID Connect RP-initiated logout at `GET|POST /oauth/logout`
  (`end_session_endpoint`): it ends the `id_token_hint`'s session (`sid`) and the browser SSO
  session, and returns only to a registered redirect URI. Browser discovery advertises it too.
- **id_token and UserInfo claims follow OpenID Connect Core.** id_tokens carry `auth_time` (the
  approving session's sign-in or step-up time) and `sid` for every client; `email_verified` is
  `false` (Oathweave does not verify addresses); `profile` and `email` select the standard claims.
  Access and refresh tokens keep the granted `scope`. Discovery advertises `preferred_username`,
  not `username`, as tokens use. UserInfo is `no-store` and reports group roles too.
- **Self-service sessions.** `GET /auth/sessions` lists the caller's own active sessions (marking
  the current one) and `DELETE /auth/sessions/:id` ends one; another user's session answers 404.
- **A conformance test in CI.** `oauth4webapi`, which validates responses strictly, runs the
  discovery, code + PKCE, id_token, UserInfo, refresh, introspection, revocation and logout flows
  against the real server.
- **Passwordless passkey sign-in.** `POST /mfa/webauthn/passwordless/options` returns options
  for a discoverable passkey (no `allowCredentials`, user verification required) bound to a
  random `ceremonyId`; `POST /mfa/webauthn/passwordless/authenticate` verifies the assertion and
  signs its owner in, with the browser SSO cookie when `X-Oathweave-Browser` is sent. Disabled
  and locked accounts and the user's IP allowlist are refused as at password sign-in; the
  passkey's counter advances as for MFA. `IAM_PASSWORDLESS_PASSKEYS=false` turns it off.

### Changed

- **Client secrets are generated by the server.** A confidential client created without a
  `secret`, or rotated with no `secret` (or no body), gets a 256-bit random secret, returned once as
  `clientSecret` with `Cache-Control: no-store`. Caller-chosen secrets are still accepted, but
  deprecated. A public client created with a secret is refused.
- **Built-in client policies are policy records.** `hive-router`, `security-exporter` and
  `example-portal` are defined as `client_credentials` policies of the same shape as
  `IAM_MACHINE_CLIENT_POLICIES` (which still may not redefine them) instead of special cases in the
  token service. Their audiences, permissions and lifetimes are unchanged.
- **The legacy `encryptedPassword` column is dropped** (see Migrations).

### Build

- **GitHub Actions are pinned to commit SHAs** in the CI, image release and recovery workflows,
  and `scripts/workflow-pins.test.mjs` (part of `npm test`) fails on an unpinned action.
- **`@hivemagnus/hive-common` is a dependency.** Constant-time secret comparison, token digests
  and request-ID parsing come from its `/secrets` and `/contracts` modules. A test keeps the
  `AGENTS.md` note on the differing CLI and development defaults in step with the code.

### Fixed

- **The console can manage groups through the `hive-router` client.** Its client policy now
  includes `iam:groups:read` and `iam:groups:write`, which the model gateway's IAM proxy requests
  for `/api/iam/groups*`; before, it was granted neither, so the suite console could not list or
  change groups. Writes still need `x-hive-operator` and are bounded by that operator's own rights
  (an operator without `SUPER_ADMIN` cannot change or delete a group that grants it).
- **The agent ingest secret check no longer throws on non-ASCII input.** A wrong
  `x-agent-token` (or system-login secret) of the right length but more bytes made the
  constant-time comparison throw, answering 500 instead of 401.
- **Only a well-formed caller request ID is recorded** in `api.request` audit events.
- **The first passkey issues recovery codes.** Registering a passkey turned MFA on without backup
  codes or an audit record. The first factor now returns ten one-time recovery codes in
  `backupCodes` and records `auth.webauthn_registered` and `auth.mfa_enabled`.
- **`allowedIps` accepts CIDR ranges, IPv6 and IPv4 wildcards** for clients, service accounts and
  enrollments, matching what the allowlist check already supported.

## [2.4.0] - 2026-11-26

**Upgrade notes.** No database migration and no settings change. Replace the image with
`ghcr.io/cheftaco/oathweave:2.4.0`. Group role assignments now
reach tokens, so a user who is a member of a group gains that group's roles and permissions at
their next sign-in or refresh; review group role assignments before upgrading. A confidential
client must now send its client secret on the `refresh_token` grant, as it already must for code
exchange. Refresh tokens stop working at their session's hard expiry (`JWT_REFRESH_TTL` after
sign-in). HTTP Basic client credentials are form-URL-decoded as RFC 6749 requires: a client that
sends a secret containing `%` or `+` unencoded in Basic must encode it, or send it in the body.

### Security

- **Group role assignments grant permissions.** Sign-in, the MFA challenge, authorization-code
  exchange and refresh built a token's `roles` and `permissions` from directly assigned roles only,
  so roles assigned through a group had no effect on tokens, while the privilege guard counted
  them. All of these, the privilege guard (including Router operators signed in through IAM) and
  `getEffectivePermissions` now share one effective-grants path: direct roles plus group roles.
- **The token endpoint and client-authenticated token routes are throttled.** `POST /oauth/token`,
  `POST /tokens/introspect` and `POST /tokens/revoke` are rate-limited per address (300 requests a
  minute). Failed client authentications (unknown or inactive client, missing or wrong secret) are
  counted per address and per client from that address; past 10 failures for one client or 30 for
  the address within five minutes, the address is refused with 429 before any secret is verified.
  Successful authentications are not counted. `RELAX_AUTH_LIMITS` raises these ceilings, and
  `scripts/reset-iam-locks.sh` clears them.
- **Refresh stops at the session's hard expiry.** Rotation refused a revoked session but not an
  expired one, and every rotation issued a refresh token with a fresh lifetime, so a session past
  its expiry kept minting access tokens that offline verifiers accept. Rotation now refuses an
  expired session and never issues a refresh token that outlives its session. It also refuses a
  token whose client is inactive, deleted or no longer has the `refresh_token` grant.
- **Confidential clients authenticate on refresh (RFC 6749 §6).** The `refresh_token` grant now
  requires a confidential client's secret. Every binding and client check runs before the token is
  consumed, so a request with the wrong `client_id` no longer burns the rightful holder's token.
- **Refresh-token replay revokes the session.** Presenting a refresh token that was already rotated
  or revoked now revokes its session and every refresh token in it, and records a
  `token.refresh_reuse` audit event (RFC 9700 §4.14.2).
- **TOTP codes are single-use (RFC 6238 §5.2).** Sign-in MFA, step-up, MFA confirmation and MFA
  disable claim the code's time step per user; the same code, or a code from an earlier step, is
  refused once a step was accepted.

### Fixed

- **`client_secret_basic` works on its own.** The token endpoint takes the client id from the
  Basic username, so a client no longer has to repeat `client_id` in the body; a body `client_id`
  that differs from the Basic username is refused. Both values are form-URL-decoded.
- **`id_token` is issued only for an exact `openid` scope token**, not for any scope containing the
  substring. A `client_credentials` response now reports the scope that was granted (the requested
  permissions the client may hold), not the scope that was requested.
- **Startup and audit-retention logs no longer print configuration values.** The listener, port
  conflict and permission errors and the audit-retention messages say what to check without
  printing the bound host, the retention age or raw error objects.

## [2.3.3] - 2026-11-24

**Upgrade notes.** No database migration and no settings change. Replace the image with
`ghcr.io/cheftaco/oathweave:2.3.3`. Only a first start with a suite bootstrap file behaves
differently; existing installations are unaffected.

### Fixed

- **A full suite's first start no longer fails on the Hive Registry browser client.** The suite
  bootstrap file now admits the `hive-registry` resource audience, whose browser grants must use the
  `registry:` prefix (`registry:inventory`), and so one client per audience, ten in all. Before
  this, a fresh suite installation that included the Registry inventory client stopped at
  `Bootstrap error: ZodError` and never created its initial administrator.

## [2.3.2] - 2026-11-20

**Upgrade notes.** No database migration and no settings change. Replace the image with
`ghcr.io/cheftaco/oathweave:2.3.2`.

### Security

- **The container image no longer carries `effect` 3.20.0 (CVE-2026-121707).** The workspace now
  overrides the npm package `effect` to 3.22.1, which fixes a regular-expression denial of service
  in `Schema.TemplateLiteral`. Prisma 7.8.0 (through `@prisma/config`, which pins `effect` 3.20.0
  exactly, as does the latest stable Prisma) is its only consumer: the Prisma CLI's config loader
  used for migrations, not request handling. The image no longer ships the vulnerable version.

## [2.3.1] - 2026-11-17

**Upgrade notes.** The server is unchanged. A service that uses the in-repo SDK
(`packages/iam-sdk`, now 1.0.4) without setting `issuer` now expects `hive-iam`; one whose server
signs with another `JWT_ISSUER` (for example `iam-core`) must set `issuer` to it.

### Fixed

- **SDK: the default issuer now matches the server default.** `packages/iam-sdk`
  (`@hivemagnus/oathweave-sdk` 1.0.4) expects `iss: "hive-iam"` when `issuer` is not set, the
  `JWT_ISSUER` that the Oathweave container image and CLI sign with by default. Before this the SDK
  defaulted to `"iam-core"`, so a verifier left unconfigured refused every token from a
  default-configured server. The default is exported as `DEFAULT_IAM_ISSUER`. An explicit `issuer`
  still overrides it; a deployment whose server signs with `iam-core` sets `issuer: 'iam-core'`.
  The npm package `@hivemagnus/hive-iam-sdk` 1.0.3 is retired and keeps the old default. The
  development `apps/iam-core/.env.example` now sets `JWT_ISSUER=hive-iam` to match.

## [2.3.0] - 2026-11-13

**Upgrade notes.** Two changes can need configuration before upgrading; both are described under
Security below. Confidential clients must now send their client secret when exchanging an
authorization code, and deployments behind several proxy tiers must list every tier in
`TRUSTED_PROXY_IPS`. Suite browser clients and single-proxy deployments need no change.

### Security

- **Authorization-code exchange is bound to the client.** `POST /oauth/token` with
  `grant_type=authorization_code` now requires a confidential client to authenticate with its
  client secret (`client_secret` in the body, or HTTP Basic). Before this the secret was optional,
  and a code issued without a PKCE challenge could be redeemed by anyone who obtained it. A
  confidential client that used PKCE must send both its secret and the `code_verifier`. A public
  client must have started the flow with an S256 `code_challenge` (already required by
  `/oauth/authorize`) and a code without one is refused. Missing or wrong client credentials, and an
  unknown or inactive `client_id`, answer `401 invalid_client`; PKCE failures stay
  `400 invalid_grant`. A refused exchange does not consume the code.

  **Upgrade note.** Suite browser clients (`hivexui-*`, public, S256 PKCE) and callers that
  already send their secret (Emberpath's `hive-router` sign-in) are unaffected. A confidential
  client that exchanged codes without sending its secret must now send it: for the Magnus dashboard
  set `HIVE_OAUTH_CLIENT_SECRET`, or register that application as a public client instead. A
  confidential client that has no secret hash can no longer exchange codes; give it one with
  `POST /clients/{id}/rotate-secret`. To find the clients concerned, list the clients with
  `clientType: "confidential"` and the `authorization_code` grant and check that each application
  is configured with its secret.
- **The client address can no longer be chosen by the caller.** With `TRUSTED_PROXY_IPS` set, the
  leftmost `X-Forwarded-For` entry was used. A reverse proxy appends to that header, so a caller
  who sent its own `X-Forwarded-For` was rate limited, matched against IP allowlists and audited
  under the address it chose. The header is now read from the right, skipping trusted proxies, and
  the first address that is not a trusted proxy is the client; values that are not IP addresses are
  never returned. `TRUSTED_PROXY_IPS` keeps its name and format.

  **Upgrade note.** A deployment with one proxy that sends a single address (the suite ingress)
  sees no change. A deployment with several proxy tiers must list every tier in
  `TRUSTED_PROXY_IPS`: an unlisted outer proxy is now taken to be the client, where before the
  leftmost (spoofable) entry was.
- A refresh token no longer rotates once its session is revoked, and an administrator password reset
  (`PATCH /users/{id}` with a password, `POST /users/{id}/rotate-password`) now revokes the account's
  refresh tokens together with its sessions.
- A refresh token that was not issued to a client never takes a `client_id` from the refresh request,
  so the request cannot choose the `clientId`, audience or issuer of the new access token.
- Creating a sign-in (`authorization_code`) client, like changing one, requires `SUPER_ADMIN`.
- SDK: `IamVerifier.hasPermission` evaluates each principal's own permissions; results are no longer
  cached by subject across tokens.

### Fixed

- `DELETE /sessions/{id}` answers 404 for an unknown session instead of 500, and revoking a session
  again keeps its original revocation record.
- `POST /oauth/token` answers a malformed JSON body with `invalid_request` instead of 500.

## [2.2.0] - 2026-11-12

- Admit the explicit Embermend browser audience in fresh suite bootstrap with resource-specific permission ceilings.
- Pin TypeScript 6.0.3 across identity, SDK and release tooling; enable exact optional typing and explicit Node types. Omit unavailable persistence/output fields while preserving existing values on partial updates.

## [2.1.2] - 2026-11-11

- Refuse native deployments and service restarts on Node.js below the package security minimum before changing remote state.
- Require patched Node.js 24.22.3 or 26.13.1, and refresh build and runtime image pins for upstream TLS and HTTP/2 security fixes.
- Upgrade Hono to 4.13.18 to bound request-body memory independently of transfer chunk count (GHSA-39q9-qp46-w8xg).

## [2.1.1] - 2026-11-10

### Security

- Run containers on a pinned, maintained Node 26 runtime with patched system libraries.
- Replace the embedded SQLite driver with `@photostructure/sqlite` 3.3.1 (SQLite 3.54.1); retain existing databases, transaction ownership and recovery checks. Supported Linux x64 and arm64 installs include Node-API binaries and require no compiler or dependency install scripts.
- Keep Prisma query conversion and error handling in a licensed adapter for the patched SQLite driver; release failed transaction acquisitions without disturbing another transaction.

## 2.1.0 - 2026-11-08

### Added

- `IAM_MACHINE_CLIENT_POLICIES` takes an optional `"issuer":"browser"` per client. That client's
  client_credentials tokens then carry `IAM_BROWSER_ISSUER` instead of `JWT_ISSUER`, so a resource
  that verifies people on the browser issuer can verify the service on the same issuer. Startup
  requires an HTTPS `IAM_BROWSER_ISSUER` for such a policy, and a token of that client on any other
  issuer is refused. Policies without it are unchanged.
- The suite bootstrap accepts the Ardent Project Studio browser client (audience `ardentstudio`,
  `ardentstudio:` permissions).

## 2.0.4 - 2026-11-07

### Security

- Pin Hono 4.13.16 and `@hono/node-server` 2.1.6 across workspace and standalone locks, addressing GHSA-46wx-v44x-9hh2 and GHSA-jpvv-r467-5p4w. Keep the SimpleWebAuthn 14.1.0 passkey fix. Test cross-origin `text/ping` rejection and raw backslash rejection at the HTTP adapter.

## 2.0.3 - 2026-11-07

### Security

- `@simplewebauthn/server` 14.1.0 (from 13.3.2), which fixes GHSA-2g3p-m8c9-hhwh: certificate
  revocation lists are now processed only for attestation certificates that chain to a trusted
  anchor. Oathweave requests no attestation, but a registration response can still carry an
  attestation certificate chain. SimpleWebAuthn 14 requires Node.js 22 or later; the image runs
  Node.js 24.

## 2.0.2 - 2026-11-06

### Added

- Installation-owned machine clients. `IAM_MACHINE_CLIENT_SECRETS` maps machine client
  IDs from `IAM_MACHINE_CLIENT_POLICIES` to their secrets. Every start creates a listed
  client that does not exist yet, as a confidential client limited to the client
  credentials grant, and keeps its stored Argon2id hash equal to the configured secret,
  so a product-to-product credential exists and rotates without manual registration.
  Each listed client needs a policy, an administrator's deactivation is kept, and an
  existing registration of another kind stops startup instead of being converted.

### Changed

- Startup validation now checks `IAM_MACHINE_CLIENT_POLICIES` together with the secrets,
  so an invalid policy stops startup with one configuration error that names the
  variable, instead of failing when the token service loads.

## 2.0.1 - 2026-11-05

### Security

- Remove npm, npx, corepack and yarn from the runtime image, and purge apt and libapt-pkg6.0 (dpkg and its package database stay). The server and its CLI run on node alone. This removes the image's fixable HIGH findings: npm's bundled brace-expansion 5.0.9 (CVE-2026-102276, CVE-2026-102278) and undici 6.28.0 (CVE-2026-19534, CVE-2026-87018, CVE-2026-109383, CVE-2026-109869), and apt 2.6.1 (CVE-2026-109518).
- Trivy 0.70.0 reports no fixable HIGH or CRITICAL findings in the image. These Debian 12 findings have no fix available yet and remain: zlib1g CVE-2023-45853 (CRITICAL) and CVE-2026-76844, ncurses CVE-2025-69720, libsystemd0/libudev1 CVE-2026-16742, gzip CVE-2026-41992, util-linux CVE-2026-53613, CVE-2026-53615 and CVE-2026-78410, libacl1 CVE-2026-54369, and perl-base CVE-2026-9538.

## 2.0.0 - 2026-11-05

- Add `start --relax-auth-limits` and `RELAX_AUTH_LIMITS` for testing. Sign-in, MFA, passkey and step-up throttles rise to 10000 attempts per window and failed attempts stop locking accounts, at runtime only. Health responses report `authLimitsRelaxed`, and startup prints a warning. Behaviour without the flag is unchanged.

- Add explicitly selected public-browser OIDC discovery with a configured interactive authorization portal and API prefix on the browser issuer origin. Reject invalid configuration and unregistered/inactive/confidential selections without changing native discovery.

- Export standalone browser-safe identity, enrollment and authentication validators from the owning product, preserving request refinements and native response envelopes. Document actual administration response contracts and verify export drift.

- Preserve independent sign-ins behind a shared IP/browser fingerprint. Session
  revocation requires explicit session or user selection; the legacy heuristic
  cleanup endpoint returns a migration message without invalidating credentials.

- Preserve native DateTime storage compatibility for atomic enrollment credentials and reject expired ISO or legacy numeric identities before rotation.

- Move technical identity enrollment coordination into Oathweave with recent-session authorization, short-lived resource delegation, durable leases and product-owned idempotent credential receipts.
- Add explicit source-preserving offline adoption of legacy enrollment ownership, immutable product IDs, deadlines, encrypted receipts and recovery provenance. Independent installations and unknown legacy outcomes cannot be silently combined or replayed.


### Ecosystem extraction

- Make first-start seeding atomic and permit interrupted initialization only with
  its protected receipt and unchanged seed inputs. Optional fresh-suite bootstrap
  registers explicit public clients and resource grants without modifying existing
  identity stores.
Register configured suite public clients through the authorized client API using
their stable browser-policy identifiers. Existing and native client identifiers
remain unchanged; no client secret is required for PKCE browser clients.

Independent identity product snapshot, PKCE browser SSO, resource permission ceilings, session-bound codes and a separate HTTPS browser issuer. Native issuers and clients are retained. Full browser and migration acceptance remain pending.

Browser login returns a secure SSO cookie and public profile without native bearer or refresh credentials; native client login remains available. The API snapshot describes both modes. Containers bind their service listener explicitly.

- Complete browser consent, POST passkey challenges, single-use MFA, recent-session step-up, and protected recovery delivery with atomic reset-token consumption.
