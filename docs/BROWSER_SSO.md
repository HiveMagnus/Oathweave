# Browser SSO integration

HiveXUI is a public client. On Hive 3, register one public client per product audience, with
an exact HTTPS redirect URI ending in `/auth/callback`, the authorization_code
grant, and an explicit first-party policy when the suite operator owns both
applications. Public clients require S256 PKCE even when first-party.

Set `IAM_BROWSER_CLIENT_POLICIES` to a protected JSON object, for example:

```json
{"hivexui-emberpath":{"audience":"emberpath","permissions":["router:providers:read"]}}
```

The permission list is a ceiling intersected with the user's current permissions.
It does not grant permissions by itself. Identity administration does not imply
product administration. Interactive browser login returns only its server-owned session and public profile;
native access/refresh credentials are removed from that response. Product access
and ID tokens expire within fifteen minutes,
and ordinary product browser code exchange does not return refresh credentials.

Set `IAM_BROWSER_ISSUER=https://identity.example.com` for browser clients. The
existing `JWT_ISSUER` continues to identify native user and machine tokens.
Existing native issuers, keys, subjects and client registrations are preserved;
do not change them merely to enable suite SSO. Each receiving resource must use
the same explicit browser issuer, exact product audience and verified HTTPS
JWKS/userinfo endpoints. Resource tokens are rejected on unrelated IAM APIs.

Browser login uses the server-owned Secure/HttpOnly/SameSite=Strict
`__Host-oathweave_sso` cookie. Set `CORS_ORIGIN` to exact approved UI origins.
The browser opt-in header requires a matching Origin. Login, existing MFA and
WebAuthn completion pass through this boundary. Logout revokes the server session,
which resources validate online. Bearer credentials remain in browser memory.
The state, nonce, ID-token signature and access-token hash are verified by HiveXUI.

## Hive 4 Agent servers

Approving an Agent server registers `hivexui-agents--<id>` as a public client with
one redirect URI, the Agent server's HTTPS origin followed by `/auth/callback`.
The sign-in takes place on the Ops origin with S256 PKCE. Authorization for this
client uses the Ops browser cookie. The code exchange requires that live browser
session and current access to the Agent server. It
returns a shell access token for `hivexui@<id>` and one rotating refresh token
bound to the same browser session and client.

To obtain a product token, send `grant_type=refresh_token`, `client_id`,
`refresh_token`, and `audience=<product>@<id>` to the OAuth token endpoint. The
product must be advertised by that server and have a reviewed browser permission
policy. Each token carries `hive_installation` and only the user's current
permissions from that product's ceiling. Installations may have different role
assignments for the same user. The browser holds tokens in memory and serializes
refreshes, replacing the refresh token after every successful response. If a
response is lost, retry the same refresh token and audience within the retry
window. Omitting `audience` requests a shell token. Product access expires within
fifteen minutes, and a refresh stops succeeding when the user loses access or
the installation or browser session is suspended or revoked.

To sign out from an Agent server, send a form POST to `/oauth/logout` with the
linked `client_id` and the session's ID token as `id_token_hint`. The signed ID token
identifies the Ops browser session, so the Agent server does not need to relay
the Ops cookie. A `{"signedOut":true}` response confirms the session and its Agent
browser grants are revoked.

The added authorization-code binding migration is additive, but legacy binaries
do not recognize its migration history. Rehearse storage recovery before applying
it; binary rollback alone is not accepted. Preserve existing passkey RP/origin
configuration and registrations. Full browser passkey, consent, recovery and
step-up workflow acceptance is still pending. HiveXUI is the only browser UI;
native API clients are unaffected.

A disposable real-service acceptance test lives in Hive's
`scripts/suite/sso-roundtrip.mjs`. It starts independent local TLS/Redis/SQLite
state and proves native/browser issuer separation, PKCE, one-use codes, exact
resource HTTP read access, preserved local product identity, unauthorized-write
denial and logout revocation. It never uses production credentials.

## Re-authentication through the sign-in portal

The portal at `IAM_BROWSER_AUTHORIZATION_URL` passes the client's `prompt` and `max_age` to
`POST /oauth/authorize` as `prompt` and `maxAge` (an integer). It handles the answers like this:

- `200 {code, state, iss}`: redirect to the callback as before.
- `401 LOGIN_REQUIRED {reason, loginTicket}`: show the sign-in form, even if an SSO session
  exists, then repeat the same request with `loginTicket`. For `prompt=login` (or `max_age=0`)
  the first attempt always answers this, and only a sign-in after the ticket satisfies it.
- `403 CONSENT_REQUIRED`: consent as before. A declined consent answers
  `403 ACCESS_DENIED` with `redirectTo`.
- `400 {error: "login_required" | "consent_required", state, iss, redirectTo}` (`prompt=none`):
  navigate to `redirectTo`.
- Cancel: `POST /oauth/authorize/cancel` with the same request fields answers
  `{error: "access_denied", state, iss, redirectTo}`. It needs no sign-in, and it answers only
  for a registered browser client and its exact registered callback.

`redirectTo` is always the exact registered callback with `error`, `error_description`, `state`
and `iss` added. The schemas are `BrowserLoginRequiredResponse`,
`BrowserAuthorizationErrorResponse` and `AuthorizeCancelRequest` in `browser-contracts.ts`. See
the server README's re-authentication section for `auth_time` and the claims a relying party
checks.

## Interactive browser client discovery

Native discovery is served at
`GET /api/v1/oauth/.well-known/openid-configuration` without a client selection. Its endpoint
URLs come from `IAM_PUBLIC_URL` (or `JWT_ISSUER` when that is an HTTPS URL), never from the
request's `Host` or `X-Forwarded-*` headers; without either it answers 503.
For an interactive relying party, explicitly select its registered public client:
`GET /api/v1/oauth/.well-known/openid-configuration?client_id=hivexui-security-console`.
The selected ID must exist in `IAM_BROWSER_CLIENT_POLICIES` and in the database as
an active public client. Empty, repeated, unknown, inactive and confidential client
selections fail without returning native metadata.

Configure all three public values for this optional discovery profile:

```dotenv
IAM_BROWSER_ISSUER=https://identity.example.com
IAM_BROWSER_AUTHORIZATION_URL=https://identity.example.com/auth/authorize
IAM_BROWSER_API_BASE_URL=https://identity.example.com/api/oathweave
```

The authorization URL is the interactive sign-in/consent portal. The API base is
the public ingress prefix serving this Oathweave API; discovery appends
`/oauth/token`, `/oauth/userinfo` and `/oauth/jwks`. Every value must be HTTPS
and free of credentials, query parameters and fragments. The API base shares the
browser issuer's exact origin, including its port. A separate authorization origin
serves `/auth/authorize` and its same-origin browser authentication API. Include
that origin in `CORS_ORIGIN` and preserve the public Host at the trusted ingress.
Oathweave establishes and accepts its host-only browser session on that origin.
Supplying either endpoint
requires the complete valid configuration at startup. Selecting browser discovery
without that configuration returns `503 BROWSER_DISCOVERY_UNCONFIGURED`.

An active Agent server can also serve its console at the browser issuer's origin.
After deploying separate authorization, a recently authenticated Ops operator calls
`PUT /api/v1/installations/{id}/browser-callback` with the active link's reviewed
`keyFingerprint`, the exact issuer-origin `redirectUri` ending in `/auth/callback`,
and `enabled: true`. Use `enabled: false` to retire that callback. The operation
preserves the enrolled origin, existing callback, installation and audience.

Browser discovery ignores host and forwarding headers, sets `Cache-Control:
no-store`, emits no credentials/cookies or redirects, and advertises only public
Authorization Code with S256 PKCE. It does not create clients, sessions, accounts
or keys. Registration, redirect URI checks, consent and resource authorization
remain enforced separately during authorization and token exchange. No unselected
client or issuer is inferred from a request's origin.

## HiveMem permissions on linked servers

A person's role assignment on the selected Agent server controls what its HiveMem
browser token can carry. Assign only the needed permissions. The existing
`hivemem:admin:all` permission remains available. A wildcard cannot grant the
following permissions, even when the browser policy lists them.

- Memory review uses `hivemem:memories:read`, `hivemem:memories:write` and,
  for a decision, `hivemem:memories:review`.
- Provider comparison and media inference have separate grants,
  `hivemem:inference:compare` and `hivemem:inference:media`.
- Engineering uses `hivemem:engineering:read` with individual `write`, `review`,
  `admin` and `private` permissions under the same prefix. HiveMem also checks
  its own project grant, ownership and destination.

These grants apply only to the selected product audience. Adding an OAuth scope
to an authorization request cannot opt a user in.
