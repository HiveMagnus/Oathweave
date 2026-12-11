# Agent server links

Configure these on the Ops Oathweave installation:

- `IAM_PUBLIC_URL` is the public HTTPS base of Oathweave's API, for example
  `https://ops.example.com/api/oathweave`.
- `IAM_BROWSER_ISSUER` is the HTTPS Ops issuer on the same origin. Its browser discovery
  configuration keeps sign-in and passkeys on the Ops page.
- `IAM_LINK_CA_SHA256` is the lowercase SHA-256 fingerprint of the Ops CA certificate's DER
  bytes. The installer pins that CA when it connects.

The HTTPS link API is under `/installations` relative to that public API base. Native service
paths are under `/api/v1/installations`. [OpenAPI](openapi.json) lists the request and response
formats.

## Join and approval

1. A recently authenticated Ops operator with IAM client and role administration permissions
   requests `POST /installations/join-tokens`. The token expires in one hour and can be used
   once. Oathweave stores its digest. Transfer the token to the Agent installer in a protected
   file or through a terminal prompt.
2. The installer creates an Ed25519 link key and a separate canonical base64url secret from
   32 random bytes for each Agent product. Use the published `@hivemagnus/hive-common/link` kit's
   `createLinkJoinRequest` to sign the complete JSON request. Submit it to
   `POST /installations/join`. It carries the public key, CA certificate bundle, HTTPS origin,
   products and SHA-256 hex digests of the secrets.
3. The operator compares the key fingerprint with the installer and submits it to
   `POST /installations/{id}/approve`. Approval creates the confidential product clients and
   the public Agents UI client in the same transaction as activating the link.
4. The Agent server signs `GET /installations/self` using the path relative to the API base,
   the Ops origin as signature audience, and the installation ID. If the server is pending, the
   signed read returns HTTP 202 with its ID, key ID and pending status. An installer can use this
   receipt to recover from a lost join response. After approval the signed read returns HTTP 200
   with the Oathweave endpoints, scoped audiences and client IDs. Use the exact bytes of the
   transmitted body for signed writes. Each authenticated nonce is accepted once.

The signed `POST /installations/self/registry-token` has an empty body. It returns a
short-lived service token for `hive-registry` with `registry:installation:write` and this
server's `hive_installation` claim. The Registry uses the claim to authorize writes to its
own record.

An Ops service that discovers installations through `GET /installations` needs the explicit
`iam:installations:read` permission. Consumers can select `status=active` and follow
`nextCursor`. The directory does not expose client secret hashes.

An Ops application can check a person's current assignment with `GET /installations/{id}/access`
using that person's active session token. The response contains only the server ID and the
person's effective permissions for it. Both unknown and unassigned installations return 404.

## Access and lifecycle

New installations require explicit role assignments. A reviewed conversion can select
`tenant-wide` mode to carry existing users' effective product access forward. Valid
assignments are required again when exchanging a browser authorization code or refreshing
an installation token. [Browser SSO](BROWSER_SSO.md) and [identity
enrollment](IDENTITY_ENROLLMENT.md) describe the two user flows.

A signed key rotation supplies proof of possession of the new key over
`linkRequestBodySha256({ publicKey })`. A signed secret rotation supplies the named product
and its new `sha256`. Signed leave and operator revocation retire the link permanently.
A new join uses a new installation ID and a fresh key. Suspension blocks new link
requests and token issuance until an operator resumes the link. A token that a product
verifies offline expires within 15 minutes. Manage installation-owned OAuth clients through
the link lifecycle, including secret rotation and the registered browser callback.

Ops can configure `IAM_LINK_OPS_GRANTS_JSON` as a map from existing confidential Ops client IDs
to linked product names and exact product permissions. For example, the map entry
`{"magnus-directory":{"hiveskills":["hiveskills:deployments:execute"]}}` gives that client a
separate `hiveskills@<server-id>` audience when a link advertising HiveSkills is approved.
Suspension and retirement remove these audiences, and resumption creates them from current
configuration. The clients retain their existing issuer and base policy.

The database migration is additive. Roll back to the previous Oathweave image by restoring
its pre-migration backup.
