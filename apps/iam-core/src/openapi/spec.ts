import { LINK_HEADERS, LINKED_INSTALLATION_STATUSES } from '@hivemagnus/hive-common/link'
import { z, type ZodType } from 'zod'
import { BrowserOpenIdConfigurationSchema } from '../schemas/discovery.js'
import * as browserContracts from '../schemas/browser-contracts.js'
import { EnrollmentRequestSchema, EnrollmentLifecycleSchema, EnrollmentResultSchema, EnrollmentInventorySchema, LegacyEnrollmentReceiptSchema, EnrollmentInstallationsSchema } from '../schemas/enrollments.js'
import {
  AuthorizeQuerySchema,
  AuthorizeConsentSchema,
  AuthorizeCancelSchema,
  TokenExchangeSchema,
} from '../schemas/oauth.js'
import { IAM_VERSION } from '../config/version.js'
import {
  LoginSchema,
  RefreshSchema,
  ChangePasswordSchema,
  MfaVerifySchema,
  MfaChallengeSchema,
  MfaDisableSchema,
  ForgotPasswordSchema,
  ResetPasswordSchema,
  StepUpSchema,
} from '../schemas/auth.js'
import {
  CreateUserSchema,
  UpdateUserSchema,
  AssignRolesSchema,
  RotatePasswordSchema,
} from '../schemas/users.js'
import { CreateRoleSchema, UpdateRoleSchema } from '../schemas/roles.js'
import {
  CreateClientSchema,
  RotateClientSecretSchema,
  UpdateClientSchema,
} from '../schemas/clients.js'
import {
  CreateServiceAccountSchema,
  UpdateServiceAccountSchema,
} from '../schemas/service-accounts.js'
import {
  CreateSystemUserSchema,
  UpdateSystemUserSchema,
} from '../schemas/system-users.js'

import {
  PasskeyRegisterSchema,
  PasskeyAuthenticationSchema,
  PasskeyAuthenticationOptionsSchema,
  PasskeyOptionsResponseSchema,
  PasskeyCredentialSchema,
  PasswordlessAuthenticationSchema,
  PasswordlessOptionsResponseSchema,
  MfaStatusSchema,
  RecoveryCodesSchema,
} from '../schemas/webauthn.js'

// ── Helpers ──

function zod(schema: ZodType) {
  return z.toJSONSchema(schema, {
    target: 'openapi-3.0',
    // Request bodies: fields with defaults are optional for the caller.
    io: 'input',
    override: ({ zodSchema, jsonSchema }) => {
      // Keep the published contract stable with the previous zod-to-json-schema
      // output: objects are documented as closed, and string formats are
      // described by `format` alone rather than zod's internal regexes.
      if (
        zodSchema._zod.def.type === 'object' &&
        jsonSchema.additionalProperties === undefined
      ) {
        jsonSchema.additionalProperties = false
      }
      if (
        typeof jsonSchema.format === 'string' &&
        typeof jsonSchema.pattern === 'string'
      ) {
        delete jsonSchema.pattern
      }
    },
  })
}

function ref(name: string) {
  return { $ref: `#/components/schemas/${name}` }
}

function jsonBody(schemaRef: ReturnType<typeof ref>, description = '') {
  return {
    required: true,
    description,
    content: { 'application/json': { schema: schemaRef } },
  }
}

function success(schema: Record<string, unknown>, description = 'Success') {
  return { [200]: { description, content: { 'application/json': { schema } } } }
}

function created(schema: Record<string, unknown>, description = 'Created') {
  return { [201]: { description, content: { 'application/json': { schema } } } }
}

const err400 = {
  description: 'Validation error',
  content: { 'application/json': { schema: ref('ApiError') } },
}
const err401 = {
  description: 'Unauthorized',
  content: { 'application/json': { schema: ref('ApiError') } },
}
const err403 = {
  description: 'Forbidden',
  content: { 'application/json': { schema: ref('ApiError') } },
}
const err404 = {
  description: 'Not found',
  content: { 'application/json': { schema: ref('ApiError') } },
}
const err409 = {
  description: 'Conflict',
  content: { 'application/json': { schema: ref('ApiError') } },
}
const err429 = {
  description: 'Too many requests, or too many failed client authentications from this address; see Retry-After',
  content: { 'application/json': { schema: ref('ApiError') } },
}

function qp(
  name: string,
  description: string,
  required = false,
  schema: Record<string, unknown> = { type: 'string' },
) {
  return { name, in: 'query' as const, required, description, schema }
}

function pp(name: string, description: string) {
  return {
    name,
    in: 'path' as const,
    required: true,
    description,
    schema: { type: 'string' },
  }
}

// ── Build Spec ──

export function buildOpenApiSpec() {
  const tags = [
    { name: 'Health', description: 'Service health check' },
    {
      name: 'Auth',
      description: 'Authentication — login, MFA, token management',
    },
    { name: 'Users', description: 'User CRUD and role assignment' },
    { name: 'Roles', description: 'Role and permission management' },
    { name: 'Service Accounts', description: 'Service account management' },
    { name: 'Clients', description: 'OAuth/API client management' },
    { name: 'Tokens', description: 'Token introspection and management' },
    { name: 'Sessions', description: 'Session listing and revocation' },
    { name: 'System Users', description: 'Linux system user mapping' },
    { name: 'Audit', description: 'Audit log querying, streaming, and export' },
    { name: 'Password Policy', description: 'Password policy configuration' },
    { name: 'Keys', description: 'Key store: signing keys and their public keys, read-only' },
    { name: 'Installations', description: 'Tenant directory, Agent server join and link lifecycle' },
  ]

  const componentSchemas: Record<string, unknown> = {
    BrowserOpenIdConfiguration: zod(BrowserOpenIdConfigurationSchema),
    ...Object.fromEntries(Object.entries(browserContracts).map(([name,schema]) => [name.replace(/Schema$/, ''), z.toJSONSchema(schema, { target:'draft-2020-12', io:'input' })])),
    // Request schemas from Zod
    LoginRequest: zod(LoginSchema),
    ForgotPasswordRequest: zod(ForgotPasswordSchema),
    ResetPasswordRequest: zod(ResetPasswordSchema),
    StepUpRequest: zod(StepUpSchema),
    PasskeyRegisterRequest: zod(PasskeyRegisterSchema),
    PasskeyAuthenticationRequest: zod(PasskeyAuthenticationSchema),
    PasskeyAuthenticationOptionsRequest: zod(
      PasskeyAuthenticationOptionsSchema,
    ),
    PasskeyOptionsResponse: zod(PasskeyOptionsResponseSchema),
    PasskeyCredential: zod(PasskeyCredentialSchema),
    PasswordlessAuthenticationRequest: zod(PasswordlessAuthenticationSchema),
    PasswordlessOptionsResponse: zod(PasswordlessOptionsResponseSchema),
    MfaStatus: zod(MfaStatusSchema),
    RecoveryCodes: zod(RecoveryCodesSchema),
    AuthorizeConsentRequest: zod(AuthorizeConsentSchema),
    TokenExchangeRequest: zod(TokenExchangeSchema),
    RefreshRequest: zod(RefreshSchema),
    ChangePasswordRequest: zod(ChangePasswordSchema),
    MfaVerifyRequest: zod(MfaVerifySchema),
    MfaChallengeRequest: zod(MfaChallengeSchema),
    MfaDisableRequest: zod(MfaDisableSchema),
    CreateUserRequest: zod(CreateUserSchema),
    UpdateUserRequest: zod(UpdateUserSchema),
    AssignRolesRequest: zod(AssignRolesSchema),
    RotatePasswordRequest: zod(RotatePasswordSchema),
    CreateRoleRequest: zod(CreateRoleSchema),
    UpdateRoleRequest: zod(UpdateRoleSchema),
    CreateClientRequest: zod(CreateClientSchema),
    UpdateClientRequest: zod(UpdateClientSchema),
    RotateClientSecretRequest: zod(RotateClientSecretSchema),
    CreateServiceAccountRequest: zod(CreateServiceAccountSchema),
    EnrollmentRequest: zod(EnrollmentRequestSchema),
    EnrollmentLifecycleRequest: zod(EnrollmentLifecycleSchema),
    EnrollmentResult: zod(EnrollmentResultSchema),
    EnrollmentInventory: zod(EnrollmentInventorySchema),
    LegacyEnrollmentReceipt: zod(LegacyEnrollmentReceiptSchema),
    EnrollmentInstallations: zod(EnrollmentInstallationsSchema),
    UpdateServiceAccountRequest: zod(UpdateServiceAccountSchema),
    CreateSystemUserRequest: zod(CreateSystemUserSchema),
    UpdateSystemUserRequest: zod(UpdateSystemUserSchema),

    // Response schemas (hand-written)
    ApiError: {
      type: 'object',
      properties: {
        error: { type: 'string' },
        message: { type: 'string' },
      },
    },
    User: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        username: { type: 'string' },
        email: { type: 'string' },
        displayName: { type: 'string' },
        status: { type: 'string', enum: ['ACTIVE', 'LOCKED', 'DISABLED'] },
        mfaEnabled: { type: 'boolean' },
        createdAt: { type: 'string', format: 'date-time' },
        updatedAt: { type: 'string', format: 'date-time' },
        roles: { type: 'array', items: ref('RoleSummary') },
      },
    },
    RoleSummary: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        name: { type: 'string' },
      },
    },
    Role: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        name: { type: 'string' },
        description: { type: 'string' },
        permissions: { type: 'array', items: { type: 'string' } },
        isSystem: { type: 'boolean' },
        createdAt: { type: 'string', format: 'date-time' },
      },
    },
    Client: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        name: { type: 'string' },
        clientId: { type: 'string' },
        allowedIps: { type: 'string' },
        enabled: { type: 'boolean' },
        createdAt: { type: 'string', format: 'date-time' },
      },
    },
    ServiceAccount: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        name: { type: 'string' },
        description: { type: 'string' },
        keyPrefix: { type: 'string' },
        status: { type: 'string', enum: ['ACTIVE', 'DISABLED'] },
        allowedIps: { type: 'string' },
        createdAt: { type: 'string', format: 'date-time' },
      },
    },
    AuditEvent: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        eventType: { type: 'string' },
        category: { type: 'string' },
        action: { type: 'string' },
        outcome: { type: 'string', enum: ['SUCCESS', 'FAILURE', 'DENIED'] },
        actorType: { type: 'string' },
        actorId: { type: 'string' },
        actorEmail: { type: 'string' },
        ipAddress: { type: 'string' },
        hostName: { type: 'string' },
        timestamp: { type: 'string', format: 'date-time' },
      },
    },
    TokenInfo: {
      type: 'object',
      properties: {
        sub: { type: 'string' },
        email: { type: 'string' },
        roles: { type: 'array', items: { type: 'string' } },
        permissions: { type: 'array', items: { type: 'string' } },
        sessionId: { type: 'string' },
        exp: { type: 'number' },
        iat: { type: 'number' },
      },
    },
    RevocationHiveEvent: {
      type: 'object',
      description: 'HiveEvent v1. session.revoked: sourceRef is session:<sid>, the value of the tokens\' sid (ID token) and sessionId (access token) claims. user.sessions_revoked: every session of the user ended; sourceRef is user:<sub>. subject.actorId is the user (sub).',
      additionalProperties: false,
      required: ['id', 'product', 'type', 'severity', 'title', 'summary', 'occurredAt', 'link', 'sourceRef'],
      properties: {
        id: { type: 'string', maxLength: 128 },
        product: { const: 'oathweave' },
        type: { type: 'string', enum: ['session.revoked', 'user.sessions_revoked'] },
        severity: { type: 'string', enum: ['info', 'warning'] },
        title: { type: 'string' },
        summary: { type: 'string' },
        occurredAt: { type: 'string', format: 'date-time' },
        subject: { type: 'object', additionalProperties: false, properties: { actorId: { type: 'string' } } },
        link: { type: 'object', additionalProperties: false, required: ['product', 'path'], properties: { product: { const: 'oathweave' }, path: { type: 'string' } } },
        sourceRef: { type: 'string', pattern: '^(session|user):' },
      },
    },
    Session: {
      type: 'object',
      required: ['id', 'userId', 'createdAt', 'expiresAt', 'revokedAt'],
      properties: {
        id: { type: 'string' }, userId: { type: 'string' },
        ipAddress: { type: ['string', 'null'] }, userAgent: { type: ['string', 'null'] },
        riskScore: { type: 'number' }, riskFactors: { type: ['string', 'null'] },
        deviceFingerprint: { type: ['string', 'null'] },
        createdAt: { type: 'string', format: 'date-time' },
        expiresAt: { type: 'string', format: 'date-time' },
        stepUpVerifiedAt: { type: ['string', 'null'], format: 'date-time' },
        revokedAt: { type: ['string', 'null'], format: 'date-time' },
        revokedBy: { type: ['string', 'null'] },
        user: { type: 'object', properties: { email: { type: 'string' }, username: { type: 'string' }, displayName: { type: ['string', 'null'] } } },
      },
    },
    PasswordPolicy: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        minLength: { type: 'integer' },
        requireUppercase: { type: 'boolean' },
        requireLowercase: { type: 'boolean' },
        requireNumbers: { type: 'boolean' },
        requireSpecial: { type: 'boolean' },
        maxAgeDays: { type: 'integer' },
        historyCount: { type: 'integer' },
      },
    },
  }

  const paths: Record<string, unknown> = {
    '/api/v1/sessions': {
      get: {
        tags: ['Sessions'], operationId: 'listSessions',
        summary: 'Review distinct active sessions; requires iam:sessions:revoke',
        security: [{ BearerAuth: [] }],
        responses: { ...success({ type: 'object', required: ['sessions'], properties: { sessions: { type: 'array', items: ref('Session') } } }), 401: err401, 403: err403 },
      },
    },
    '/api/v1/hive/events': {
      get: {
        tags: ['Sessions'], operationId: 'listRevocationEvents',
        summary: 'Session revocations as a HiveEvent v1 feed, oldest first, for products that cache session checks; requires iam:tokens:introspect or iam:sessions:revoke',
        security: [{ BearerAuth: [] }],
        parameters: [
          qp('after', 'nextCursor of the previous page; omit for the oldest retained event (seven days)'),
          qp('limit', 'Events per page, 1-200 (default 100)', false, { type: 'integer', minimum: 1, maximum: 200 }),
        ],
        responses: {
          ...success({ type: 'object', required: ['data', 'nextCursor'], properties: { data: { type: 'array', items: ref('RevocationHiveEvent') }, nextCursor: { type: ['string', 'null'] } } }),
          400: err400, 401: err401, 403: err403,
        },
      },
    },
    '/api/v1/keys': {
      get: {
        tags: ['Keys'], operationId: 'listSigningKeys',
        summary: 'Signing keys of the key store with every version\'s public key (JWK and PEM) and fingerprint; requires iam:keys:read',
        description: 'Read-only. Keys are created, rotated, disabled and used to sign with the keys commands of the CLI on the server; no API route does, and no response carries private material. A fingerprint is the SHA-256 of the public key\'s SubjectPublicKeyInfo (DER) in lowercase hexadecimal. A signature covers the bytes "oathweave-key-store-signature/v1\\nkey:NAME\\ncontext:CONTEXT\\nsha256:DIGEST\\n".',
        security: [{ BearerAuth: [] }],
        responses: { ...success(ref('IamSigningKeysResponse')), 401: err401, 403: err403 },
      },
    },
    '/api/v1/keys/{name}': {
      get: {
        tags: ['Keys'], operationId: 'getSigningKey',
        summary: 'One signing key with every version\'s public key and fingerprint; requires iam:keys:read',
        security: [{ BearerAuth: [] }], parameters: [pp('name', 'Exact key name')],
        responses: { ...success(ref('IamSigningKeyResponse')), 401: err401, 403: err403, 404: err404 },
      },
    },
    '/api/v1/sessions/{id}': {
      delete: {
        tags: ['Sessions'], operationId: 'revokeSession', summary: 'Revoke an explicitly selected session and its refresh credentials',
        security: [{ BearerAuth: [] }], parameters: [pp('id', 'Exact session identity')],
        responses: { ...success({ type: 'object', properties: { success: { const: true } } }), 401: err401, 403: err403, 404: err404 },
      },
    },
    '/api/v1/sessions/user/{userId}': {
      delete: {
        tags: ['Sessions'], operationId: 'revokeAllUserSessions', summary: 'Explicitly revoke every session of the selected user',
        security: [{ BearerAuth: [] }], parameters: [pp('userId', 'Exact user identity')],
        responses: { ...success({ type: 'object', properties: { success: { const: true } } }), 401: err401, 403: err403 },
      },
    },
    '/api/v1/sessions/deduplicate': {
      post: {
        tags: ['Sessions'], operationId: 'deduplicateSessions', deprecated: true,
        summary: 'Refuse heuristic revocation; select explicit session IDs instead',
        description: 'Shared IP addresses and browser metadata do not establish that sessions are duplicates. Returns EXPLICIT_SESSION_SELECTION_REQUIRED without changing credentials.',
        security: [{ BearerAuth: [] }], responses: { 401: err401, 403: err403, 409: err409 },
      },
    },
    '/api/v1/browser/session': {
      get: {
        tags: ['Auth'],
        operationId: 'browserSession',
        summary: 'Read the revocable browser SSO principal',
        security: [{ BrowserSession: [] }],
        responses: { 200: { description: 'Current principal' }, 401: err401 },
      },
    },
    '/api/v1/browser/logout': {
      post: {
        tags: ['Auth'],
        operationId: 'browserLogout',
        summary: 'Revoke the browser session and its bound product access',
        security: [{ BrowserSession: [] }],
        responses: { 200: { description: 'Session revoked' }, 403: err403 },
      },
    },
    '/api/v1/oauth/authorize': {
      get: {
        tags: ['Auth'],
        operationId: 'oauthAuthorize',
        summary:
          'Authorize an exact registered redirect and S256 PKCE challenge',
        parameters: Object.entries(AuthorizeQuerySchema.shape).map(
          ([name, schema]) => ({ name, in: 'query', schema: zod(schema) }),
        ),
        responses: {
          200: { description: 'Consent request' },
          302: {
            description:
              'Authorization response; with prompt=none, an OAuth error (login_required or consent_required) with state and iss at the registered callback',
          },
          400: err400,
          401: {
            description:
              'LOGIN_REQUIRED: no sign-in, prompt=login, or a sign-in older than max_age. Sign in, then repeat the request with login_ticket.',
          },
        },
      },
      post: {
        tags: ['Auth'],
        operationId: 'oauthConsent',
        summary:
          'Approve authorization; registered first-party browser clients receive a session-bound code, state and issuer',
        requestBody: {
          required: true,
          content: {
            'application/json': { schema: zod(AuthorizeConsentSchema) },
          },
        },
        responses: {
          200: { description: 'Authorization response' },
          400: {
            description:
              'Invalid request; or, with prompt=none, an OAuth error (login_required or consent_required) whose redirectTo is the registered callback carrying it',
            content: { 'application/json': { schema: zod(browserContracts.BrowserAuthorizationErrorResponseSchema) } },
          },
          401: {
            description:
              'LOGIN_REQUIRED: no sign-in, prompt=login, or a sign-in older than max_age. Sign in, then repeat the same request with loginTicket.',
            content: { 'application/json': { schema: zod(browserContracts.BrowserLoginRequiredResponseSchema) } },
          },
          403: {
            description:
              'CONSENT_REQUIRED, or ACCESS_DENIED after a declined consent (with redirectTo, the callback carrying error=access_denied)',
          },
        },
      },
    },
    '/api/v1/oauth/authorize/cancel': {
      post: {
        tags: ['Auth'],
        operationId: 'oauthCancelAuthorization',
        summary:
          'The user cancelled browser sign-in: return error=access_denied with the state and issuer to the registered callback. Needs no sign-in and creates nothing.',
        requestBody: {
          required: true,
          content: {
            'application/json': { schema: zod(AuthorizeCancelSchema) },
          },
        },
        responses: {
          200: {
            description: 'The OAuth error and redirectTo, the registered callback carrying it',
            content: { 'application/json': { schema: zod(browserContracts.BrowserAuthorizationErrorResponseSchema) } },
          },
          400: err400,
          403: err403,
        },
      },
    },
    '/api/v1/oauth/token': {
      post: {
        tags: ['Auth'],
        operationId: 'oauthToken',
        summary:
          'Exchange a one-use authorization code with PKCE or rotate a client-bound refresh token.',
        description:
          'An authorization_code exchange is always bound to the client the code was issued to. A confidential client must authenticate with its client secret (client_secret in the body, or HTTP Basic) and, when it started the flow with a PKCE challenge, also send the code_verifier. A public client has no secret: it must have started the flow with an S256 code_challenge and must send the matching code_verifier. A missing, unknown or wrong client credential answers 401 invalid_client; a missing or wrong code_verifier, a code issued to another client and a used or expired code answer 400 invalid_grant. With HTTP Basic (client_secret_basic) the form-URL-encoded username is the client_id, and a body client_id must match it. An Agent server browser client may use its live session-bound refresh token and request one advertised product audience for its installation. Other HiveXUI browser clients remain code-only. A refresh_token request from a confidential client must authenticate the same way; refresh is refused after the session\'s hard expiry, and presenting an already-rotated refresh token revokes its session. Failed client authentications are counted per address: past the ceiling the endpoint answers 429 before verifying any secret. A client_credentials request may name one of the audiences the client is granted in audience: the token is addressed to it and carries that grant\'s permissions and lifetime. Without audience the token is for the client\'s own configured audience (or its only stored grant). An audience the client was not granted answers 400 invalid_target, as does a request without audience from a client that has several stored grants and no configured audience. Token exchange (RFC 8693, grant_type urn:ietf:params:oauth:grant-type:token-exchange) needs an authenticated confidential client with that grant and a token-exchange policy (an IAM_TOKEN_EXCHANGE_POLICIES entry or a stored one). subject_token_type is urn:ietf:params:oauth:token-type:access_token (a person\'s token issued to the client or addressed to one of its subjectAudiences) or, when the policy lists refresh_token in subjectTokenTypes, urn:ietf:params:oauth:token-type:refresh_token (live, issued to this client, not rotated by the exchange); id_token, jwt, saml1 and saml2 are refused with invalid_request and the reason. audience is required and must be one the policy names (else invalid_target); scope narrows the policy\'s permissions to those the person still holds (none left: invalid_scope). An optional actor_token (a machine client\'s client_credentials token, actor_token_type urn:ietf:params:oauth:token-type:access_token) that the policy lists in the audience\'s actors makes that client the current actor: act {sub: actor, act: {sub: caller}}. The response has access_token, issued_token_type urn:ietf:params:oauth:token-type:access_token, token_type Bearer, expires_in (at most the policy lifetime and never past the subject or actor token) and scope, and never a refresh token. A delegated token (one with act) is refused as subject or actor. A subject_token or actor_token that is invalid, expired, revoked or not acceptable under the policy answers 400 invalid_request (RFC 8693 section 2.2.2), naming the token. Every exchange is audited, granted or refused.',
        security: [],
        requestBody: {
          required: true,
          content: {
            'application/json': { schema: zod(TokenExchangeSchema) },
            'application/x-www-form-urlencoded': {
              schema: zod(TokenExchangeSchema),
            },
          },
        },
        responses: {
          200: {
            description:
              'Audience-restricted access token and optional ID token; for token exchange, the delegated access token with issued_token_type',
          },
          400: err400,
          401: err401,
          429: err429,
        },
      },
    },
    // ── Health ──
    '/api/v1/health': {
      get: {
        tags: ['Health'],
        summary: 'Compatibility dependency health check',
        operationId: 'getHealth',
        responses: success({
          type: 'object',
          properties: {
            status: { type: 'string' },
            timestamp: { type: 'string' },
            authLimitsRelaxed: {
              type: 'boolean',
              description:
                'True while RELAX_AUTH_LIMITS testing mode raises sign-in throttles and disables failure lockout',
            },
            checks: { type: 'array', items: { type: 'object' } },
          },
        }),
      },
    },
    '/api/v1/health/live': {
      get: {
        tags: ['Health'],
        summary: 'Dependency-free liveness check',
        operationId: 'getHealthLive',
        responses: success({
          type: 'object',
          properties: {
            status: { type: 'string' },
            timestamp: { type: 'string' },
            authLimitsRelaxed: {
              type: 'boolean',
              description:
                'True while RELAX_AUTH_LIMITS testing mode raises sign-in throttles and disables failure lockout',
            },
            checks: { type: 'array', items: { type: 'object' } },
          },
        }),
      },
    },
    '/api/v1/health/ready': {
      get: {
        tags: ['Health'],
        summary: 'Readiness check for SQLite and Redis',
        operationId: 'getHealthReady',
        responses: success({
          type: 'object',
          properties: {
            status: { type: 'string' },
            timestamp: { type: 'string' },
            authLimitsRelaxed: {
              type: 'boolean',
              description:
                'True while RELAX_AUTH_LIMITS testing mode raises sign-in throttles and disables failure lockout',
            },
            checks: { type: 'array', items: { type: 'object' } },
          },
        }),
      },
    },
    '/api/v1/health/dependencies': {
      get: {
        tags: ['Health'],
        summary: 'Dependency health check for SQLite and Redis',
        operationId: 'getHealthDependencies',
        responses: success({
          type: 'object',
          properties: {
            status: { type: 'string' },
            timestamp: { type: 'string' },
            authLimitsRelaxed: {
              type: 'boolean',
              description:
                'True while RELAX_AUTH_LIMITS testing mode raises sign-in throttles and disables failure lockout',
            },
            checks: { type: 'array', items: { type: 'object' } },
          },
        }),
      },
    },

    // ── Auth ──
    '/api/v1/auth/login': {
      post: {
        tags: ['Auth'],
        summary: 'Login with username and password',
        operationId: 'login',
        parameters: [
          {
            name: 'X-Oathweave-Browser',
            in: 'header',
            required: false,
            schema: { type: 'string', enum: ['true'] },
            description:
              'Opt into the approved-origin server-owned SSO session. Native access and refresh credentials are omitted from this response.',
          },
        ],
        requestBody: jsonBody(ref('LoginRequest')),
        responses: {
          ...success(
            {
              type: 'object',
              properties: {
                accessToken: { type: 'string' },
                refreshToken: { type: 'string' },
                expiresIn: { type: 'number' },
              },
            },
            'Native login returns credentials. Browser SSO mode returns a server-owned cookie and public profile without native access/refresh tokens.',
          ),
          400: err400,
          401: err401,
        },
      },
    },
    '/api/v1/auth/refresh': {
      post: {
        tags: ['Auth'],
        summary: 'Refresh access token',
        operationId: 'refreshToken',
        requestBody: jsonBody(ref('RefreshRequest')),
        responses: {
          ...success({
            type: 'object',
            properties: {
              accessToken: { type: 'string' },
              refreshToken: { type: 'string' },
              expiresIn: { type: 'number' },
            },
          }),
          401: err401,
        },
      },
    },
    '/api/v1/auth/logout': {
      post: {
        tags: ['Auth'],
        summary: 'Logout and revoke session',
        operationId: 'logout',
        security: [{ BearerAuth: [] }],
        responses: success({
          type: 'object',
          properties: { message: { type: 'string' } },
        }),
      },
    },
    '/api/v1/auth/me': {
      get: {
        tags: ['Auth'],
        summary: 'Get current authenticated user profile',
        operationId: 'getMe',
        security: [{ BearerAuth: [] }],
        responses: { ...success(ref('User')), 401: err401 },
      },
    },
    '/api/v1/auth/password': {
      post: {
        tags: ['Auth'],
        summary: 'Change password',
        operationId: 'changePassword',
        security: [{ BearerAuth: [] }],
        requestBody: jsonBody(ref('ChangePasswordRequest')),
        responses: {
          ...success({
            type: 'object',
            properties: { message: { type: 'string' } },
          }),
          400: err400,
          401: err401,
        },
      },
    },
    '/api/v1/auth/public-key': {
      get: {
        tags: ['Auth'],
        summary: 'Get JWT RS256 public key (PEM)',
        operationId: 'getPublicKey',
        responses: success({
          type: 'object',
          properties: { publicKey: { type: 'string' } },
        }),
      },
    },
    '/api/v1/auth/mfa/setup': {
      post: {
        tags: ['Auth'],
        summary: 'Initialize TOTP MFA setup',
        operationId: 'mfaSetup',
        security: [{ BearerAuth: [] }],
        responses: {
          ...success({
            type: 'object',
            required: ['secret', 'qrUri', 'qrDataUrl'],
            properties: {
              secret: { type: 'string' },
              qrUri: { type: 'string' },
              qrDataUrl: { type: 'string' },
            },
          }),
          401: err401,
        },
      },
    },
    '/api/v1/auth/mfa/verify': {
      post: {
        tags: ['Auth'],
        summary: 'Verify TOTP code to enable MFA',
        operationId: 'mfaVerify',
        security: [{ BearerAuth: [] }],
        requestBody: jsonBody(ref('MfaVerifyRequest')),
        responses: {
          ...success({
            type: 'object',
            required: ['message', 'backupCodes'],
            properties: {
              message: { type: 'string' },
              backupCodes: { type: 'array', items: { type: 'string' } },
            },
          }),
          400: err400,
          401: err401,
        },
      },
    },
    '/api/v1/auth/mfa/challenge': {
      post: {
        tags: ['Auth'],
        summary: 'Complete MFA challenge during login',
        operationId: 'mfaChallenge',
        requestBody: jsonBody(ref('MfaChallengeRequest')),
        responses: {
          ...success({
            type: 'object',
            properties: {
              accessToken: { type: 'string' },
              refreshToken: { type: 'string' },
              expiresIn: { type: 'number' },
            },
          }),
          400: err400,
          401: err401,
        },
      },
    },
    '/api/v1/auth/mfa/disable': {
      post: {
        tags: ['Auth'],
        summary: 'Disable MFA for current user',
        operationId: 'mfaDisable',
        security: [{ BearerAuth: [] }],
        requestBody: jsonBody(ref('MfaDisableRequest')),
        responses: {
          ...success({
            type: 'object',
            properties: { message: { type: 'string' } },
          }),
          400: err400,
          401: err401,
        },
      },
    },

    // ── Users ──
    '/api/v1/users': {
      get: {
        tags: ['Users'],
        summary: 'List users',
        operationId: 'listUsers',
        security: [{ BearerAuth: [] }],
        parameters: [
          qp('page', 'Page number', false, { type: 'integer', default: 1 }),
          qp('limit', 'Items per page', false, {
            type: 'integer',
            default: 50,
          }),
          qp('search', 'Search by username or email'),
          qp('status', 'Filter by status'),
        ],
        responses: {
          ...success({
            type: 'object',
            properties: {
              users: { type: 'array', items: ref('User') },
              total: { type: 'integer' },
            },
          }),
          401: err401,
          403: err403,
        },
      },
      post: {
        tags: ['Users'],
        summary: 'Create user',
        operationId: 'createUser',
        security: [{ BearerAuth: [] }],
        requestBody: jsonBody(ref('CreateUserRequest')),
        responses: {
          ...created(ref('User')),
          400: err400,
          401: err401,
          403: err403,
          409: err409,
        },
      },
    },
    '/api/v1/users/{id}': {
      get: {
        tags: ['Users'],
        summary: 'Get user by ID',
        operationId: 'getUser',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'User ID')],
        responses: { ...success(ref('User')), 401: err401, 404: err404 },
      },
      patch: {
        tags: ['Users'],
        summary: 'Update user',
        operationId: 'updateUser',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'User ID')],
        requestBody: jsonBody(ref('UpdateUserRequest')),
        responses: {
          ...success(ref('User')),
          400: err400,
          401: err401,
          403: err403,
          404: err404,
        },
      },
      delete: {
        tags: ['Users'],
        summary: 'Delete user',
        operationId: 'deleteUser',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'User ID')],
        responses: {
          ...success({
            type: 'object',
            properties: { message: { type: 'string' } },
          }),
          401: err401,
          403: err403,
          404: err404,
        },
      },
    },
    '/api/v1/users/{id}/roles': {
      post: {
        tags: ['Users'],
        summary: 'Assign roles to user',
        operationId: 'assignRoles',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'User ID')],
        requestBody: jsonBody(ref('AssignRolesRequest')),
        responses: {
          ...success(ref('User')),
          400: err400,
          401: err401,
          403: err403,
          404: err404,
        },
      },
    },
    '/api/v1/users/{id}/rotate-password': {
      post: {
        tags: ['Users'],
        summary: 'Rotate and store a user password',
        operationId: 'rotateUserPassword',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'User ID')],
        requestBody: jsonBody(ref('RotatePasswordRequest')),
        responses: {
          ...success({
            type: 'object',
            properties: { success: { type: 'boolean' } },
          }),
          400: err400,
          401: err401,
          403: err403,
          404: err404,
        },
      },
    },

    // ── Roles ──
    '/api/v1/roles': {
      get: {
        tags: ['Roles'],
        summary: 'List roles',
        operationId: 'listRoles',
        security: [{ BearerAuth: [] }],
        responses: {
          ...success({
            type: 'object',
            properties: { roles: { type: 'array', items: ref('Role') } },
          }),
          401: err401,
        },
      },
      post: {
        tags: ['Roles'],
        summary: 'Create role',
        operationId: 'createRole',
        security: [{ BearerAuth: [] }],
        requestBody: jsonBody(ref('CreateRoleRequest')),
        responses: {
          ...created(ref('Role')),
          400: err400,
          401: err401,
          403: err403,
          409: err409,
        },
      },
    },
    '/api/v1/roles/{id}': {
      get: {
        tags: ['Roles'],
        summary: 'Get role by ID',
        operationId: 'getRole',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'Role ID')],
        responses: { ...success(ref('Role')), 401: err401, 404: err404 },
      },
      patch: {
        tags: ['Roles'],
        summary: 'Update role',
        operationId: 'updateRole',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'Role ID')],
        requestBody: jsonBody(ref('UpdateRoleRequest')),
        responses: {
          ...success(ref('Role')),
          400: err400,
          401: err401,
          403: err403,
          404: err404,
        },
      },
      delete: {
        tags: ['Roles'],
        summary: 'Delete role',
        operationId: 'deleteRole',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'Role ID')],
        responses: {
          ...success({
            type: 'object',
            properties: { message: { type: 'string' } },
          }),
          401: err401,
          403: err403,
          404: err404,
        },
      },
    },

    // ── Service Accounts ──
    '/api/v1/service-accounts': {
      get: {
        tags: ['Service Accounts'],
        summary: 'List service accounts',
        operationId: 'listServiceAccounts',
        security: [{ BearerAuth: [] }],
        responses: {
          ...success({
            type: 'object',
            properties: {
              serviceAccounts: { type: 'array', items: ref('ServiceAccount') },
            },
          }),
          401: err401,
        },
      },
      post: {
        tags: ['Service Accounts'],
        summary: 'Create service account',
        operationId: 'createServiceAccount',
        security: [{ BearerAuth: [] }],
        requestBody: jsonBody(ref('CreateServiceAccountRequest')),
        responses: {
          ...created(ref('ServiceAccount')),
          400: err400,
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/service-accounts/{id}': {
      patch: {
        tags: ['Service Accounts'],
        summary: 'Update service account',
        operationId: 'updateServiceAccount',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'Service account ID')],
        requestBody: jsonBody(ref('UpdateServiceAccountRequest')),
        responses: {
          ...success(ref('ServiceAccount')),
          400: err400,
          401: err401,
          403: err403,
          404: err404,
        },
      },
      delete: {
        tags: ['Service Accounts'],
        summary: 'Delete service account',
        operationId: 'deleteServiceAccount',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'Service account ID')],
        responses: {
          ...success({
            type: 'object',
            properties: { message: { type: 'string' } },
          }),
          401: err401,
          403: err403,
          404: err404,
        },
      },
    },
    '/api/v1/service-accounts/{id}/rotate': {
      post: {
        tags: ['Service Accounts'],
        summary: 'Rotate API key for service account',
        operationId: 'rotateServiceAccountKey',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'Service account ID')],
        responses: {
          ...success({
            type: 'object',
            properties: {
              apiKey: { type: 'string' },
              message: { type: 'string' },
            },
          }),
          401: err401,
          403: err403,
          404: err404,
        },
      },
    },

    // ── Clients ──
    '/api/v1/clients': {
      get: {
        tags: ['Clients'],
        summary: 'List clients',
        operationId: 'listClients',
        security: [{ BearerAuth: [] }],
        responses: {
          ...success({
            type: 'object',
            properties: { clients: { type: 'array', items: ref('Client') } },
          }),
          401: err401,
        },
      },
      post: {
        tags: ['Clients'],
        summary: 'Create client. A confidential client sent without secret gets a server-generated one, returned once as clientSecret',
        operationId: 'createClient',
        security: [{ BearerAuth: [] }],
        requestBody: jsonBody(ref('CreateClientRequest')),
        responses: {
          ...created({ type: 'object', properties: { client: ref('Client'), clientSecret: { type: 'string', description: 'Only when the server generated the secret; shown once' } } }),
          400: err400,
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/clients/{id}': {
      patch: {
        tags: ['Clients'],
        summary: 'Update client',
        operationId: 'updateClient',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'Client ID')],
        requestBody: jsonBody(ref('UpdateClientRequest')),
        responses: {
          ...success(ref('Client')),
          400: err400,
          401: err401,
          403: err403,
          404: err404,
        },
      },
      delete: {
        tags: ['Clients'],
        summary: 'Delete client',
        operationId: 'deleteClient',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'Client ID')],
        responses: {
          ...success({
            type: 'object',
            properties: { message: { type: 'string' } },
          }),
          401: err401,
          403: err403,
          404: err404,
        },
      },
    },
    '/api/v1/clients/{id}/rotate-secret': {
      post: {
        tags: ['Clients'],
        summary: 'Rotate a confidential client secret. Send no secret (or no body) and the server generates one, returned once as clientSecret',
        operationId: 'rotateClientSecret',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'Client ID')],
        requestBody: { required: false, content: { 'application/json': { schema: ref('RotateClientSecretRequest') } } },
        responses: {
          ...success({
            type: 'object',
            properties: { success: { type: 'boolean' }, clientSecret: { type: 'string', description: 'Only when the server generated the secret; shown once' } },
          }),
          400: err400,
          401: err401,
          403: err403,
          404: err404,
          409: err409,
        },
      },
    },

    // ── Tokens ──
    '/api/v1/tokens/introspect': {
      post: {
        tags: ['Tokens'],
        summary: 'Introspect an access token (RFC 7662): a client sees the tokens issued to it, or any token with iam:tokens:introspect; others answer active:false',
        operationId: 'introspectToken',
        security: [{ BearerAuth: [] }],
        responses: { ...success(ref('TokenInfo')), 401: err401, 429: err429 },
      },
    },

    // ── System Users ──
    '/api/v1/system-users': {
      get: {
        tags: ['System Users'],
        summary: 'List system user mappings',
        operationId: 'listSystemUsers',
        security: [{ BearerAuth: [] }],
        responses: {
          ...success({
            type: 'object',
            properties: {
              systemUsers: { type: 'array', items: { type: 'object' } },
            },
          }),
          401: err401,
        },
      },
      post: {
        tags: ['System Users'],
        summary: 'Create system user mapping',
        operationId: 'createSystemUser',
        security: [{ BearerAuth: [] }],
        requestBody: jsonBody(ref('CreateSystemUserRequest')),
        responses: {
          ...created({ type: 'object' }),
          400: err400,
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/system-users/{id}': {
      patch: {
        tags: ['System Users'],
        summary: 'Update system user mapping',
        operationId: 'updateSystemUser',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'System user mapping ID')],
        requestBody: jsonBody(ref('UpdateSystemUserRequest')),
        responses: {
          ...success({ type: 'object' }),
          400: err400,
          401: err401,
          403: err403,
          404: err404,
        },
      },
      delete: {
        tags: ['System Users'],
        summary: 'Delete system user mapping',
        operationId: 'deleteSystemUser',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'System user mapping ID')],
        responses: {
          ...success({
            type: 'object',
            properties: { success: { type: 'boolean' } },
          }),
          401: err401,
          403: err403,
          404: err404,
        },
      },
    },

    // ── Audit ──
    '/api/v1/audit': {
      get: {
        tags: ['Audit'],
        summary: 'Query audit events',
        operationId: 'queryAuditEvents',
        security: [{ BearerAuth: [] }],
        parameters: [
          qp('page', 'Page number', false, { type: 'integer', default: 1 }),
          qp('limit', 'Items per page', false, {
            type: 'integer',
            default: 50,
          }),
          qp('category', 'Filter by category'),
          qp('actorId', 'Filter by actor ID'),
          qp('outcome', 'Filter by outcome'),
          qp('eventType', 'Filter by event type'),
          qp('from', 'Start date (ISO 8601)'),
          qp('to', 'End date (ISO 8601)'),
        ],
        responses: {
          ...success({
            type: 'object',
            properties: {
              events: { type: 'array', items: ref('AuditEvent') },
              total: { type: 'integer' },
            },
          }),
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/audit/stats': {
      get: {
        tags: ['Audit'],
        summary: 'Get audit statistics (last 30 days)',
        operationId: 'getAuditStats',
        security: [{ BearerAuth: [] }],
        responses: {
          ...success({
            type: 'object',
            properties: {
              totalEvents: { type: 'integer' },
              successCount: { type: 'integer' },
              failureCount: { type: 'integer' },
              deniedCount: { type: 'integer' },
              byCategory: {
                type: 'object',
                additionalProperties: { type: 'integer' },
              },
            },
          }),
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/audit/export': {
      get: {
        tags: ['Audit'],
        summary: 'Export audit events as CSV, JSON, or syslog CEF',
        operationId: 'exportAuditEvents',
        security: [{ BearerAuth: [] }],
        parameters: [
          qp('format', 'Export format', false, {
            type: 'string',
            enum: ['csv', 'json', 'syslog'],
            default: 'csv',
          }),
          qp('from', 'Start date (ISO 8601)'),
          qp('to', 'End date (ISO 8601)'),
          qp('category', 'Filter by category'),
          qp('outcome', 'Filter by outcome'),
        ],
        responses: {
          200: {
            description: 'Export file download',
            content: {
              'text/csv': { schema: { type: 'string' } },
              'application/json': { schema: { type: 'object' } },
              'text/plain': { schema: { type: 'string' } },
            },
          },
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/audit/stream': {
      get: {
        tags: ['Audit'],
        summary: 'SSE live tail of audit events',
        description: 'Starts at the current end of the log and sends each new event once, in (timestamp, id) order, as a `data:` line with the event as JSON. To resume after a reconnect, send the `id` of the last event received in `Last-Event-ID`; an unknown ID starts at the current end. Polling stops when the client disconnects.',
        operationId: 'streamAuditEvents',
        security: [{ BearerAuth: [] }],
        parameters: [{ name: 'Last-Event-ID', in: 'header', required: false, description: 'The `id` of the last event received; the stream resumes after it', schema: { type: 'string', maxLength: 64 } }],
        responses: {
          200: {
            description: 'Server-Sent Events stream',
            content: { 'text/event-stream': { schema: { type: 'string' } } },
          },
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/audit/ingest': {
      post: {
        tags: ['Audit'],
        summary: 'Ingest audit events from IAM agent',
        operationId: 'ingestAuditEvents',
        security: [{ AgentToken: [] }],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: { type: 'array', items: { type: 'object' } },
            },
          },
        },
        responses: {
          ...success({
            type: 'object',
            properties: { ingested: { type: 'integer' } },
          }),
          401: err401,
        },
      },
    },

    // ── Password Policy ──
    '/api/v1/password-policy': {
      get: {
        tags: ['Password Policy'],
        summary: 'Get active password policy',
        operationId: 'getPasswordPolicy',
        security: [{ BearerAuth: [] }],
        responses: { ...success(ref('PasswordPolicy')), 401: err401 },
      },
      patch: {
        tags: ['Password Policy'],
        summary: 'Update password policy (admin only)',
        operationId: 'updatePasswordPolicy',
        security: [{ BearerAuth: [] }],
        requestBody: jsonBody({
          type: 'object',
          properties: {
            minLength: { type: 'integer' },
            requireUppercase: { type: 'boolean' },
            maxAgeDays: { type: 'integer' },
            historyCount: { type: 'integer' },
          },
        } as unknown as ReturnType<typeof ref>),
        responses: {
          ...success(ref('PasswordPolicy')),
          400: err400,
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/password-policy/strength': {
      post: {
        tags: ['Password Policy'],
        summary: 'Check password strength score',
        operationId: 'checkPasswordStrength',
        requestBody: jsonBody({
          type: 'object',
          properties: { password: { type: 'string' } },
          required: ['password'],
        } as unknown as ReturnType<typeof ref>),
        responses: {
          ...success({
            type: 'object',
            properties: {
              score: { type: 'integer' },
              label: { type: 'string' },
            },
          }),
        },
      },
    },
  }

  Object.assign(paths, {
    '/api/v1/auth/forgot-password': {
      post: {
        tags: ['Auth'],
        operationId: 'requestPasswordRecovery',
        summary:
          'Queue private out-of-band recovery; identical public responses for existing and unknown accounts',
        requestBody: jsonBody(ref('ForgotPasswordRequest')),
        responses: {
          200: { description: 'Recovery request queued' },
          503: { description: 'Recovery delivery is unavailable' },
        },
      },
    },
    '/api/v1/auth/reset-password': {
      post: {
        tags: ['Auth'],
        operationId: 'resetPassword',
        summary:
          'Consume an expiring one-use reset token and revoke prior sessions, refresh tokens and authorization codes',
        requestBody: jsonBody(ref('ResetPasswordRequest')),
        responses: {
          200: { description: 'Password replaced; sign in again' },
          400: err400,
        },
      },
    },
    '/api/v1/auth/mfa/status': {
      get: {
        tags: ['Auth'],
        operationId: 'getOwnMfaStatus',
        security: [{ BearerAuth: [] }],
        responses: { ...success(ref('MfaStatus')), 401: err401 },
      },
    },
    '/api/v1/auth/mfa/recovery-codes': {
      post: {
        tags: ['Auth'],
        operationId: 'replaceRecoveryCodes',
        summary:
          'Replace recovery codes after recent interactive authentication; plaintext is shown once',
        security: [{ BearerAuth: [] }],
        responses: {
          ...success(ref('RecoveryCodes')),
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/auth/step-up/options': {
      post: {
        tags: ['Auth'],
        operationId: 'stepUpPasskeyOptions',
        security: [{ BrowserSession: [] }, { BearerAuth: [] }],
        responses: {
          ...success(ref('PasskeyOptionsResponse')),
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/auth/step-up': {
      post: {
        tags: ['Auth'],
        operationId: 'completeStepUp',
        summary:
          'Re-authenticate the current session: the password and an enabled MFA method, or a user-verified passkey of the same user alone (from step-up/options). 400 PASSWORD_REQUIRED for a passkey alone when IAM_PASSWORDLESS_PASSKEYS=false',
        security: [{ BrowserSession: [] }, { BearerAuth: [] }],
        requestBody: jsonBody(ref('StepUpRequest')),
        responses: {
          200: { description: 'Session re-authenticated' },
          400: err400,
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/mfa/webauthn/options': {
      get: {
        tags: ['Auth'],
        operationId: 'registerPasskeyOptions',
        security: [{ BearerAuth: [] }],
        responses: {
          ...success(ref('PasskeyOptionsResponse')),
          401: err401,
          403: err403,
        },
      },
    },
    '/api/v1/mfa/webauthn/register': {
      post: {
        tags: ['Auth'],
        operationId: 'registerPasskey',
        security: [{ BearerAuth: [] }],
        requestBody: jsonBody(ref('PasskeyRegisterRequest')),
        responses: {
          200: { description: 'Passkey registered. The first authentication factor also returns its one-time recovery codes in backupCodes (empty otherwise).' },
          400: err400,
          403: err403,
        },
      },
    },
    '/api/v1/mfa/webauthn/authenticate-options': {
      get: {
        tags: ['Auth'],
        operationId: 'nativePasskeyAuthenticationOptions',
        summary:
          'Native compatibility; browsers use POST to keep challenge credentials out of URLs',
        parameters: [
          {
            name: 'mfaToken',
            in: 'query',
            required: true,
            schema: { type: 'string' },
          },
        ],
        responses: { ...success(ref('PasskeyOptionsResponse')), 401: err401 },
      },
      post: {
        tags: ['Auth'],
        operationId: 'passkeyAuthenticationOptions',
        requestBody: jsonBody(ref('PasskeyAuthenticationOptionsRequest')),
        responses: { ...success(ref('PasskeyOptionsResponse')), 401: err401 },
      },
    },
    '/api/v1/mfa/webauthn/authenticate': {
      post: {
        tags: ['Auth'],
        operationId: 'authenticatePasskey',
        summary:
          'Verify a single-use MFA ceremony; browser opt-in returns only an HttpOnly SSO session',
        requestBody: jsonBody(ref('PasskeyAuthenticationRequest')),
        responses: {
          200: {
            description:
              'Authenticated; native token response or browser session',
          },
          400: err400,
          401: err401,
        },
      },
    },
    '/api/v1/mfa/webauthn/credentials': {
      get: {
        tags: ['Auth'],
        operationId: 'listOwnPasskeys',
        security: [{ BearerAuth: [] }],
        responses: {
          ...success({
            type: 'object',
            properties: {
              data: { type: 'array', items: ref('PasskeyCredential') },
            },
            required: ['data'],
          }),
          401: err401,
        },
      },
    },
    '/api/v1/mfa/webauthn/credentials/{id}': {
      delete: {
        tags: ['Auth'],
        operationId: 'deleteOwnPasskey',
        security: [{ BearerAuth: [] }],
        parameters: [pp('id', 'Passkey record identifier')],
        responses: {
          200: { description: 'Passkey removed' },
          401: err401,
          403: err403,
          404: err404,
        },
      },
    },
  })

  paths['/api/v1/enrollments'] = {
    get: { tags: ['Service Accounts'], summary: 'List explicitly coordinated identities for this installation', security: [{ BearerAuth: [] }], responses: { ...success(ref('EnrollmentInventory')), 401: err401, 403: err403, 503: { description: 'Enrollment APIs unconfigured' } } },
    post: { tags: ['Service Accounts'], summary: 'Durably enroll an explicitly scoped technical identity across product-owned APIs', security: [{ BearerAuth: [] }], requestBody: jsonBody(ref('EnrollmentRequest')), responses: { ...created(ref('EnrollmentResult')), 207: { description: 'Partial or unknown outcome; retry exact operation and policy', content: { 'application/json': { schema: ref('EnrollmentResult') } } }, 401: err401, 403: err403, 409: { description: 'Immutable policy, owner or lease conflict' }, 410: { description: 'Receipt unavailable; explicit review required' } } },
  }
  for (const action of ['rotate','disable']) paths[`/api/v1/enrollments/{actorId}/${action}`] = { post: { tags: ['Service Accounts'], summary: `Durably ${action} linked native identities without replacing product IDs`, security: [{ BearerAuth: [] }], parameters: [pp('actorId','Explicit enrollment ID')], requestBody: jsonBody(ref('EnrollmentLifecycleRequest')), responses: { ...success(ref('EnrollmentResult')), 207: { description: 'Incomplete operation; inspect and retry its existing ID', content: { 'application/json': { schema: ref('EnrollmentResult') } } }, 401: err401, 403: err403, 409: { description: 'Enrollment, policy or operation conflict' }, 410: { description: 'Receipt expired or acknowledged' } } } }
  paths['/api/v1/enrollments/{actorId}/operations/{operationId}'] = { get: { tags: ['Service Accounts'], summary: 'Recover an owned unexpired operation receipt', security: [{ BearerAuth: [] }], parameters: [pp('actorId','Explicit enrollment ID'),pp('operationId','Durable operation ID')], responses: { ...success(ref('EnrollmentResult')), 401: err401, 403: err403, 404: { description: 'Owned operation not found' } } } }
  paths['/api/v1/enrollments/{actorId}/operations/{operationId}/resume'] = { post: { tags: ['Service Accounts'], summary: 'Explicitly resume the same durable operation and immutable policy; never replay migrated unknown outcomes', security: [{ BearerAuth: [] }], parameters: [pp('actorId','Explicit enrollment ID'),pp('operationId','Existing durable operation ID')], responses: { ...success(ref('EnrollmentResult')), 207: { description: 'Operation remains incomplete' }, 401: err401, 403: err403, 409: { description: 'Legacy review, lease or policy conflict' } } } }
  paths['/api/v1/enrollments/{actorId}/operations/{operationId}/receipt'] = { delete: { tags: ['Service Accounts'], summary: 'Acknowledge all product and coordinator receipts without changing credentials', security: [{ BearerAuth: [] }], parameters: [pp('actorId','Explicit enrollment ID'),pp('operationId','Durable operation ID')], responses: { ...success({ type: 'object', properties: { ok: { type: 'boolean' } } }), 401: err401, 403: err403, 409: { description: 'Owned completed operation required' } } } }
  paths['/api/v1/enrollments/{actorId}/receipt'] = Object.fromEntries(['get','delete'].map(method => [method, { tags: ['Service Accounts'], summary: method === 'get' ? 'Recover an explicitly migrated legacy enrollment receipt before its original expiry' : 'Acknowledge an owned legacy enrollment receipt', security: [{ BearerAuth: [] }], parameters: [pp('actorId','Explicit migrated actor ID')], responses: { ...success(method === 'get' ? ref('LegacyEnrollmentReceipt') : { type: 'object' }), 401: err401, 403: err403, 410: { description: 'Original legacy receipt expired or acknowledged' } } }]))
  paths['/api/v1/enrollments/installations'] = { get: { tags: ['Service Accounts'], summary: 'List only explicitly authorized installation namespace identifiers; no endpoint configuration is exposed', security: [{ BearerAuth: [] }], responses: { ...success(ref('EnrollmentInstallations')), 401: err401, 403: err403 } } }
  for (const [path,item] of Object.entries(paths)) if (path.startsWith('/api/v1/enrollments') && path !== '/api/v1/enrollments/installations') for (const operation of Object.values(item as Record<string,{parameters?:unknown[]}>)) operation.parameters = [...(operation.parameters ?? []), qp('installationId','Exact installation namespace; mandatory when this authority coordinates multiple installations',false,{type:'string',pattern:'^[a-z0-9][a-z0-9-]{0,63}$'})]
  const installationBase = '/api/v1/installations'
  const agentId = pp('id', 'Agent server ID')
  const installationTags = ['Installations']
  const installationSecurity = [{ BearerAuth: [] }]
  const signedLink = Object.values(LINK_HEADERS).map(name => ({
    name, in: 'header', required: true, schema: { type: 'string' },
  }))
  const proof = z.strictObject({ timestamp: z.string(), nonce: z.string(), signature: z.string() })
  const textMap = z.record(z.string(), z.string())
  const linkedInstallation = zod(z.object({
    id: z.string(), kind: z.literal('agents'), origin: z.url(), ca: z.string(), status: z.enum(LINKED_INSTALLATION_STATUSES),
    products: z.array(z.string()), keyId: z.string(), keyFingerprint: z.string(), linkProtocol: z.number().int(),
    registryRecordId: z.string(), createdAt: z.iso.datetime(), updatedAt: z.iso.datetime(),
  }))
  const inputSchema = (schema: ZodType) => ({ required: true, content: { 'application/json': { schema: zod(schema) } } })
  const linkedResult = { ...success(linkedInstallation), 400: err400, 401: err401, 403: err403, 404: err404, 409: err409 }

  paths[installationBase] = { get: {
    tags: installationTags, summary: 'List the tenant’s Agent server links', security: installationSecurity,
    parameters: [qp('status', 'Optional link status', false, { type: 'string', enum: LINKED_INSTALLATION_STATUSES }),
      qp('cursor', 'Continue after this Agent server ID', false)],
    responses: { ...success({ type: 'object', required: ['data', 'nextCursor'], properties: {
      data: { type: 'array', items: linkedInstallation }, nextCursor: { type: 'string', nullable: true },
    } }), 400: err400, 401: err401, 403: err403 },
  } }
  paths[installationBase + '/join-tokens'] = { post: {
    tags: installationTags, summary: 'Issue a single-use Agent server join token to a recent Ops operator',
    security: installationSecurity, responses: { ...created(zod(z.object({ token: z.string(), expiresAt: z.iso.datetime() }))),
      401: err401, 403: err403, 503: { description: 'Agent server linking is unconfigured' } },
  } }
  paths[installationBase + '/join'] = { post: {
    tags: installationTags, summary: 'Submit a signed join request for operator approval',
    requestBody: inputSchema(z.strictObject({
      linkProtocol: z.literal(1), token: z.string(), serverId: z.string(), origin: z.url(), publicKey: z.string(),
      products: z.array(z.string()), ca: z.string(), clientSecretHashes: textMap, proof,
    })),
    responses: { 202: { description: 'The Agent server is pending operator approval', content: { 'application/json': { schema: linkedInstallation } } },
      400: err400, 401: err401, 409: err409, 429: err429 },
  } }
  for (const action of ['approve', 'suspend', 'resume', 'revoke']) paths[`${installationBase}/{id}/${action}`] = { post: {
    tags: installationTags, summary: `${action} an Agent server link as a recent Ops operator`,
    parameters: [agentId], security: installationSecurity,
    ...(action === 'approve' ? { requestBody: inputSchema(z.strictObject({ keyFingerprint: z.string().max(64) })) } : {}),
    responses: linkedResult,
  } }
  paths[installationBase + '/{id}/browser-callback'] = { put: {
    tags: installationTags, summary: 'Enable or disable the issuer-origin callback for the reviewed active Agent link as a recent Ops operator',
    parameters: [agentId], security: installationSecurity,
    requestBody: inputSchema(z.strictObject({ keyFingerprint: z.string().max(64), redirectUri: z.url().max(2048), enabled: z.boolean() })),
    responses: { ...success(zod(z.object({ installationId: z.string(), clientId: z.string(), redirectUri: z.url(), enabled: z.boolean() }))),
      400: err400, 401: err401, 403: err403, 409: err409 },
  } }
  paths['/api/v1/mfa/webauthn/related-origins'] = { get: {
    tags: ['WebAuthn'], summary: 'Publish the exact related origin served at the WebAuthn relying party’s well-known URL',
    responses: { ...success(zod(z.strictObject({ origins: z.array(z.url()).length(1) }))), 404: err404 },
  } }
  paths[installationBase + '/self'] = { get: {
    tags: installationTags, summary: 'Read this Agent server’s pending receipt or active link document', parameters: signedLink,
    responses: { ...success(zod(z.object({
      linkProtocol: z.literal(1), serverId: z.string(), issuer: z.url(), endpoints: textMap, audiences: textMap, clientIds: textMap,
      registry: z.object({ recordId: z.string(), url: z.url().optional() }),
    }))), 202: { description: 'The signed Agent server is pending operator approval', content: {
      'application/json': { schema: zod(z.object({ id: z.string(), keyId: z.string(), status: z.literal('pending') })) },
    } }, 400: err400, 401: err401 },
  } }
  paths[installationBase + '/self/registry-token'] = { post: {
    tags: installationTags, summary: 'Issue a scoped Registry writer token to the signed active Agent server', parameters: signedLink,
    responses: { ...success(zod(z.object({ access_token: z.string(), token_type: z.literal('Bearer'), expires_in: z.number().int() }))), 400: err400, 401: err401 },
  } }
  paths[installationBase + '/self/rotate-key'] = { post: {
    tags: installationTags, summary: 'Rotate the signed Agent server link key with proof of the new key', parameters: signedLink,
    requestBody: inputSchema(z.strictObject({ publicKey: z.string(), proof })), responses: linkedResult,
  } }
  paths[installationBase + '/self/rotate-secret'] = { post: {
    tags: installationTags, summary: 'Rotate one Agent product credential by hash', parameters: signedLink,
    requestBody: inputSchema(z.strictObject({ product: z.string(), sha256: z.string().regex(/^[a-f0-9]{64}$/) })),
    responses: { 204: { description: 'Product secret hash updated' }, 400: err400, 401: err401, 409: err409 },
  } }
  paths[installationBase + '/self/leave'] = { post: {
    tags: installationTags, summary: 'Retire the signed Agent server link', parameters: signedLink,
    responses: { 204: { description: 'Agent server link retired' }, 401: err401, 409: err409 },
  } }
  const roleAssignment = z.strictObject({ userId: z.string(), roleId: z.string() })
  const accessMode = z.enum(['explicit', 'tenant-wide'])
  paths[installationBase + '/{id}/access'] = { get: {
    tags: installationTags, summary: 'Read the signed-in person’s current permissions for one Agent server',
    parameters: [agentId], security: installationSecurity,
    responses: { ...success(zod(z.object({ id: z.string(), permissions: z.array(z.string()) }))), 401: err401, 403: err403, 404: err404 },
  } }
  paths[installationBase + '/{id}/roles'] = {
    get: { tags: installationTags, summary: 'List role assignments for one Agent server', security: installationSecurity,
      parameters: [agentId, qp('cursor', 'Continue after this assignment cursor', false)],
      responses: { ...success(zod(z.object({ accessMode, assignments: z.array(roleAssignment), nextCursor: z.string().nullable() }))), 401: err401, 403: err403, 404: err404 } },
    put: { tags: installationTags, summary: 'Assign an existing role within one Agent server', security: installationSecurity,
      parameters: [agentId], requestBody: inputSchema(roleAssignment), responses: { 204: { description: 'Assignment now exists' }, 400: err400, 401: err401, 403: err403, 404: err404 } },
  }
  paths[installationBase + '/{id}/roles/{userId}/{roleId}'] = { delete: {
    tags: installationTags, summary: 'Remove one Agent server role assignment', security: installationSecurity,
    parameters: [agentId, pp('userId', 'User ID'), pp('roleId', 'Role ID')],
    responses: { 204: { description: 'Assignment removed' }, 400: err400, 401: err401, 403: err403 },
  } }
  paths[installationBase + '/{id}/access-mode'] = { put: {
    tags: installationTags, summary: 'Set explicit access or preserve tenant-wide grants during a conversion', security: installationSecurity,
    parameters: [agentId], requestBody: inputSchema(z.strictObject({ accessMode })),
    responses: { 204: { description: 'Installation access mode updated' }, 400: err400, 401: err401, 403: err403, 404: err404 },
  } }

  const oauthForm = (properties: Record<string, unknown>, required: string[]) => ({
    required: true,
    content: { 'application/x-www-form-urlencoded': { schema: { type: 'object', properties, required } } },
  })
  const clientCredentials = {
    client_id: { type: 'string', description: 'Required unless sent as the HTTP Basic username' },
    client_secret: { type: 'string', description: 'client_secret_post; or send HTTP Basic (client_secret_basic)' },
  }
  paths['/api/v1/oauth/revoke'] = { post: {
    tags: ['Auth'], operationId: 'oauthRevoke',
    summary: 'RFC 7009 revocation (revocation_endpoint). A client revokes the tokens issued to it; iam:tokens:revoke reaches others. A public client is identified by client_id',
    requestBody: oauthForm({ token: { type: 'string' }, token_type_hint: { type: 'string', enum: ['access_token', 'refresh_token'] }, ...clientCredentials }, ['token']),
    responses: { 200: { description: 'Revoked, or the token was unknown' }, 400: { description: 'unauthorized_client: the token was issued to another client' }, 401: { description: 'invalid_client' }, 429: err429 },
  } }
  paths['/api/v1/oauth/introspect'] = { post: {
    tags: ['Auth'], operationId: 'oauthIntrospect',
    summary: 'RFC 7662 introspection (introspection_endpoint) for authenticated confidential clients; other clients\' tokens answer active:false unless the caller holds iam:tokens:introspect',
    requestBody: oauthForm({ token: { type: 'string' }, token_type_hint: { type: 'string' }, ...clientCredentials }, ['token']),
    responses: { ...success(ref('TokenInfo')), 401: { description: 'invalid_client' }, 429: err429 },
  } }
  for (const method of ['get', 'post'] as const) {
    const parameters = method === 'get'
      ? [qp('id_token_hint', 'An id_token this server issued (it may be expired); its sid session is ended', false), qp('client_id', 'Client, when no id_token_hint names it', false), qp('post_logout_redirect_uri', 'Exact registered redirect URI of the client', false), qp('state', 'Returned with the redirect', false)]
      : undefined
    ;((paths['/api/v1/oauth/logout'] ??= {}) as Record<string, unknown>)[method] = {
      tags: ['Auth'], operationId: method === 'get' ? 'endSession' : 'endSessionPost',
      summary: 'OpenID Connect RP-Initiated Logout (end_session_endpoint): ends the id_token_hint session and the browser SSO session',
      ...(parameters ? { parameters } : { requestBody: oauthForm({ id_token_hint: { type: 'string' }, client_id: { type: 'string' }, post_logout_redirect_uri: { type: 'string' }, state: { type: 'string' } }, []) }),
      responses: { 200: { description: 'Signed out; { signedOut } says whether a session ended' }, 302: { description: 'Redirect to post_logout_redirect_uri' }, 400: { description: 'Unknown id_token_hint, mismatched client or unregistered redirect' } },
    }
  }
  paths['/api/v1/auth/sessions'] = { get: {
    tags: ['Auth'], operationId: 'listOwnSessions', summary: 'The caller\'s own active sessions; current marks the calling one', security: [{ BearerAuth: [] }],
    responses: { ...success({ type: 'object', properties: { sessions: { type: 'array', items: { type: 'object' } } } }), 401: err401, 403: err403 },
  } }
  paths['/api/v1/auth/sessions/{id}'] = { delete: {
    tags: ['Auth'], operationId: 'revokeOwnSession', summary: 'End one of the caller\'s own sessions; another user\'s answers 404', security: [{ BearerAuth: [] }],
    parameters: [pp('id', 'Session ID')],
    responses: { ...success({ type: 'object', properties: { success: { type: 'boolean' }, current: { type: 'boolean' } } }), 401: err401, 404: err404 },
  } }
  for (const path of ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server']) paths[path] = { get: {
    tags: ['Auth'], operationId: path.includes('openid') ? 'issuerOpenIdConfiguration' : 'issuerAuthorizationServerMetadata',
    summary: 'Native discovery at the issuer (also under an HTTPS JWT_ISSUER\'s path); the same document as /api/v1/oauth/.well-known/openid-configuration',
    responses: { 200: { description: 'Native discovery metadata' }, 503: { description: 'No IAM_PUBLIC_URL and JWT_ISSUER is not an HTTPS URL' } },
  } }
  paths['/api/v1/mfa/webauthn/passwordless/options'] = { post: {
    tags: ['Auth'], operationId: 'passwordlessPasskeyOptions',
    summary: 'Start a passwordless sign-in: options for a discoverable passkey (user verification required), bound to the returned ceremonyId. 404 when IAM_PASSWORDLESS_PASSKEYS=false',
    responses: { ...success(ref('PasswordlessOptionsResponse')), 404: err404, 429: err429 },
  } }
  paths['/api/v1/mfa/webauthn/passwordless/authenticate'] = { post: {
    tags: ['Auth'], operationId: 'passwordlessPasskeySignIn',
    summary: 'Sign in with the passkey alone. The response is the passkey sign-in response; with X-Oathweave-Browser the browser SSO cookie is set instead of returning tokens',
    requestBody: jsonBody(ref('PasswordlessAuthenticationRequest')),
    responses: { 200: { description: 'Signed in' }, 400: err400, 401: err401, 404: err404, 429: err429 },
  } }
  paths['/api/v1/oauth/device_authorization'] = { post: {
    tags: ['Auth'], operationId: 'deviceAuthorization',
    summary: 'RFC 8628 device authorization request (device_authorization_endpoint) for a client with the urn:ietf:params:oauth:grant-type:device_code grant. The device polls POST /oauth/token with that grant_type and its device_code. 503 without IAM_DEVICE_VERIFICATION_URL',
    requestBody: { required: true, content: { 'application/x-www-form-urlencoded': { schema: { type: 'object', properties: { client_id: { type: 'string' }, client_secret: { type: 'string' }, scope: { type: 'string' } } } } } },
    responses: { 200: { description: 'device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval' }, 400: { description: 'unauthorized_client' }, 401: { description: 'invalid_client' }, 429: err429, 503: { description: 'IAM_DEVICE_VERIFICATION_URL is not set' } },
  } }
  paths['/api/v1/oauth/device'] = {
    get: {
      tags: ['Auth'], operationId: 'describeDeviceAuthorization', summary: 'For a signed-in person: the client and scope a pending user code asks for', security: [{ BearerAuth: [] }],
      parameters: [qp('user_code', 'The code the device shows; case and dashes are ignored', true)],
      responses: { 200: { description: 'userCode, clientId, clientName, clientDescription, scope, expiresAt' }, 401: err401, 404: err404, 429: err429 },
    },
    post: {
      tags: ['Auth'], operationId: 'decideDeviceAuthorization', summary: 'A signed-in person approves or denies a pending device sign-in', security: [{ BearerAuth: [] }],
      requestBody: { required: true, content: { 'application/json': { schema: { type: 'object', required: ['userCode', 'decision'], properties: { userCode: { type: 'string' }, decision: { type: 'string', enum: ['approve', 'deny'] } } } } } },
      responses: { 200: { description: 'Decided' }, 401: err401, 403: err403, 404: err404, 429: err429 },
    },
  }
  paths['/api/v1/oauth/.well-known/openid-configuration'] = { get: {
    tags: ['Auth'], operationId: 'discoverOpenIdConfiguration',
    summary: 'Native discovery by default; select an active registered public browser client for configured interactive metadata',
    parameters: [qp('client_id','Explicit IAM_BROWSER_CLIENT_POLICIES client identifier; never inferred from headers',false,{type:'string',pattern:'^hivexui-[a-z0-9-]+$'})],
    responses: {
      200: { description: 'Without client_id the native discovery document, with endpoints under IAM_PUBLIC_URL (or an HTTPS JWT_ISSUER) and a 5-minute cache; request Host and forwarding headers are never used. With client_id this is BrowserOpenIdConfiguration, with no-store caching.', content: { 'application/json': { schema: { anyOf: [ref('BrowserOpenIdConfiguration'), {type:'object',description:'Retained native discovery metadata',additionalProperties:true}] } } } },
      400: { description: 'Unknown, inactive, non-public, empty or repeated browser client selection' },
      503: { description: 'Without client_id: no IAM_PUBLIC_URL and JWT_ISSUER is not an HTTPS URL. With client_id: the browser issuer, authorization portal and API base are not configured' },
    },
  } }
  const browserResponses: Array<[string,string,string,number]> = [
    ['/users','get','IamUsersResponse',200],['/users','post','IamUserMutationResponse',201],['/users/{id}','patch','IamUserMutationResponse',200],
    ['/roles','get','IamRolesResponse',200],['/roles','post','IamRoleResponse',201],['/roles/{id}','patch','IamRoleResponse',200],
    ['/clients','get','IamClientsResponse',200],['/clients','post','IamClientMutationResponse',201],['/clients/{id}','patch','IamClientMutationResponse',200],
    ['/service-accounts','get','IamServiceAccountsResponse',200],['/service-accounts','post','IamCreatedServiceAccountResponse',201],['/service-accounts/{id}','patch','IamServiceAccountMutationResponse',200],['/service-accounts/{id}/rotate','post','IamRotatedServiceAccountResponse',200],
    ['/system-users','get','IamSystemUsersResponse',200],['/system-users','post','IamSystemUserResponse',201],['/system-users/{id}','patch','IamSystemUserResponse',200],
    ['/sessions','get','IamSessionsResponse',200],['/audit','get','IamAuditResponse',200],['/audit/stats','get','IamAuditStats',200],['/password-policy','get','IamPasswordPolicyResponse',200],['/password-policy','patch','IamPasswordPolicyResponse',200]
  ];
  for(const [path,method,schema,status] of browserResponses){
    const operation=(paths['/api/v1'+path] as Record<string,{responses:Record<number,unknown>}>|undefined)?.[method];
    if(!operation)throw Error('Missing owned browser operation '+method+' '+path);
    operation.responses[status]={description:'Product-owned browser response',content:{'application/json':{schema:ref(schema)}}};
  }
  return {
    openapi: '3.1.0',
    info: {
      title: 'Hive IAM Core API',
      version: IAM_VERSION,
      description:
        'Centralized Identity & Access Management API for the Hive platform. Handles authentication (RS256 JWT), authorization (RBAC), user management, service accounts, audit logging, MFA, and password policies.',
    },
    servers: [
      { url: 'http://localhost:4200', description: 'Local development' },
    ],
    tags,
    components: {
      schemas: componentSchemas,
      securitySchemes: {
        BrowserSession: {
          type: 'apiKey',
          in: 'cookie',
          name: '__Host-oathweave_sso',
          description:
            'Secure HttpOnly browser session; unsafe requests require an allowed Origin',
        },
        BearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
          description:
            'RS256 JWT access token obtained from POST /api/v1/auth/login',
        },
        AgentToken: {
          type: 'apiKey',
          in: 'header',
          name: 'x-agent-token',
          description: 'Shared secret for IAM agent authentication',
        },
        ClientSecret: {
          type: 'apiKey',
          in: 'header',
          name: 'x-client-secret',
          description: 'Client secret for OAuth client authentication',
        },
      },
    },
    paths,
  }
}
