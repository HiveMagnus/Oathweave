import { sha256Hex } from '@hivemagnus/hive-common/secrets'
import { Hono } from 'hono'
import { getCookie, setCookie, deleteCookie } from 'hono/cookie'
import { SignJWT } from 'jose'
import { randomBytes } from 'node:crypto'
import { prisma } from '../db/client.js'
import { authMiddleware } from '../middleware/auth.js'
import { authAttemptSucceeded, rateLimitMiddleware } from '../middleware/rate-limit.js'
import { userTokenGrants } from '../services/effective-grants.js'
import { verifyPassword, hashPassword, verifyAgainstDummyHash } from '../services/password-service.js'
import {
  issueTokenPair,
  rotateRefreshToken,
  revokeRefreshToken,
} from '../services/token-service.js'
import { createSession, revokeSession, revokeUserSessionsInTransaction } from '../services/session-service.js'
import { logAuditEvent } from '../services/audit-service.js'
import {
  generateTotpSecret,
  consumeTotpCode,
  generateBackupCodes,
  verifyBackupCode,
} from '../services/mfa-service.js'
import { getClientIp } from '../utils/ip.js'
import { getPrivateKey, getPublicKeyPem } from '../utils/keys.js'
import { parseBody } from '../utils/validate.js'
import {
  LoginSchema,
  RefreshSchema,
  ChangePasswordSchema,
  MfaVerifySchema,
  MfaChallengeSchema,
  MfaDisableSchema,
  ForgotPasswordSchema,
  ResetPasswordSchema,
} from '../schemas/auth.js'
import { ApiError } from '../types/index.js'
import { env } from '../config/env.js'
import { accountLockActive, authLimitsRelaxed } from '../config/auth-limits.js'
import {
  clearAccountSignInFailures,
  clearSignInFailures,
  recordSignInFailure,
  signInDelay,
  signInThrottleState,
  unknownAccountKey,
} from '../services/sign-in-throttle.js'
import { checkIpAllowlist } from '../utils/ip-allowlist.js'
import {
  getDefaultPolicy,
  isPasswordExpired,
  validatePasswordPolicy,
  checkPasswordHistory,
  recordPasswordHistory,
} from '../services/password-policy-service.js'
import { eventBus } from '../services/event-bus.js'
import { checkBreachedPassword } from '../services/breach-check-service.js'

import { completeStepUp } from '../middleware/step-up.js'
import {
  recoveryOutbox,
  deliverPasswordRecovery,
} from '../services/recovery-delivery.js'
import { policyRegistry } from '../services/policy-registry.js'
import { browserAuthorization } from '../middleware/browser-session.js'
import { StepUpSchema } from '../schemas/auth.js'
import {
  stepUpPasskeyOptions,
  verifyStepUpPasskey,
} from '../services/step-up-mfa.js'
import {
  loginChallengeUser,
  consumeLoginChallenge,
} from '../services/login-challenge.js'
import { requireRecentSession } from '../middleware/recent-session.js'

export const authRouter = new Hono()

// POST /login
authRouter.post(
  '/login',
  rateLimitMiddleware({ keyPrefix: 'rl:login', authAttempt: true, failuresOnly: true }),
  async (c) => {
    const { username, password } = await parseBody(c, LoginSchema)
    const ip = getClientIp(c)
    const userAgent = c.req.header('user-agent')

    const user = await prisma.user.findFirst({
      where: { OR: [{ username }, { email: username }] },
      include: {
        webauthnCredentials: { select: { id: true } },
      },
    })

    // Failed sign-ins are counted per account and client address (services/sign-in-throttle.ts).
    // A name no account matches is counted and slowed the same way, so neither tells them apart.
    const lockoutPolicy = await getDefaultPolicy()
    const accountKey = user ? user.id : unknownAccountKey(username)
    const throttle = await signInThrottleState(accountKey, ip, lockoutPolicy)
    await signInDelay(throttle)

    if (!user) {
      // Same verification cost as a real account, so timing does not reveal unknown usernames.
      await verifyAgainstDummyHash(password)
      await recordSignInFailure(accountKey, ip, lockoutPolicy)
      await logAuditEvent({
        eventType: 'auth.login.failed',
        category: 'AUTHENTICATION',
        actorType: 'USER',
        ipAddress: ip,
        userAgent,
        action: 'login',
        outcome: 'FAILURE',
        detail: { reason: 'user_not_found', username },
        source: 'iam-api',
      })
      throw new ApiError(
        401,
        'INVALID_CREDENTIALS',
        'Invalid username or password',
      )
    }

    // A locked or disabled account is refused after the same password verification a usable
    // account costs, so neither state can be told from a wrong password by timing.
    const valid = await verifyPassword(user.passwordHash, password)

    // An administrator's lock refuses every sign-in.
    if (accountLockActive(user.lockedUntil)) {
      throw new ApiError(
        401,
        'INVALID_CREDENTIALS',
        'Invalid username or password',
      )
    }

    if (!user.active) {
      throw new ApiError(
        401,
        'INVALID_CREDENTIALS',
        'Invalid username or password',
      )
    }

    // This address already failed too often for this account: refused whatever it presents, and
    // answered like a wrong password. Other addresses are not affected.
    if (throttle.blocked) {
      await logAuditEvent({
        eventType: 'auth.login.failed',
        category: 'AUTHENTICATION',
        actorId: user.id,
        actorType: 'USER',
        actorEmail: user.email,
        ipAddress: ip,
        userAgent,
        action: 'login',
        outcome: 'FAILURE',
        detail: { reason: 'too_many_failures' },
        source: 'iam-api',
      })
      throw new ApiError(
        401,
        'INVALID_CREDENTIALS',
        'Invalid username or password',
      )
    }

    if (!valid) {
      // Count the failure against this account from this address. Relaxed mode records nothing,
      // so disabling it cannot refuse on a counter inflated by testing. `failedAttempts` on the
      // account is what administrators see; it no longer locks anything.
      const relaxed = authLimitsRelaxed()
      const failure = await recordSignInFailure(accountKey, ip, lockoutPolicy)
      const attempts = relaxed ? user.failedAttempts + 1 : failure.attempts

      if (!relaxed)
        await prisma.user.update({ where: { id: user.id }, data: { failedAttempts: { increment: 1 } } })

      // Notify when this address becomes refused for the account
      if (failure.blockedUntil) {
        eventBus
          .publish('auth.lockout', {
            userId: user.id,
            email: user.email,
            username: user.username,
            ipAddress: ip,
            userAgent,
            attempts,
            lockedUntil: failure.blockedUntil.toISOString(),
          })
          .catch(() => {})
      }

      await logAuditEvent({
        eventType: 'auth.login.failed',
        category: 'AUTHENTICATION',
        actorId: user.id,
        actorType: 'USER',
        actorEmail: user.email,
        ipAddress: ip,
        userAgent,
        action: 'login',
        outcome: 'FAILURE',
        detail: {
          reason: 'invalid_password',
          attempts,
          ...(relaxed ? { authLimitsRelaxed: true } : {}),
        },
        source: 'iam-api',
      })
      throw new ApiError(
        401,
        'INVALID_CREDENTIALS',
        'Invalid username or password',
      )
    }

    // Check per-user IP allowlist (after password verified to prevent enumeration)
    const userAllowedIps: string[] = JSON.parse(
      (user.allowedIps as string) || '[]',
    )
    if (!checkIpAllowlist(userAllowedIps, ip)) {
      await logAuditEvent({
        eventType: 'auth.ip_blocked',
        category: 'AUTHENTICATION',
        actorId: user.id,
        actorType: 'USER',
        actorEmail: user.email,
        ipAddress: ip,
        userAgent,
        action: 'login',
        outcome: 'DENIED',
        detail: {
          reason: 'ip_not_allowed',
          blockedIp: ip,
          allowedIps: userAllowedIps,
        },
        source: 'iam-api',
      })
      // Return same error as invalid credentials to prevent IP enumeration
      throw new ApiError(
        401,
        'INVALID_CREDENTIALS',
        'Invalid username or password',
      )
    }

    const { roles, permissions } = await userTokenGrants(user.id)

    // The password was right: this request does not use up the address's sign-in budget.
    authAttemptSucceeded(c)

    // ── Password expiry check ──
    const policy = lockoutPolicy
    if (isPasswordExpired(user.passwordChangedAt, policy.maxAgeDays)) {
      return c.json(
        {
          passwordExpired: true,
          message: 'Your password has expired and must be changed',
          userId: user.id,
        },
        403,
      )
    }

    // ── MFA check: if enabled, return mfaToken instead of access tokens ──
    if (user.mfaEnabled) {
      const privateKey = await getPrivateKey()
      const mfaToken = await new SignJWT({
        purpose: 'mfa_challenge',
        email: user.email,
        username: user.username,
        passwordVersion: user.passwordChangedAt?.getTime() ?? 0,
      })
        .setProtectedHeader({ alg: 'RS256' })
        .setSubject(user.id)
        .setJti(randomBytes(16).toString('hex'))
        .setIssuer(env.JWT_ISSUER)
        .setIssuedAt()
        .setExpirationTime('5m') // 5-minute window to complete MFA
        .sign(privateKey)

      await logAuditEvent({
        eventType: 'auth.mfa_required',
        category: 'AUTHENTICATION',
        actorId: user.id,
        actorType: 'USER',
        actorEmail: user.email,
        ipAddress: ip,
        userAgent,
        action: 'login',
        outcome: 'SUCCESS',
        detail: { step: 'mfa_challenge' },
        source: 'iam-api',
      })

      return c.json({
        requiresMfa: true,
        mfaToken,
        methods: [
          ...(user.mfaSecret && user.mfaVerifiedAt ? ['totp'] : []),
          ...(user.webauthnCredentials.length > 0 ? ['webauthn'] : []),
        ],
      })
    }

    await prisma.user.update({
      where: { id: user.id },
      data: {
        failedAttempts: 0,
        lockedUntil: null,
        lastLoginAt: new Date(),
        lastLoginIp: ip,
      },
    })
    await clearSignInFailures(user.id, ip)
    const { sessionId, riskScore, riskFactors } = await createSession(
      user.id,
      ip,
      userAgent,
    )
    const tokenPair = await issueTokenPair(
      user.id,
      user.email,
      user.username,
      roles,
      permissions,
      sessionId,
      ip,
      undefined,
      userAgent,
    )

    // Set refresh token as httpOnly cookie
    setCookie(c, 'iam_refresh', tokenPair.refreshToken, {
      httpOnly: true,
      secure: true,
      sameSite: 'Lax',
      maxAge: env.JWT_REFRESH_TTL,
      path: '/api/v1/auth',
    })

    await logAuditEvent({
      eventType: 'auth.login',
      category: 'AUTHENTICATION',
      actorId: user.id,
      actorType: 'USER',
      actorEmail: user.email,
      ipAddress: ip,
      userAgent,
      action: 'login',
      outcome: 'SUCCESS',
      detail: riskScore > 0 ? { riskScore, riskFactors } : undefined,
      source: 'iam-api',
    })

    return c.json({
      accessToken: tokenPair.accessToken,
      refreshToken: tokenPair.refreshToken,
      expiresIn: tokenPair.expiresIn,
      sessionId,
      riskScore,
      riskFactors,
      user: {
        id: user.id,
        email: user.email,
        username: user.username,
        displayName: user.displayName,
        roles,
        permissions,
      },
    })
  },
)

// POST /logout
authRouter.post('/logout', authMiddleware, async (c) => {
  const principal = c.get('principal')
  const refreshToken = getCookie(c, 'iam_refresh')

  if (principal.sessionId) {
    await revokeSession(principal.sessionId, principal.sub, { reason: 'sign_out' })
  }
  if (refreshToken) {
    await revokeRefreshToken(refreshToken, { userId: principal.sub })
  }
  deleteCookie(c, 'iam_refresh', { path: '/api/v1/auth' })

  await logAuditEvent({
    eventType: 'auth.logout',
    category: 'AUTHENTICATION',
    actorId: principal.sub,
    actorType: principal.actorType,
    actorEmail: principal.email,
    ipAddress: getClientIp(c),
    action: 'logout',
    outcome: 'SUCCESS',
    source: 'iam-api',
  })

  return c.json({ success: true })
})

// POST /refresh
authRouter.post('/refresh', async (c) => {
  const cookie = getCookie(c, 'iam_refresh')
  let rawToken: string | undefined

  if (cookie) {
    rawToken = cookie
  } else {
    try {
      const body = await parseBody(c, RefreshSchema)
      rawToken = body.refreshToken
    } catch {
      throw new ApiError(400, 'MISSING_REFRESH_TOKEN', 'Refresh token required')
    }
  }

  if (!rawToken)
    throw new ApiError(400, 'MISSING_REFRESH_TOKEN', 'Refresh token required')

  const ip = getClientIp(c)
  const userAgent = c.req.header('user-agent')
  const tokenPair = await rotateRefreshToken(rawToken, ip, undefined, userAgent)

  setCookie(c, 'iam_refresh', tokenPair.refreshToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'Lax',
    maxAge: env.JWT_REFRESH_TTL,
    path: '/api/v1/auth',
  })

  return c.json({
    accessToken: tokenPair.accessToken,
    refreshToken: tokenPair.refreshToken,
    expiresIn: tokenPair.expiresIn,
    sessionId: tokenPair.sessionId,
  })
})

// ── Self-service sessions: the caller's own sign-ins ──
authRouter.get('/sessions', browserAuthorization, async (c) => {
  const principal = c.get('principal')
  if (principal.actorType !== 'USER')
    throw new ApiError(403, 'FORBIDDEN', 'Interactive identity required')
  const sessions = await prisma.session.findMany({
    where: { userId: principal.sub, revokedAt: null, expiresAt: { gt: new Date() } },
    select: { id: true, createdAt: true, expiresAt: true, ipAddress: true, userAgent: true, stepUpVerifiedAt: true },
    orderBy: { createdAt: 'desc' },
  })
  c.header('Cache-Control', 'no-store')
  return c.json({
    sessions: sessions.map((session) => ({ ...session, current: session.id === principal.sessionId })),
  })
})

authRouter.delete('/sessions/:id', browserAuthorization, async (c) => {
  const principal = c.get('principal')
  if (principal.actorType !== 'USER')
    throw new ApiError(403, 'FORBIDDEN', 'Interactive identity required')
  const sessionId = c.req.param('id')
  // Another user's session answers like a missing one.
  const session = await prisma.session.findFirst({
    where: { id: sessionId, userId: principal.sub, revokedAt: null },
    select: { id: true },
  })
  if (!session) throw new ApiError(404, 'NOT_FOUND', 'Session not found')
  await revokeSession(session.id, principal.sub, { reason: 'self_service' })
  await logAuditEvent({
    eventType: 'session.revoked',
    category: 'AUTHENTICATION',
    actorId: principal.sub,
    actorType: 'USER',
    actorEmail: principal.email,
    ipAddress: getClientIp(c),
    resourceType: 'session',
    resourceId: session.id,
    action: 'revoke_own',
    detail: { current: session.id === principal.sessionId },
    source: 'iam-api',
  })
  return c.json({ success: true, current: session.id === principal.sessionId })
})

// GET /me
authRouter.get('/me', authMiddleware, async (c) => {
  const principal = c.get('principal')
  const user = await prisma.user.findUnique({
    where: { id: principal.sub },
    select: {
      id: true,
      email: true,
      username: true,
      displayName: true,
      active: true,
      lastLoginAt: true,
      roles: {
        include: {
          role: { select: { name: true, label: true, permissions: true } },
        },
      },
    },
  })
  if (!user) throw new ApiError(404, 'NOT_FOUND', 'User not found')
  if (policyRegistry.isBrowserClient(principal.clientId))
    return c.json({
      user: {
        id: user.id,
        username: user.username,
        displayName: user.displayName,
        roles: principal.roles,
        permissions: principal.permissions,
      },
    })
  return c.json({ user })
})

/** Refuses a signed-in caller whose address has failed too often for this account. */
function tooManyFailures(): ApiError {
  return new ApiError(429, 'RATE_LIMITED', 'Too many failed attempts. Please try again later.')
}

// POST /password
// A session does not prove knowledge of the password, so the current password is a credential
// check like sign-in: wrong ones are throttled per address and counted per account and address.
authRouter.post(
  '/password',
  authMiddleware,
  rateLimitMiddleware({ keyPrefix: 'rl:password-change', max: 5, windowMs: 300_000, authAttempt: true, failuresOnly: true }),
  async (c) => {
  const principal = c.get('principal')
  const { currentPassword, newPassword } = await parseBody(
    c,
    ChangePasswordSchema,
  )

  const user = await prisma.user.findUnique({ where: { id: principal.sub } })
  if (!user) throw new ApiError(404, 'NOT_FOUND', 'User not found')

  const ip = getClientIp(c)
  const lockoutPolicy = await getDefaultPolicy()
  if ((await signInThrottleState(user.id, ip, lockoutPolicy)).blocked) throw tooManyFailures()

  const valid = await verifyPassword(user.passwordHash, currentPassword)
  if (!valid) {
    await recordSignInFailure(user.id, ip, lockoutPolicy)
    await logAuditEvent({
      eventType: 'auth.password_change.failed',
      category: 'AUTHENTICATION',
      actorId: principal.sub,
      actorType: principal.actorType,
      actorEmail: principal.email,
      ipAddress: ip,
      action: 'password_change',
      outcome: 'FAILURE',
      detail: { reason: 'invalid_password' },
      source: 'iam-api',
    })
    throw new ApiError(
      401,
      'INVALID_CREDENTIALS',
      'Current password is incorrect',
    )
  }
  // The caller knows the password: the rest is about the new one and does not count as a failure.
  authAttemptSucceeded(c)
  await clearSignInFailures(user.id, ip)

  // Validate against password policy
  const policy = lockoutPolicy
  const policyErrors = validatePasswordPolicy(newPassword, policy)
  if (policyErrors.length > 0) {
    throw new ApiError(
      400,
      'PASSWORD_POLICY_VIOLATION',
      policyErrors.join('; '),
    )
  }

  // Check against known breached passwords (non-blocking on network failure)
  const breachCount = await checkBreachedPassword(newPassword)
  if (breachCount > 0) {
    throw new ApiError(
      400,
      'PASSWORD_BREACHED',
      `This password has appeared in ${breachCount} known data breach(es). Please choose a different password.`,
    )
  }

  // Check password history (prevent reuse)
  const wasUsed = await checkPasswordHistory(
    user.id,
    newPassword,
    policy.historyCount,
  )
  if (wasUsed) {
    throw new ApiError(
      400,
      'PASSWORD_REUSED',
      `Cannot reuse any of your last ${policy.historyCount} passwords`,
    )
  }

  const newHash = await hashPassword(newPassword)

  // Record in password history before updating
  await recordPasswordHistory(user.id, newHash)

  await prisma.user.update({
    where: { id: user.id },
    data: {
      passwordHash: newHash,
      passwordChangedAt: new Date(),
    },
  })

  // Revoke all other sessions after password change
  if (principal.sessionId) {
    const otherSessions = await prisma.session.findMany({
      where: {
        userId: user.id,
        revokedAt: null,
        id: { not: principal.sessionId },
      },
      select: { id: true },
    })
    for (const s of otherSessions) {
      await revokeSession(s.id, principal.sub, { reason: 'password_change' })
    }
  }

  await logAuditEvent({
    eventType: 'auth.password_changed',
    category: 'AUTHENTICATION',
    actorId: principal.sub,
    actorType: principal.actorType,
    actorEmail: principal.email,
    ipAddress: ip,
    action: 'password_change',
    outcome: 'SUCCESS',
    source: 'iam-api',
  })

  return c.json({ success: true })
  },
)

// GET /public-key — public RS256 key for JWT verification
authRouter.get('/public-key', async (c) => {
  const pem = await getPublicKeyPem()
  c.header('Content-Type', 'application/x-pem-file')
  // Not cacheable: a shared cache must never hide a rotated signing key.
  c.header('Cache-Control', 'no-store')
  return c.text(pem)
})

// ── MFA Setup: generate TOTP secret + QR code ──
authRouter.get('/mfa/status', authMiddleware, async (c) => {
  const principal = c.get('principal')
  if (principal.actorType !== 'USER')
    throw new ApiError(403, 'FORBIDDEN', 'Interactive identity required')
  const user = await prisma.user.findUnique({
    where: { id: principal.sub },
    select: {
      mfaEnabled: true,
      mfaSecret: true,
      mfaVerifiedAt: true,
      mfaBackupCodes: true,
    },
  })
  if (!user) throw new ApiError(404, 'NOT_FOUND', 'User not found')
  return c.json({
    enabled: user.mfaEnabled,
    totpConfigured: Boolean(user.mfaSecret && user.mfaVerifiedAt),
    recoveryCodesRemaining: (
      JSON.parse(user.mfaBackupCodes || '[]') as string[]
    ).filter(Boolean).length,
  })
})
authRouter.post(
  '/mfa/setup',
  authMiddleware,
  requireRecentSession,
  async (c) => {
    const principal = c.get('principal')
    const user = await prisma.user.findUnique({ where: { id: principal.sub } })
    if (!user) throw new ApiError(404, 'NOT_FOUND', 'User not found')

    if (user.mfaEnabled && user.mfaSecret && user.mfaVerifiedAt) {
      throw new ApiError(
        409,
        'MFA_ALREADY_ENABLED',
        'MFA is already enabled. Disable it first to re-setup.',
      )
    }

    const result = await generateTotpSecret(user.email)

    // Store the secret (not yet enabled — user must verify first)
    await prisma.user.update({
      where: { id: user.id },
      data: { mfaSecret: result.secret },
    })

    await logAuditEvent({
      eventType: 'auth.mfa_setup',
      category: 'AUTHENTICATION',
      actorId: principal.sub,
      actorType: 'USER',
      actorEmail: user.email,
      ipAddress: getClientIp(c),
      action: 'mfa_setup',
      outcome: 'SUCCESS',
      source: 'iam-api',
    })

    return c.json({
      secret: result.secret,
      qrUri: result.uri,
      qrDataUrl: result.qrDataUrl,
    })
  },
)

// ── MFA Verify: confirm TOTP code to enable MFA ──
authRouter.post(
  '/mfa/verify',
  authMiddleware,
  requireRecentSession,
  async (c) => {
    const principal = c.get('principal')
    const { code } = await parseBody(c, MfaVerifySchema)

    const user = await prisma.user.findUnique({ where: { id: principal.sub } })
    if (!user) throw new ApiError(404, 'NOT_FOUND', 'User not found')

    if (!user.mfaSecret) {
      throw new ApiError(
        400,
        'MFA_NOT_SETUP',
        'Call POST /auth/mfa/setup first',
      )
    }

    if (user.mfaEnabled && user.mfaVerifiedAt) {
      throw new ApiError(409, 'MFA_ALREADY_ENABLED', 'MFA is already enabled')
    }

    if (!(await consumeTotpCode(user.id, user.mfaSecret, code))) {
      throw new ApiError(401, 'INVALID_MFA_CODE', 'Invalid TOTP code')
    }

    // Generate backup codes
    const existingCodes = JSON.parse(user.mfaBackupCodes || '[]') as string[]
    const { plaintextCodes, hashedCodes } = existingCodes.some(Boolean)
      ? { plaintextCodes: [] as string[], hashedCodes: existingCodes }
      : await generateBackupCodes()

    await prisma.user.update({
      where: { id: user.id },
      data: {
        mfaEnabled: true,
        mfaVerifiedAt: new Date(),
        mfaBackupCodes: JSON.stringify(hashedCodes),
      },
    })

    await logAuditEvent({
      eventType: 'auth.mfa_enabled',
      category: 'AUTHENTICATION',
      actorId: principal.sub,
      actorType: 'USER',
      actorEmail: user.email,
      ipAddress: getClientIp(c),
      action: 'mfa_enable',
      outcome: 'SUCCESS',
      source: 'iam-api',
    })

    return c.json({
      success: true,
      backupCodes: plaintextCodes,
      message:
        'MFA enabled successfully. Save your backup codes in a safe place — they will not be shown again.',
    })
  },
)

authRouter.post(
  '/mfa/recovery-codes',
  authMiddleware,
  requireRecentSession,
  async (c) => {
    const principal = c.get('principal')
    const user = await prisma.user.findUnique({ where: { id: principal.sub } })
    if (!user?.mfaEnabled)
      throw new ApiError(
        400,
        'MFA_NOT_ENABLED',
        'Enable an authentication factor first',
      )
    const { plaintextCodes, hashedCodes } = await generateBackupCodes()
    await prisma.user.update({
      where: { id: user.id },
      data: { mfaBackupCodes: JSON.stringify(hashedCodes) },
    })
    await logAuditEvent({
      eventType: 'auth.recovery_codes_replaced',
      category: 'AUTHENTICATION',
      actorId: user.id,
      actorType: 'USER',
      ipAddress: getClientIp(c),
      action: 'replace_recovery_codes',
      source: 'iam-api',
    })
    c.header('Cache-Control', 'no-store')
    return c.json({ backupCodes: plaintextCodes })
  },
)

// ── MFA Disable: require password + TOTP code ──
authRouter.post(
  '/mfa/disable',
  authMiddleware,
  requireRecentSession,
  async (c) => {
    const principal = c.get('principal')
    const { password, code } = await parseBody(c, MfaDisableSchema)

    const user = await prisma.user.findUnique({ where: { id: principal.sub } })
    if (!user) throw new ApiError(404, 'NOT_FOUND', 'User not found')

    if (!user.mfaEnabled) {
      throw new ApiError(400, 'MFA_NOT_ENABLED', 'MFA is not enabled')
    }

    const validPassword = await verifyPassword(user.passwordHash, password)
    if (!validPassword) {
      throw new ApiError(401, 'INVALID_CREDENTIALS', 'Invalid password')
    }

    if (!user.mfaSecret || !(await consumeTotpCode(user.id, user.mfaSecret, code))) {
      throw new ApiError(401, 'INVALID_MFA_CODE', 'Invalid TOTP code')
    }

    const hasPasskeys =
      (await prisma.webAuthnCredential.count({ where: { userId: user.id } })) >
      0
    await prisma.user.update({
      where: { id: user.id },
      data: {
        mfaEnabled: hasPasskeys,
        mfaSecret: null,
        mfaBackupCodes: hasPasskeys ? user.mfaBackupCodes : null,
        mfaVerifiedAt: null,
      },
    })

    await logAuditEvent({
      eventType: 'auth.mfa_disabled',
      category: 'AUTHENTICATION',
      actorId: principal.sub,
      actorType: 'USER',
      actorEmail: user.email,
      ipAddress: getClientIp(c),
      action: 'mfa_disable',
      outcome: 'SUCCESS',
      source: 'iam-api',
    })

    return c.json({ success: true, message: 'MFA has been disabled' })
  },
)

// ── MFA Challenge: complete login with TOTP code after password ──
authRouter.post(
  '/mfa/challenge',
  rateLimitMiddleware({
    keyPrefix: 'rl:mfa',
    max: 5,
    windowMs: 300_000,
    authAttempt: true,
    failuresOnly: true,
  }),
  async (c) => {
    const { mfaToken, code } = await parseBody(c, MfaChallengeSchema)
    const ip = getClientIp(c)
    const userAgent = c.req.header('user-agent')

    // Verify the short-lived MFA token
    const userId = await loginChallengeUser(mfaToken)

    const user = await prisma.user.findUnique({ where: { id: userId } })

    if (
      !user ||
      !user.active ||
      !user.mfaEnabled ||
      accountLockActive(user.lockedUntil)
    ) {
      throw new ApiError(401, 'INVALID_CREDENTIALS', 'Invalid credentials')
    }

    // Wrong codes are counted per account and client address, like wrong passwords: this address
    // is refused once it has failed too often, and nobody else is.
    const lockoutPolicy = await getDefaultPolicy()
    if ((await signInThrottleState(userId, ip, lockoutPolicy)).blocked)
      throw new ApiError(401, 'INVALID_CREDENTIALS', 'Invalid credentials')

    // Try TOTP first, then backup codes
    let usedBackupCode = false
    let backupReplacement: string | undefined
    if (
      user.mfaSecret &&
      user.mfaVerifiedAt &&
      code.length === 6 &&
      (await consumeTotpCode(user.id, user.mfaSecret, code))
    ) {
      // TOTP verified
    } else {
      // Try backup codes
      const backupCodes: string[] = JSON.parse(user.mfaBackupCodes || '[]')
      const matchIdx = await verifyBackupCode(code, backupCodes)
      if (matchIdx === -1) {
        await recordSignInFailure(userId, ip, lockoutPolicy)
        if (!authLimitsRelaxed())
          await prisma.user.update({
            where: { id: userId },
            data: { failedAttempts: { increment: 1 } },
          })
        await logAuditEvent({
          eventType: 'auth.mfa_challenge.failed',
          category: 'AUTHENTICATION',
          actorId: userId,
          actorType: 'USER',
          actorEmail: user.email,
          ipAddress: ip,
          userAgent,
          action: 'mfa_challenge',
          outcome: 'FAILURE',
          detail: { reason: 'invalid_code' },
          source: 'iam-api',
        })
        throw new ApiError(
          401,
          'INVALID_MFA_CODE',
          'Invalid TOTP or backup code',
        )
      }
      // Consume the backup code
      backupCodes[matchIdx] = '' // Mark as used
      backupReplacement = JSON.stringify(backupCodes)
      usedBackupCode = true
    }

    authAttemptSucceeded(c)
    await consumeLoginChallenge(mfaToken)
    if (backupReplacement !== undefined) {
      const consumed = await prisma.user.updateMany({
        where: { id: userId, mfaBackupCodes: user.mfaBackupCodes },
        data: { mfaBackupCodes: backupReplacement },
      })
      if (consumed.count !== 1)
        throw new ApiError(
          401,
          'INVALID_MFA_CODE',
          'Recovery code has already been used',
        )
    }
    const { roles, permissions } = await userTokenGrants(user.id)

    const { sessionId, riskScore, riskFactors } = await createSession(
      userId,
      ip,
      userAgent,
    )
    await prisma.user.update({
      where: { id: userId },
      data: {
        failedAttempts: 0,
        lockedUntil: null,
        lastLoginAt: new Date(),
        lastLoginIp: ip,
      },
    })
    await clearSignInFailures(userId, ip)
    const tokenPair = await issueTokenPair(
      userId,
      user.email,
      user.username,
      roles,
      permissions,
      sessionId,
      ip,
      undefined,
      userAgent,
    )

    setCookie(c, 'iam_refresh', tokenPair.refreshToken, {
      httpOnly: true,
      secure: true,
      sameSite: 'Lax',
      maxAge: env.JWT_REFRESH_TTL,
      path: '/api/v1/auth',
    })

    await logAuditEvent({
      eventType: 'auth.mfa_challenge',
      category: 'AUTHENTICATION',
      actorId: userId,
      actorType: 'USER',
      actorEmail: user.email,
      ipAddress: ip,
      userAgent,
      action: 'mfa_challenge',
      outcome: 'SUCCESS',
      detail: { usedBackupCode, riskScore, riskFactors },
      source: 'iam-api',
    })

    return c.json({
      accessToken: tokenPair.accessToken,
      refreshToken: tokenPair.refreshToken,
      expiresIn: tokenPair.expiresIn,
      sessionId,
      riskScore,
      riskFactors,
      user: {
        id: user.id,
        email: user.email,
        username: user.username,
        displayName: user.displayName,
        roles,
        permissions,
      },
      ...(usedBackupCode
        ? {
            warning:
              'You used a backup code. Consider generating new backup codes.',
          }
        : {}),
    })
  },
)

/**
 * `POST /forgot-password` answers no sooner than this, whether or not the address belongs to an
 * account: issuing and delivering a token takes longer than finding no account, and the
 * difference would tell a caller which addresses are registered.
 */
export const FORGOT_PASSWORD_MIN_RESPONSE_MS = 400

/**
 * Recovery tokens one account may have pending. A further request issues nothing (and answers
 * the same), so asking again for somebody else's address can neither void the token they were
 * just sent nor send them mail without limit.
 */
export const MAX_PENDING_RESET_TOKENS = 3

// ── POST /forgot-password ──
// Configured delivery returns the same response for known and unknown addresses.
authRouter.post(
  '/forgot-password',
  rateLimitMiddleware({ keyPrefix: 'rl:forgot', max: 5, windowMs: 300_000 }),
  async (c) => {
    const { email } = await parseBody(c, ForgotPasswordSchema)
    const ip = getClientIp(c)
    // Configuration failure is identical for every address, before any lookup.
    let outbox: string
    try {
      outbox = await recoveryOutbox()
    } catch {
      throw new ApiError(
        503,
        'RECOVERY_UNAVAILABLE',
        'Password recovery delivery is unavailable; contact your identity administrator',
      )
    }

    const earliestAnswer = new Promise<void>((resolve) => setTimeout(resolve, FORGOT_PASSWORD_MIN_RESPONSE_MS))
    const user = await prisma.user.findUnique({ where: { email } })
    // Tokens already sent stay valid: a new request never voids them. Past the limit nothing
    // more is issued until one is used or expires.
    const pending = user && user.active
      ? await prisma.passwordResetToken.count({ where: { userId: user.id, usedAt: null, expiresAt: { gt: new Date() } } })
      : 0

    if (user && user.active && pending >= MAX_PENDING_RESET_TOKENS) {
      await logAuditEvent({
        eventType: 'auth.password_reset_requested',
        category: 'AUTHENTICATION',
        actorId: user.id,
        actorType: 'USER',
        actorEmail: user.email,
        ipAddress: ip,
        action: 'password_reset_request',
        outcome: 'DENIED',
        detail: { reason: 'pending_limit' },
        source: 'iam-api',
      })
    } else if (user && user.active) {
      // Generate a secure random token
      const token = randomBytes(32).toString('hex')
      const tokenHash = sha256Hex(token)
      const expiresAt = new Date(Date.now() + 60 * 60 * 1000) // 1 hour

      // Create new token
      await prisma.passwordResetToken.create({
        data: { userId: user.id, tokenHash, expiresAt },
      })

      // Deliver the raw token through an out-of-band notification provider.
      // Logs and audit events intentionally contain only the request identifier.
      let delivered = false
      try {
        await deliverPasswordRecovery(outbox, user.email, token, expiresAt)
        delivered = true
      } catch {
        // A delivery failure must neither expose account existence nor leave a
        // usable token whose delivery outcome is unknown.
        await prisma.passwordResetToken.updateMany({
          where: { tokenHash, usedAt: null },
          data: { usedAt: new Date() },
        })
      }

      await logAuditEvent({
        eventType: 'auth.password_reset_requested',
        category: 'AUTHENTICATION',
        actorId: user.id,
        actorType: 'USER',
        actorEmail: user.email,
        ipAddress: ip,
        action: 'password_reset_request',
        outcome: delivered ? 'SUCCESS' : 'FAILURE',
        source: 'iam-api',
      })
    }

    // Always return success to prevent enumeration, and never sooner for an unknown address.
    await earliestAnswer
    return c.json({
      message:
        'If a matching account exists, recovery instructions have been queued for delivery.',
    })
  },
)

// ── POST /reset-password ──
authRouter.post(
  '/reset-password',
  rateLimitMiddleware({ keyPrefix: 'rl:reset', max: 10, windowMs: 300_000 }),
  async (c) => {
    const { token, newPassword } = await parseBody(c, ResetPasswordSchema)
    const ip = getClientIp(c)

    const tokenHash = sha256Hex(token)

    const resetToken = await prisma.passwordResetToken.findFirst({
      where: {
        tokenHash,
        usedAt: null,
        expiresAt: { gt: new Date() },
      },
      include: { user: true },
    })

    if (!resetToken) {
      throw new ApiError(
        400,
        'VALIDATION_ERROR',
        'Invalid or expired reset token',
      )
    }

    // Validate password against policy
    const policy = await getDefaultPolicy()
    if (policy) {
      const violations = validatePasswordPolicy(newPassword, policy)
      if (violations.length > 0) {
        throw new ApiError(400, 'VALIDATION_ERROR', violations.join('; '))
      }

      // Check against known breached passwords
      const breachCount = await checkBreachedPassword(newPassword)
      if (breachCount > 0) {
        throw new ApiError(
          400,
          'PASSWORD_BREACHED',
          `This password has appeared in ${breachCount} known data breach(es). Please choose a different password.`,
        )
      }

      // Check password history
      const reused = await checkPasswordHistory(
        resetToken.userId,
        newPassword,
        policy.historyCount,
      )
      if (reused) {
        throw new ApiError(
          400,
          'VALIDATION_ERROR',
          `Cannot reuse one of your last ${policy.historyCount} passwords`,
        )
      }
    }

    // Hash the new password
    const passwordHash = await hashPassword(newPassword)

    // Update user password, mark token as used, and revoke all sessions
    await prisma.$transaction(async (transaction) => {
      const claimed = await transaction.passwordResetToken.updateMany({
        where: {
          id: resetToken.id,
          usedAt: null,
          expiresAt: { gt: new Date() },
        },
        data: { usedAt: new Date() },
      })
      if (claimed.count !== 1)
        throw new ApiError(
          400,
          'VALIDATION_ERROR',
          'Invalid or expired reset token',
        )
      // The account's other pending recovery tokens end with this reset.
      await transaction.passwordResetToken.updateMany({
        where: { userId: resetToken.userId, usedAt: null },
        data: { usedAt: new Date() },
      })
      await transaction.user.update({
        where: { id: resetToken.userId },
        data: {
          passwordHash,
          passwordChangedAt: new Date(),
          failedAttempts: 0,
          lockedUntil: null,
        },
      })
      // Revoke all active sessions (security: password was compromised or forgotten)
      await revokeUserSessionsInTransaction(transaction, resetToken.userId, 'password_reset', 'password_reset')
      await transaction.refreshToken.deleteMany({
        where: { userId: resetToken.userId },
      })
      await transaction.authorizationCode.deleteMany({
        where: { userId: resetToken.userId },
      })
    })

    await clearAccountSignInFailures(resetToken.userId)

    // Record in password history
    if (policy) {
      await recordPasswordHistory(resetToken.userId, passwordHash)
    }

    await logAuditEvent({
      eventType: 'auth.password_reset_completed',
      category: 'AUTHENTICATION',
      actorId: resetToken.userId,
      actorType: 'USER',
      actorEmail: resetToken.user.email,
      ipAddress: ip,
      action: 'password_reset_complete',
      outcome: 'SUCCESS',
      source: 'iam-api',
    })

    return c.json({
      message: 'Password has been reset. Please log in with your new password.',
    })
  },
)

// ── POST /step-up ──
// Re-authenticate to satisfy step-up requirements on high-risk sessions.
authRouter.post(
  '/step-up/options',
  browserAuthorization,
  rateLimitMiddleware({
    keyPrefix: 'rl:step-up-options',
    max: 10,
    windowMs: 300_000,
    authAttempt: true,
  }),
  async (c) => {
    const principal = c.get('principal')
    if (!principal.sessionId || principal.actorType !== 'USER')
      throw new ApiError(403, 'FORBIDDEN', 'Interactive session required')
    return c.json({
      data: await stepUpPasskeyOptions(principal.sub, principal.sessionId),
    })
  },
)
authRouter.post(
  '/step-up',
  browserAuthorization,
  rateLimitMiddleware({
    keyPrefix: 'rl:step-up',
    max: 5,
    windowMs: 300_000,
    authAttempt: true,
    failuresOnly: true,
  }),
  async (c) => {
    const principal = c.get('principal')
    const body = await parseBody(c, StepUpSchema)
    const ip = getClientIp(c)

    if (!principal.sessionId) {
      throw new ApiError(403, 'FORBIDDEN', 'Session context required')
    }

    const user = await prisma.user.findUnique({
      where: { id: principal.sub },
      select: {
        id: true,
        email: true,
        passwordHash: true,
        mfaEnabled: true,
        mfaSecret: true,
        mfaVerifiedAt: true,
        active: true,
        lockedUntil: true,
        passwordChangedAt: true,
      },
    })

    if (!user?.active || accountLockActive(user.lockedUntil)) {
      throw new ApiError(403, 'FORBIDDEN', 'User not found')
    }
    // Wrong passwords, codes and passkeys here are counted like failed sign-ins: per account and
    // client address, so a stolen session cannot be used to guess the password without limit.
    const lockoutPolicy = await getDefaultPolicy()
    if ((await signInThrottleState(user.id, ip, lockoutPolicy)).blocked) throw tooManyFailures()
    const stepUpFailed = async (reason: string): Promise<void> => {
      await recordSignInFailure(user.id, ip, lockoutPolicy)
      await logAuditEvent({
        eventType: 'auth.step_up_failed',
        category: 'AUTHENTICATION',
        actorId: user.id,
        actorType: 'USER',
        actorEmail: user.email,
        ipAddress: ip,
        action: 'step_up_failed',
        outcome: 'FAILURE',
        source: 'iam-api',
        detail: { reason },
      })
    }

    if (body.password === undefined) {
      // A user-verified passkey alone, as passwordless sign-in accepts it. The ceremony is bound
      // to this session and the passkey must belong to the session's user, so the step-up can
      // only ever re-authenticate the person already signed in. The password policy does not
      // apply: no password is used.
      if (!env.IAM_PASSWORDLESS_PASSKEYS || !body.assertion)
        throw new ApiError(
          400,
          'PASSWORD_REQUIRED',
          'Password is required for step-up verification',
        )
      try {
        await verifyStepUpPasskey(user.id, principal.sessionId, body.assertion)
      } catch (error) {
        await stepUpFailed('Invalid passkey')
        throw error
      }
    } else {
      if (
        isPasswordExpired(
          user.passwordChangedAt,
          lockoutPolicy.maxAgeDays,
        )
      )
        throw new ApiError(403, 'PASSWORD_EXPIRED', 'Your password has expired')

      const passwordValid = await verifyPassword(user.passwordHash, body.password)
      if (!passwordValid) {
        await stepUpFailed('Invalid password')
        throw new ApiError(401, 'INVALID_CREDENTIALS', 'Invalid credentials')
      }

      // If MFA is enabled, also verify TOTP
      if (user.mfaEnabled && body.assertion) {
        try {
          await verifyStepUpPasskey(user.id, principal.sessionId, body.assertion)
        } catch (error) {
          await stepUpFailed('Invalid passkey')
          throw error
        }
      } else if (user.mfaEnabled) {
        if (!user.mfaSecret || !user.mfaVerifiedAt)
          return c.json(
            {
              error: 'MFA_REQUIRED',
              message: 'A passkey assertion is required for step-up',
              methods: ['webauthn'],
            },
            403,
          )
        if (!body.totpCode) {
          return c.json(
            { error: 'MFA_REQUIRED', message: 'TOTP code required for step-up' },
            403,
          )
        }
        const mfaValid = await consumeTotpCode(user.id, user.mfaSecret, body.totpCode)
        if (!mfaValid) {
          await stepUpFailed('Invalid TOTP code')
          throw new ApiError(401, 'INVALID_CREDENTIALS', 'Invalid MFA code')
        }
      }
    }

    // Mark session as step-up verified
    await completeStepUp(principal.sessionId)
    authAttemptSucceeded(c)
    await clearSignInFailures(user.id, ip)

    await logAuditEvent({
      eventType: 'auth.step_up_verified',
      category: 'AUTHENTICATION',
      actorId: user.id,
      actorType: 'USER',
      actorEmail: user.email,
      ipAddress: ip,
      action: 'step_up_verified',
      outcome: 'SUCCESS',
      source: 'iam-api',
    })

    return c.json({ success: true, message: 'Step-up authentication verified' })
  },
)

// ── GET /session-risk ──
// Get current session risk score and factors.
authRouter.get('/session-risk', authMiddleware, async (c) => {
  const principal = c.get('principal')

  if (!principal.sessionId) {
    return c.json({ riskScore: 0, riskFactors: [], stepUpRequired: false })
  }

  const session = await prisma.session.findUnique({
    where: { id: principal.sessionId },
    select: { riskScore: true, riskFactors: true, stepUpVerifiedAt: true },
  })

  if (!session) {
    return c.json({ riskScore: 0, riskFactors: [], stepUpRequired: false })
  }

  const stepUpValidMs = 15 * 60 * 1000
  const stepUpExpired =
    !session.stepUpVerifiedAt ||
    Date.now() - new Date(session.stepUpVerifiedAt).getTime() > stepUpValidMs

  return c.json({
    riskScore: session.riskScore,
    riskFactors: session.riskFactors ? JSON.parse(session.riskFactors) : [],
    stepUpRequired: session.riskScore >= 0.5 && stepUpExpired,
    stepUpVerifiedAt: session.stepUpVerifiedAt,
  })
})
