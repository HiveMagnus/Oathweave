import { requireStepUp } from '../middleware/step-up.js';
import { Hono } from 'hono'
import { prisma } from '../db/client.js'
import { authMiddleware } from '../middleware/auth.js'
import { getDefaultPolicy, calculatePasswordStrength, validatePasswordPolicy } from '../services/password-policy-service.js'
import { parseBody } from '../utils/validate.js'
import { ApiError } from '../types/index.js'
import { z } from 'zod'

import { UpdatePasswordPolicySchema as UpdatePolicySchema } from '../schemas/password-policy.js'

const StrengthCheckSchema = z.object({
  password: z.string().min(1),
})

export const passwordPolicyRouter = new Hono()

// ── Get active password policy (public — login page needs it for strength meter) ──
passwordPolicyRouter.get('/', async (c) => {
  const policy = await getDefaultPolicy()
  // Don't expose internal ID
  return c.json({
    policy: {
      name: policy.name,
      minLength: policy.minLength,
      maxLength: policy.maxLength,
      requireUppercase: policy.requireUppercase,
      requireLowercase: policy.requireLowercase,
      requireNumbers: policy.requireNumbers,
      requireSpecial: policy.requireSpecial,
      maxAgeDays: policy.maxAgeDays,
      historyCount: policy.historyCount,
      lockoutAttempts: policy.lockoutAttempts,
      lockoutDurationMin: policy.lockoutDurationMin,
    },
  })
})

// ── Update password policy (ADMIN only) ──
passwordPolicyRouter.patch('/', authMiddleware, async (c, next) => {
  const principal = c.get('principal');
  if (principal?.actorType === "USER") return requireStepUp({ threshold: 0 })(c, next);
  return next();
}, async (c) => {
  const principal = c.get('principal')
  const permissions: readonly string[] = principal?.permissions ?? []
  const roles: readonly string[] = principal?.roles ?? []
  if (!roles.includes('admin') && !roles.includes('super_admin') && !permissions.includes('iam:policy:write')) {
    throw new ApiError(403, 'FORBIDDEN', 'Admin access required')
  }

  const data = await parseBody(c, UpdatePolicySchema)
  const policy = await getDefaultPolicy()

  // Validate minLength < maxLength
  const newMin = data.minLength ?? policy.minLength
  const newMax = data.maxLength ?? policy.maxLength
  if (newMin > newMax) {
    throw new ApiError(400, 'VALIDATION_ERROR', 'minLength must not exceed maxLength')
  }

  const updated = await prisma.passwordPolicy.update({
    where: { id: policy.id },
    data: {
      ...(data.name !== undefined ? { name: data.name } : {}),
      ...(data.minLength !== undefined ? { minLength: data.minLength } : {}),
      ...(data.maxLength !== undefined ? { maxLength: data.maxLength } : {}),
      ...(data.requireUppercase !== undefined ? { requireUppercase: data.requireUppercase } : {}),
      ...(data.requireLowercase !== undefined ? { requireLowercase: data.requireLowercase } : {}),
      ...(data.requireNumbers !== undefined ? { requireNumbers: data.requireNumbers } : {}),
      ...(data.requireSpecial !== undefined ? { requireSpecial: data.requireSpecial } : {}),
      ...(data.maxAgeDays !== undefined ? { maxAgeDays: data.maxAgeDays } : {}),
      ...(data.historyCount !== undefined ? { historyCount: data.historyCount } : {}),
      ...(data.lockoutAttempts !== undefined ? { lockoutAttempts: data.lockoutAttempts } : {}),
      ...(data.lockoutDurationMin !== undefined ? { lockoutDurationMin: data.lockoutDurationMin } : {}),
    },
  })

  return c.json({ policy: updated })
})

// ── Check password strength (public — for strength meters) ──
passwordPolicyRouter.post('/strength', async (c) => {
  const { password } = await parseBody(c, StrengthCheckSchema)
  const policy = await getDefaultPolicy()
  const errors = validatePasswordPolicy(password, policy)
  const strength = calculatePasswordStrength(password)

  return c.json({
    strength,
    meetsPolicy: errors.length === 0,
    errors,
  })
})
