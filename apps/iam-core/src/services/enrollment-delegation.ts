import { formatLinkAudience, isServerId } from '@hivemagnus/hive-common/contracts'
import { prisma } from '../db/client.js'
import { ApiError, type Principal } from '../types/index.js'
import { delegate } from './token-exchange.js'
import { ENROLLMENT_ACTOR } from './token-exchange-policy.js'
import { enrollmentPermissionAllowed, enrollmentPermissionHeld, type EnrollmentProduct } from './enrollment-delegation-policy.js'
import { INSTALLATION_CLAIM, resolveInstallationAccess } from './installation-access.js'

/**
 * A delegation for the operator's own session, minted by the token-exchange engine with the
 * server-owned `oathweave-enrollment` actor: `clientId` and `act.sub` are that actor,
 * `delegationVersion` is 1, the audience is exact, the lifetime 60 seconds, and the permissions
 * are exactly those requested, each of which the operator must still hold. For a linked
 * installation use its exact product audience and current installation-scoped grants. This
 * identity reaches only UserInfo at IAM and never acquires refresh tokens.
 */
export async function enrollmentDelegation(
  principal: Principal,
  product: EnrollmentProduct,
  requested: readonly string[],
  installationId?: string,
): Promise<string> {
  if (principal.actorType !== 'USER' || !principal.sessionId) throw new ApiError(403, 'INTERACTIVE_SESSION_REQUIRED', 'Enrollment requires an interactive identity')
  // No chains: a delegated token cannot delegate again.
  if (principal.act !== undefined) throw new ApiError(403, 'INTERACTIVE_SESSION_REQUIRED', 'Enrollment requires the operator\'s own session, not a delegated token')
  const session = await prisma.session.findFirst({
    where: { id: principal.sessionId, userId: principal.sub, revokedAt: null, expiresAt: { gt: new Date() }, user: { active: true } },
    select: { id: true, createdAt: true, stepUpVerifiedAt: true },
  })
  if (!session) throw new ApiError(401, 'SESSION_REVOKED', 'Identity session is inactive')
  let installationGrants: Awaited<ReturnType<typeof resolveInstallationAccess>> = null
  if (installationId !== undefined) {
    if (!isServerId(installationId)) throw new ApiError(400, 'INVALID_INSTALLATION', 'Invalid linked installation ID')
    installationGrants = await resolveInstallationAccess(principal.sub, installationId)
    if (!installationGrants) throw new ApiError(403, 'INSTALLATION_ACCESS_DENIED', 'This installation is inactive or not granted to the operator')
  }
  const { accessToken } = await delegate({
    clientId: ENROLLMENT_ACTOR,
    act: { sub: ENROLLMENT_ACTOR },
    subject: {
      sub: principal.sub,
      sessionId: session.id,
      authTime: Math.floor((session.stepUpVerifiedAt ?? session.createdAt).getTime() / 1000),
    },
    target: {
      audience: installationId === undefined ? product : formatLinkAudience(product, installationId),
      lifetimeSeconds: 60,
      offered: [],
      allows: (permission) => enrollmentPermissionAllowed(product, permission),
      covered: (permission, held) => enrollmentPermissionHeld(product, permission, held),
    },
    ...(installationGrants ? { resolvedGrants: installationGrants } : {}),
    requested,
    mode: 'exact',
    insufficient: () => new ApiError(403, 'PRODUCT_PERMISSION_REQUIRED', 'The operator must hold every delegated product permission or its product-admin grant'),
    identityClaims: false,
    scopeClaim: false,
    extraClaims: { delegationVersion: 1, ...(installationId !== undefined ? { [INSTALLATION_CLAIM]: installationId } : {}) },
    subjectTokenType: 'enrollment_session',
  })
  return accessToken
}
