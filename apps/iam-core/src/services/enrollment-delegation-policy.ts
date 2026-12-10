import { parseLinkAudience } from '@hivemagnus/hive-common/contracts'
import type { JWTPayload } from 'jose'
import { INSTALLATION_CLAIM, resolveInstallationAccess } from './installation-access.js'
import { ENROLLMENT_ACTOR } from './token-exchange-policy.js'

export type EnrollmentProduct = 'emberpath' | 'hivemem'

export function enrollmentPermissionAllowed(product: EnrollmentProduct, permission: string): boolean {
  if (product === 'emberpath') return permission === 'router:keys:write'
  return permission.startsWith('hivemem:') && !permission.includes('*') && !permission.startsWith('hivemem:admin:all')
}

export function enrollmentPermissionHeld(product: EnrollmentProduct, permission: string, held: ReadonlySet<string>): boolean {
  return held.has(permission) || (product === 'hivemem' && held.has('hivemem:admin:all'))
}

/** A linked delegation must name the same server in its audience and installation claim. */
export async function assertLinkedEnrollmentDelegation(payload: JWTPayload): Promise<void> {
  const audience = parseLinkAudience(payload.aud)
  const installationId = payload[INSTALLATION_CLAIM]
  const actor = payload['act']
  if (!audience || (audience.product !== 'emberpath' && audience.product !== 'hivemem') ||
    installationId !== audience.serverId || typeof payload.sub !== 'string' ||
    !actor || typeof actor !== 'object' || Array.isArray(actor) ||
    Object.keys(actor).length !== 1 || (actor as Record<string, unknown>)['sub'] !== ENROLLMENT_ACTOR) {
    throw new Error('Invalid installation-bound enrollment delegation')
  }
  const access = await resolveInstallationAccess(payload.sub, audience.serverId)
  if (!access) throw new Error('Enrollment installation is inactive or not granted')
  const { product } = audience
  const permissions = payload['permissions']
  const held = new Set(access.permissions)
  if (!Array.isArray(permissions) || permissions.length === 0 ||
    !permissions.every(permission => typeof permission === 'string' &&
      enrollmentPermissionAllowed(product, permission) && enrollmentPermissionHeld(product, permission, held))) {
    throw new Error('Enrollment installation permissions are no longer granted')
  }
}
