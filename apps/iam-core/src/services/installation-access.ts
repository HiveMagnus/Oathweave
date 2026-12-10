import { prisma } from '../db/client.js'
import { ApiError } from '../types/index.js'
import { parsePermissionList, tokenGrantsFrom, userTokenGrants, type TokenGrants } from './effective-grants.js'

export const INSTALLATION_CLAIM = 'hive_installation'

/** IAM permissions are never available through the linked issuer. A converted tenant’s wildcard
 * is internal input to the browser product ceiling, never a signed permission. */
function agentGrants(grants: TokenGrants, tenantWide = false): TokenGrants {
  return {
    roles: grants.roles,
    permissions: grants.permissions.filter((permission) => !permission.startsWith('iam:') && (!permission.includes('*') || (tenantWide && permission === '*'))),
  }
}

/** An active linked server with explicit access requires one assignment to that server. */
export async function resolveInstallationAccess(userId: string, installationId: string): Promise<TokenGrants | null> {
  const [user, link] = await Promise.all([
    prisma.user.findUnique({ where: { id: userId }, select: { active: true } }),
    prisma.linkedInstallation.findUnique({
      where: { id: installationId },
      select: {
        status: true,
        accessMode: true,
        roleAssignments: {
          where: { userId },
          select: { role: { select: { name: true, permissions: true } } },
          orderBy: { roleId: 'asc' },
        },
      },
    }),
  ])
  if (!user?.active || link?.status !== 'active') return null
  if (link.accessMode === 'tenant-wide') return agentGrants(await userTokenGrants(userId), true)
  if (link.accessMode !== 'explicit' || link.roleAssignments.length === 0) return null
  return agentGrants(tokenGrantsFrom(link.roleAssignments.map(({ role }) => ({
    name: role.name, permissions: parsePermissionList(role.permissions),
  }))))
}

export async function grantInstallationRole(installationId: string, userId: string, roleId: string, grantedBy: string): Promise<void> {
  await prisma.$transaction(async (tx) => {
    const [link, user, role] = await Promise.all([
      tx.linkedInstallation.findUnique({ where: { id: installationId }, select: { status: true } }),
      tx.user.findUnique({ where: { id: userId }, select: { active: true } }),
      tx.role.findUnique({ where: { id: roleId }, select: { id: true } }),
    ])
    if (!link || link.status === 'left' || link.status === 'revoked')
      throw new ApiError(404, 'INSTALLATION_NOT_FOUND', 'Installation is not available for role assignments')
    if (!user?.active || !role) throw new ApiError(404, 'ROLE_ASSIGNMENT_TARGET_NOT_FOUND', 'The active user or role was not found')
    await tx.installationRoleAssignment.upsert({
      where: { installationId_userId_roleId: { installationId, userId, roleId } },
      create: { installationId, userId, roleId, grantedBy },
      update: {},
    })
  })
}
