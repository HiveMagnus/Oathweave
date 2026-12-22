/** The extra memory permissions can authorize writes, inference or private project
 * access. A wildcard must never turn into an explicit user grant for them. */
export const explicitMemoryPermissions = [
  'hivemem:memories:read', 'hivemem:memories:write', 'hivemem:memories:review',
  'hivemem:inference:compare', 'hivemem:inference:media',
  'hivemem:engineering:read', 'hivemem:engineering:write', 'hivemem:engineering:review',
  'hivemem:engineering:admin', 'hivemem:engineering:private',
] as const

export function browserPermissionIntersection(ceiling: readonly string[], granted: readonly string[]): string[] {
  const held = new Set(granted)
  return ceiling.filter(permission => held.has(permission) ||
    (held.has('*') && !explicitMemoryPermissions.some(scope => scope === permission)))
}
