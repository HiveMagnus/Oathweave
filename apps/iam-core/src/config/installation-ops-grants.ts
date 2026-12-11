import { z } from 'zod'

const product = z.enum(['emberpath', 'hivemem', 'hiveskills', 'chattermost', 'emberfold'])
const permissions = z.array(z.string().regex(/^[a-z][a-z0-9-]*(?::[a-z0-9-]+)+$/).max(128)).min(1).max(32)
const products = z.partialRecord(product, permissions).superRefine((value, context) => {
  for (const [name, scopes] of Object.entries(value)) {
    if (!scopes.every(scope => scope.startsWith(name + ':')) || new Set(scopes).size !== scopes.length)
      context.addIssue({ code: 'custom', path: [name], message: 'scopes must be unique and within the named product' })
  }
})
const grants = z.record(z.string().regex(/^[a-zA-Z0-9_-]{1,100}$/), products)

export const installationOpsGrantsSchema = z.string().default('{}').transform((raw, context) => {
  try {
    const parsed = grants.safeParse(JSON.parse(raw))
    if (parsed.success) return parsed.data
  } catch {
    // Only report the schema, never the contents entered in the configuration.
  }
  context.addIssue({ code: 'custom', message: 'must map Ops client IDs to linked products and exact product permissions' })
  return z.NEVER
})
