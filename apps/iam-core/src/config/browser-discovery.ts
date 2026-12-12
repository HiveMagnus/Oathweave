import { z } from 'zod'

/** Metadata comes from operator configuration, never request host/proxy headers. */
export const discoveryMetadataUrl = z.url().refine(value => {
  let url: URL
  try { url = new URL(value) } catch { return false }
  return url.protocol === 'https:' && !url.username && !url.password &&
    !url.search && !url.hash && !value.includes('?') && !value.includes('#') && !/[\u0000-\u0020\\]/.test(value)
}, 'must be an HTTPS URL without credentials, query, fragment or whitespace')

export const browserDiscoveryConfigurationSchema = z.object({
  IAM_BROWSER_ISSUER: discoveryMetadataUrl,
  IAM_BROWSER_AUTHORIZATION_URL: discoveryMetadataUrl,
  IAM_BROWSER_API_BASE_URL: discoveryMetadataUrl,
}).superRefine((source, context) => {
  // Format issues are already reported above; cross-field validation must not throw.
  if (![source.IAM_BROWSER_ISSUER,source.IAM_BROWSER_AUTHORIZATION_URL,source.IAM_BROWSER_API_BASE_URL].every(value=>discoveryMetadataUrl.safeParse(value).success)) return
  const origin = new URL(source.IAM_BROWSER_ISSUER).origin
  if (new URL(source.IAM_BROWSER_API_BASE_URL).origin !== origin) context.addIssue({
    code: 'custom', path: ['IAM_BROWSER_API_BASE_URL'], message: 'must have the same origin as IAM_BROWSER_ISSUER',
  })
  const authorization = new URL(source.IAM_BROWSER_AUTHORIZATION_URL)
  if (authorization.origin !== origin && authorization.pathname !== '/auth/authorize') context.addIssue({
    code: 'custom', path: ['IAM_BROWSER_AUTHORIZATION_URL'], message: 'a separate browser origin must use /auth/authorize',
  })
})

export function separateAuthorizationOrigin(values: { IAM_BROWSER_ISSUER?: string | undefined; IAM_BROWSER_AUTHORIZATION_URL?: string | undefined }): string | undefined {
  if (!values.IAM_BROWSER_ISSUER || !values.IAM_BROWSER_AUTHORIZATION_URL) return undefined
  const authorization = new URL(values.IAM_BROWSER_AUTHORIZATION_URL).origin
  return authorization === new URL(values.IAM_BROWSER_ISSUER).origin ? undefined : authorization
}
