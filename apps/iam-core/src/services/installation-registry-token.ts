import { randomUUID } from 'node:crypto'
import { env } from '../config/env.js'
import { getPrivateKey, getSigningKeyId } from '../utils/keys.js'
import { signAccessToken } from './access-token-grants.js'
import { browserIssuer } from './browser-policies.js'
import { INSTALLATION_CLAIM } from './installation-access.js'
import { REGISTRY_AUDIENCE } from './policy-registry.js'

/** Mint the Registry writer credential only inside an active server's signed request transaction. */
export async function issueInstallationRegistryToken(installationId: string) {
  const [privateKey, signingKeyId] = await Promise.all([getPrivateKey(), getSigningKeyId()])
  const now = Math.floor(Date.now() / 1000)
  const expiresIn = Math.min(env.JWT_ACCESS_TTL, 900)
  const clientId = `${installationId}_registry`
  const accessToken = await signAccessToken({
    sub: clientId, clientId, actorType: 'SERVICE_ACCOUNT', token_type: 'access',
    iss: browserIssuer(env.JWT_ISSUER), aud: REGISTRY_AUDIENCE, [INSTALLATION_CLAIM]: installationId,
    permissions: ['registry:installation:write'], roles: [], iat: now, exp: now + expiresIn, jti: randomUUID(),
  }, privateKey, signingKeyId)
  return { access_token: accessToken, token_type: 'Bearer', expires_in: expiresIn }
}
