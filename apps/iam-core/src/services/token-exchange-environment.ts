/**
 * The environment layer of the token-exchange policies: the built-in policy and
 * IAM_TOKEN_EXCHANGE_POLICIES, read once when the server starts. It lives apart from the engine
 * (token-exchange.ts) so that the policy registry (policy-registry.ts) can layer run-time
 * policies on top of it without loading the engine.
 */
import { builtinClientPolicies } from './client-policies.js'
import { ROUTER_PROXY_CLIENT_ID } from './router-operator.js'
import { parseTokenExchangePolicies, type TokenExchangePolicy } from './token-exchange-policy.js'

/** This API as a token-exchange audience (the audience middleware/auth.ts accepts delegated tokens for). */
export const IAM_API_AUDIENCE = 'oathweave'

/**
 * Policies that need no configuration, in the shape of IAM_TOKEN_EXCHANGE_POLICIES.
 *
 * `hive-router`: a person signed in to the gateway's console with the gateway's own client; the
 * gateway trades that person's token (access or refresh, both issued to it) for a five-minute
 * token for this API. It can carry the permissions the gateway's own client token can
 * (client-policies.ts), cut to the ones the person holds, so the console reaches the same routes
 * as before and each request is authorized as the person (privilege-guard.ts). It applies to the
 * seeded client as it is: no `token-exchange` entry in the client's grant types is needed, and a
 * client an administrator turned off exchanges nothing. An IAM_TOKEN_EXCHANGE_POLICIES entry for
 * `hive-router` replaces it.
 */
export const BUILTIN_TOKEN_EXCHANGE_POLICIES: Readonly<Record<string, TokenExchangePolicy>> = Object.freeze({
  [ROUTER_PROXY_CLIENT_ID]: {
    subjectAudiences: [],
    subjectTokenTypes: ['access_token', 'refresh_token'],
    audiences: {
      [IAM_API_AUDIENCE]: { permissions: [...builtinClientPolicies[ROUTER_PROXY_CLIENT_ID]!.permissions], lifetimeSeconds: 300, actors: [] },
    },
  },
})

export const tokenExchangePolicies: Readonly<Record<string, TokenExchangePolicy>> = Object.freeze({
  ...BUILTIN_TOKEN_EXCHANGE_POLICIES,
  ...parseTokenExchangePolicies(process.env.IAM_TOKEN_EXCHANGE_POLICIES),
})
