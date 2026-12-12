/**
 * The environment layer of the token-exchange policies: the built-in policy and
 * IAM_TOKEN_EXCHANGE_POLICIES, read once when the server starts. It lives apart from the engine
 * (token-exchange.ts) so that the policy registry (policy-registry.ts) can layer run-time
 * policies on top of it without loading the engine.
 */
import { parseTokenExchangePolicies, type TokenExchangePolicy } from './token-exchange-policy.js'

/** This API as a token-exchange audience (the audience middleware/auth.ts accepts delegated tokens for). */
export const IAM_API_AUDIENCE = 'oathweave'

export const BUILTIN_TOKEN_EXCHANGE_POLICIES: Readonly<Record<string, TokenExchangePolicy>> = Object.freeze({
})

export const tokenExchangePolicies: Readonly<Record<string, TokenExchangePolicy>> = Object.freeze({
  ...BUILTIN_TOKEN_EXCHANGE_POLICIES,
  ...parseTokenExchangePolicies(process.env.IAM_TOKEN_EXCHANGE_POLICIES),
})
