import { createHash, randomBytes } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import {
  createInstallationDirectory, createLinkJoinRequest, generateLinkKey,
  linkKeyFingerprint, linkRequestBodySha256, parseLinkJoinToken, signLinkProof, signLinkRequest, validateLinkDocument,
} from '@hivemagnus/hive-common/link'
import { decodeJwt } from 'jose'
import { afterAll, beforeAll, expect, it, vi } from 'vitest'

vi.mock('ioredis', async () => (await import('../test-support/fake-redis.js')).ioredisModule)
vi.mock('../queue/audit-queue.js', async () => (await import('../test-support/fake-redis.js')).auditQueueModule)

const { startRealApp } = await import('../test-support/real-app.js')
const origin = 'https://ops.example.com'
const api = origin + '/api/oathweave'
const caSha256 = 'a'.repeat(64)
const opsService = 'fixture-ops-service'
const opsSecret = 'fixture-ops-service-credential'
const app = await startRealApp({
  IAM_PUBLIC_URL: api, IAM_BROWSER_ISSUER: api, IAM_BROWSER_API_BASE_URL: api, CORS_ORIGIN: origin,
  IAM_BROWSER_AUTHORIZATION_URL: origin + '/auth/authorize', IAM_LINK_CA_SHA256: caSha256,
  IAM_LINK_OPS_GRANTS_JSON: JSON.stringify({ [opsService]: { hivemem: ['hivemem:workspaces:write'] } }),
})
const { resolveInstallationAccess } = await import('../services/installation-access.js')
const { env } = await import('../config/env.js')
const base = '/api/v1/installations'
const operatorPermissions = ['iam:clients:read', 'iam:clients:write', 'iam:roles:read', 'iam:roles:write', 'iam:users:read', 'memories:read']
let operatorToken: string
let ca: string

beforeAll(async () => {
  await app.createClient({ id: opsService, secret: opsSecret, clientType: 'confidential', grantTypes: ['client_credentials'] })
  await app.createUser({ username: 'link-operator', password: 'join-operator-fixture', roles: [{ name: 'LINK_OPERATOR', permissions: operatorPermissions }] })
  operatorToken = (await app.login('link-operator', 'join-operator-fixture')).accessToken
  const certificate = join(app.directory, 'fixture-ca.pem')
  execFileSync('openssl', ['req', '-x509', '-nodes', '-newkey', 'ed25519', '-days', '1',
    '-subj', '/CN=fixture.example.com', '-keyout', join(app.directory, 'fixture-ca.key'), '-out', certificate], { stdio: 'ignore' })
  ca = readFileSync(certificate, 'utf8')
})
afterAll(async () => {
  await app.prisma.$disconnect()
  rmSync(app.directory, { recursive: true, force: true })
})

const operator = (path: string, method: string, body?: unknown) => app.request(base + path, {
  method, headers: { authorization: `Bearer ${operatorToken}`, 'content-type': 'application/json' },
  ...(body === undefined ? {} : { body: JSON.stringify(body) }),
})
const agentSecret = () => randomBytes(32).toString('base64url')
const hash = (secret: string) => createHash('sha256').update(secret).digest('hex')

async function requestJoin(id: string) {
  const key = generateLinkKey()
  const secret = agentSecret()
  const issuance = await operator('/join-tokens', 'POST')
  expect(issuance.status).toBe(201)
  const { token } = await issuance.json() as { token: string }
  expect(parseLinkJoinToken(token)).toMatchObject({ ok: true, value: { origin, caSha256 } })
  const joinRequest = createLinkJoinRequest(key.privateKey, {
    token, origin: `https://${id}.example.com`, serverId: id, products: ['hivemem'], ca,
    clientSecretHashes: { hivemem: hash(secret) },
  })
  const joined = await app.request(base + '/join', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(joinRequest),
  })
  expect(joined.status, await joined.clone().text()).toBe(202)
  const response: unknown = await joined.json()
  expect(response).toMatchObject({ id, status: 'pending' })
  expect(JSON.stringify(response)).not.toContain(hash(secret))
  expect(JSON.stringify(response)).not.toContain(token)
  return { key, secret, approve: () => operator(`/${id}/approve`, 'POST', { keyFingerprint: linkKeyFingerprint(key.keyId) }) }
}

function signed(id: string, key: ReturnType<typeof generateLinkKey>, path: string, method: string, body?: unknown) {
  const serialized = body === undefined ? undefined : JSON.stringify(body)
  const headers = signLinkRequest(key.privateKey, {
    serverId: id, audience: origin, pathWithQuery: '/installations' + path, method,
    ...(serialized === undefined ? {} : { body: serialized }),
  })
  return () => app.request(base + path, { method, headers, ...(serialized === undefined ? {} : { body: serialized }) })
}

function productToken(clientId: string, secret: string, audience?: string) {
  return app.request('/api/v1/oauth/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: clientId, client_secret: secret, grant_type: 'client_credentials', ...(audience ? { audience } : {}) }),
  })
}

it('gives the same Ops client exact product grants for approved links and stops issuance on suspension or leave', async () => {
  const first = 'agents-grants-first'
  const second = 'agents-grants-second'
  const a = await requestJoin(first)
  const b = await requestJoin(second)
  const request = (id: string) => app.request('/api/v1/oauth/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: opsService, client_secret: opsSecret, grant_type: 'client_credentials',
      audience: `hivemem@${id}`, scope: 'hivemem:workspaces:write' }),
  })
  expect((await a.approve()).status).toBe(200)
  const issued = await request(first)
  expect(issued.status).toBe(200)
  expect(decodeJwt((await issued.json() as { access_token: string }).access_token)).toMatchObject({
    aud: `hivemem@${first}`, clientId: opsService, permissions: ['hivemem:workspaces:write'],
  })
  expect((await request(second)).status).toBe(400)
  expect((await b.approve()).status).toBe(200)
  expect((await request(second)).status).toBe(200)
  expect((await operator(`/${first}/suspend`, 'POST')).status).toBe(200)
  expect((await request(first)).status).toBe(400)
  expect((await request(second)).status).toBe(200)
  expect((await operator(`/${first}/resume`, 'POST')).status).toBe(200)
  expect((await request(first)).status).toBe(200)
  const leave = signed(first, a.key, '/self/leave', 'POST')
  expect((await leave()).status).toBe(204)
  expect((await leave()).status).toBe(401)
  expect((await signed(first, a.key, '/self/leave', 'POST')()).status).toBe(204)
  expect((await signed(first, b.key, '/self/leave', 'POST')()).status).toBe(401)
  expect((await signed(first, a.key, '/self', 'GET')()).status).toBe(401)
  expect((await signed(first, a.key, '/self/registry-token', 'POST')()).status).toBe(401)
  expect((await request(first)).status).toBe(400)
  expect((await request(second)).status).toBe(200)
})

it('joins, approves, and keeps link credentials scoped through rotation and revocation', async () => {
  const id = 'agents-flow'
  expect((await app.request(base + '/join-tokens', { method: 'POST' })).status).toBe(401)
  const { key, secret, approve } = await requestJoin(id)
  const clientId = `${id}_hivemem`
  const readPending = signed(id, key, '/self', 'GET')
  const pending = await readPending()
  expect(pending.status).toBe(202)
  expect(await pending.json()).toEqual({ id, keyId: key.keyId, status: 'pending' })
  expect((await readPending()).status).toBe(401)
  expect((await signed(id, generateLinkKey(), '/self', 'GET')()).status).toBe(401)
  expect((await signed(id, key, '/self/registry-token', 'POST')()).status).toBe(401)
  expect(await app.prisma.client.findUnique({ where: { id: clientId } })).toBeNull()
  expect((await operator(`/${id}/approve`, 'POST', { keyFingerprint: '0'.repeat(64) })).status).toBe(409)
  expect((await approve()).status).toBe(200)
  const browser = await app.prisma.client.findUniqueOrThrow({ where: { id: `hivexui-agents--${id}` } })
  expect(browser).toMatchObject({ installationId: id, clientType: 'public', secretHash: null })
  expect(JSON.parse(browser.redirectUris)).toEqual([`https://${id}.example.com/auth/callback`])

  const legacyMutation = (path: string, method: string, data?: unknown) => app.request('/api/v1/clients/' + path, {
    method, headers: { authorization: `Bearer ${operatorToken}`, 'content-type': 'application/json' },
    ...(data === undefined ? {} : { body: JSON.stringify(data) }),
  })
  expect((await legacyMutation(clientId, 'PATCH', { active: false })).status).toBe(409)
  expect((await legacyMutation(browser.id, 'PATCH', { redirectUris: ['https://other.example.com/auth/callback'] })).status).toBe(409)
  expect((await legacyMutation(clientId + '/rotate-secret', 'POST')).status).toBe(409)
  expect((await legacyMutation(clientId, 'DELETE')).status).toBe(409)

  const getLink = signed(id, key, '/self', 'GET')
  const document = await getLink()
  expect(document.status).toBe(200)
  expect(validateLinkDocument(await document.json(), { strict: true })).toMatchObject({
    ok: true, value: { serverId: id, issuer: api, audiences: { hivemem: `hivemem@${id}` }, clientIds: { hivemem: clientId, browser: `hivexui-agents--${id}` } },
  })
  expect((await getLink()).status).toBe(401)

  const director = createInstallationDirectory({
    baseUrl: api, token: operatorToken,
    fetch: async (input, init) => {
      const url = new URL(String(input))
      return app.request('/api/v1' + url.pathname.slice('/api/oathweave'.length) + url.search, init)
    },
  })
  expect(await director.list({ status: 'active' })).toContainEqual(expect.objectContaining({ id, status: 'active', ca }))

  const minted = await productToken(clientId, secret, `hivemem@${id}`)
  expect(minted.status, await minted.clone().text()).toBe(200)
  const productBearer = (await minted.json() as { access_token: string }).access_token
  expect(decodeJwt(productBearer)).toMatchObject({
    hive_installation: id, aud: `hivemem@${id}`, permissions: [], iss: api,
  })
  expect((await app.request('/api/v1/clients', { headers: { authorization: `Bearer ${productBearer}` } })).status).toBe(401)
  expect((await productToken(clientId, hash(secret))).status).toBe(401)
  expect((await productToken(clientId, secret, 'hivemem@another-server')).status).toBe(400)
  expect((await productToken(clientId, secret, 'hive-registry')).status).toBe(400)
  const registry = await signed(id, key, '/self/registry-token', 'POST')()
  expect(registry.status).toBe(200)
  const claims = decodeJwt((await registry.json() as { access_token: string }).access_token)
  expect(claims).toMatchObject({ hive_installation: id, aud: 'hive-registry', permissions: ['registry:installation:write'] })
  expect(claims.exp! - claims.iat!).toBeLessThanOrEqual(900)

  const replacement = agentSecret()
  expect((await signed(id, key, '/self/rotate-secret', 'POST', { product: 'hivemem', sha256: hash(replacement) })()).status).toBe(204)
  expect((await productToken(clientId, secret)).status).toBe(401)
  expect((await productToken(clientId, replacement)).status).toBe(200)
  const newKey = generateLinkKey()
  const body = { publicKey: newKey.publicKey }
  const proof = signLinkProof(newKey.privateKey, {
    purpose: 'rotate', serverId: id, origin: `https://${id}.example.com`, requestSha256: linkRequestBodySha256(body),
  })
  expect((await signed(id, key, '/self/rotate-key', 'POST', { ...body, proof })()).status).toBe(200)
  expect((await signed(id, key, '/self', 'GET')()).status).toBe(401)
  expect((await signed(id, newKey, '/self', 'GET')()).status).toBe(200)

  expect((await operator(`/${id}/suspend`, 'POST')).status).toBe(200)
  expect((await productToken(clientId, replacement)).status).toBe(401)
  expect((await signed(id, newKey, '/self/registry-token', 'POST')()).status).toBe(401)
  expect((await operator(`/${id}/resume`, 'POST')).status).toBe(200)
  expect((await productToken(clientId, replacement)).status).toBe(200)
  expect((await operator(`/${id}/revoke`, 'POST')).status).toBe(200)
  const retired = await app.prisma.client.findUniqueOrThrow({ where: { id: clientId } })
  expect(retired).toMatchObject({ active: false, secretHash: null })
  expect((await productToken(clientId, replacement)).status).toBe(401)
  expect((await signed(id, newKey, '/self', 'GET')()).status).toBe(401)
  expect(await director.list({ status: 'active' })).not.toContainEqual(expect.objectContaining({ id }))
})

it('assigns and withdraws roles for only the selected installation', async () => {
  const id = 'agents-roles'
  const { approve } = await requestJoin(id)
  expect((await approve()).status).toBe(200)
  const { id: userId } = await app.createUser({ username: 'linked-user', password: 'join-user-fixture', roles: [{ name: 'TENANT_READER', permissions: ['memories:read', 'iam:users:read'] }] })
  const person = (await app.login('linked-user', 'join-user-fixture')).accessToken
  const ownAccess = (installationId: string) => app.request(base + `/${installationId}/access`, { headers: { authorization: 'Bearer ' + person } })
  expect((await ownAccess(id)).status).toBe(404)
  expect((await ownAccess('never-installed')).status).toBe(404)
  const role = await app.prisma.role.create({ data: { name: 'AGENTS_READER', label: 'Agents reader', permissions: '["memories:read","iam:roles:write"]' } })
  expect(await resolveInstallationAccess(userId, id)).toBeNull()
  const beyond = await app.prisma.role.create({ data: { name: 'AGENTS_KEY_ADMIN', label: 'Agents key administrator', permissions: '["router:keys:write"]' } })
  expect((await operator(`/${id}/roles`, 'PUT', { userId, roleId: beyond.id })).status).toBe(403)
  expect((await operator(`/${id}/roles`, 'PUT', { userId, roleId: role.id })).status).toBe(204)
  expect(await resolveInstallationAccess(userId, id)).toEqual({ roles: ['AGENTS_READER'], permissions: ['memories:read'] })
  const access = await ownAccess(id)
  expect(access.status).toBe(200)
  expect(await access.json()).toEqual({ id, permissions: ['memories:read'] })
  expect(await resolveInstallationAccess(userId, 'unknown-server')).toBeNull()
  expect((await operator(`/${id}/roles/${userId}/${role.id}`, 'DELETE')).status).toBe(204)
  expect((await ownAccess(id)).status).toBe(404)
  expect(await resolveInstallationAccess(userId, id)).toBeNull()
  expect((await operator(`/${id}/access-mode`, 'PUT', { accessMode: 'tenant-wide' })).status).toBe(204)
  expect(await resolveInstallationAccess(userId, id)).toEqual({ roles: ['TENANT_READER'], permissions: ['memories:read'] })
})


it('adds and removes only the named active Agent callback with operator approval', async () => {
  const id = 'agents-callback'
  const agent = await requestJoin(id)
  const path = `/${id}/browser-callback`
  const clientId = 'hivexui-agents--' + id
  const redirectUri = origin + '/auth/callback'
  const body = { keyFingerprint: linkKeyFingerprint(agent.key.keyId), redirectUri, enabled: true }
  const oldAuthorization = env.IAM_BROWSER_AUTHORIZATION_URL
  env.IAM_BROWSER_AUTHORIZATION_URL = 'https://management.example.com/auth/authorize'
  try {
    expect((await operator(path, 'PUT', body)).status).toBe(409)
    expect((await agent.approve()).status).toBe(200)
    const sibling = await requestJoin('callback-sibling')
    expect((await sibling.approve()).status).toBe(200)
    const beforeLink = await app.prisma.linkedInstallation.findUnique({ where: { id }, include: { keys: true } })
    const beforePolicy = await app.prisma.browserClientPolicy.findUnique({ where: { clientId } })
    const beforeClient = await app.prisma.client.findUniqueOrThrow({ where: { id: clientId } })
    expect((await operator(path, 'PUT', { ...body, redirectUri: redirectUri + '?extra=true' })).status).toBe(400)
    expect((await operator(path, 'PUT', { ...body, keyFingerprint: linkKeyFingerprint(sibling.key.keyId) })).status).toBe(409)
    expect((await app.request(base + path, { method: 'PUT', body: JSON.stringify(body) })).status).toBe(401)
    for (let i = 0; i < 2; i++) expect((await operator(path, 'PUT', body)).status).toBe(200)
    expect((await operator('/callback-sibling/browser-callback', 'PUT', {
      ...body, keyFingerprint: linkKeyFingerprint(sibling.key.keyId),
    })).status).toBe(409)
    const updated = await app.prisma.client.findUniqueOrThrow({ where: { id: clientId } })
    expect(updated).toEqual({ ...beforeClient, updatedAt: updated.updatedAt,
      redirectUris: JSON.stringify([`https://${id}.example.com/auth/callback`, redirectUri]) })
    expect(await app.prisma.browserClientPolicy.findUnique({ where: { clientId } })).toEqual(beforePolicy)
    expect(await app.prisma.linkedInstallation.findUnique({ where: { id }, include: { keys: true } })).toEqual(beforeLink)
    expect((await operator(path, 'PUT', { ...body, enabled: false })).status).toBe(200)
    expect((await app.prisma.client.findUniqueOrThrow({ where: { id: clientId } })).redirectUris).toBe(beforeClient.redirectUris)
  } finally { env.IAM_BROWSER_AUTHORIZATION_URL = oldAuthorization }
})

it('binds Agent browser authorization to the Ops browser cookie as well as PKCE', async () => {
  const id = 'agents-browser'
  const { approve } = await requestJoin(id)
  expect((await approve()).status).toBe(200)
  const person = { username: 'agent-browser-person', password: 'agent-browser-fixture' }
  const { id: userId } = await app.createUser(person)
  const role = await app.prisma.role.create({ data: { name: 'LINK_BROWSER_VIEWER', label: 'Linked browser viewer', permissions: '[]' } })
  expect((await operator(`/${id}/roles`, 'PUT', { userId, roleId: role.id })).status).toBe(204)
  const linkedClient = `hivexui-agents--${id}`
  const redirectUri = `https://${id}.example.com/auth/callback`
  const verifier = randomBytes(32).toString('base64url')
  const codeChallenge = createHash('sha256').update(verifier).digest('base64url')
  const authorization = {
    clientId: linkedClient, redirectUri, responseType: 'code', codeChallenge, codeChallengeMethod: 'S256',
    state: 's'.repeat(43), nonce: 'n'.repeat(43), scope: 'openid',
  }
  const native = await app.login(person.username, person.password)
  const noBrowser = await app.request('/api/v1/oauth/authorize', {
    method: 'POST', headers: { authorization: `Bearer ${native.accessToken}`, 'content-type': 'application/json' },
    body: JSON.stringify(authorization),
  })
  expect(noBrowser.status).toBe(401)
  expect(await noBrowser.json()).not.toHaveProperty('code')
  const get = new URLSearchParams({
    client_id: linkedClient, redirect_uri: redirectUri, response_type: 'code', code_challenge: codeChallenge,
    code_challenge_method: 'S256', scope: 'openid', state: authorization.state, nonce: authorization.nonce, prompt: 'none',
  })
  const silentNative = await app.request('/api/v1/oauth/authorize?' + get, {
    headers: { authorization: `Bearer ${native.accessToken}` },
  })
  expect(silentNative.status).toBe(302)
  const refusal = new URL(silentNative.headers.get('location')!)
  expect(refusal.searchParams.get('error')).toBe('login_required')
  expect(refusal.searchParams.has('code')).toBe(false)

  const headers = { origin, 'x-oathweave-browser': 'true', 'content-type': 'application/json' }
  const login = await app.request('/api/v1/auth/login', { method: 'POST', headers, body: JSON.stringify(person) })
  expect(login.status).toBe(200)
  const signedCookie = login.headers.getSetCookie().find(value => value.startsWith('__Host-oathweave_sso='))
  expect(signedCookie).toBeDefined()
  const authenticated = await app.request('/api/v1/oauth/authorize', {
    method: 'POST', headers: { ...headers, cookie: signedCookie!.split(';')[0]! },
    body: JSON.stringify(authorization),
  })
  expect(authenticated.status).toBe(200)
  const approved = await authenticated.json() as { code: string }
  expect(approved).toMatchObject({ code: expect.any(String), state: authorization.state, iss: api })
  const browserRedirect = await app.request('/api/v1/oauth/authorize?' + get, {
    headers: { cookie: signedCookie!.split(';')[0]! },
  })
  expect(browserRedirect.status).toBe(302)
  const destination = new URL(browserRedirect.headers.get('location')!)
  expect(destination.searchParams.get('iss')).toBe(api)
  expect(destination.searchParams.get('state')).toBe(authorization.state)
  expect(destination.searchParams.has('code')).toBe(true)

  const token = await app.request('/api/v1/oauth/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', client_id: linkedClient, code: approved.code,
      code_verifier: verifier, redirect_uri: redirectUri }).toString(),
  })
  expect(token.status).toBe(200)
  const access = await token.json() as { access_token: string; id_token: string }
  const browserSession = () => app.request('/api/v1/browser/session', { headers: { cookie: signedCookie!.split(';')[0]! } })
  const signOut = (clientId: string) => app.request('/api/v1/oauth/logout', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: clientId, id_token_hint: access.id_token }).toString(),
  })
  const other = await requestJoin('other-browser')
  expect((await other.approve()).status).toBe(200)
  expect((await signOut('hivexui-agents--other-browser')).status).toBe(400)
  expect((await browserSession()).status).toBe(200)
  expect(await (await signOut(linkedClient)).json()).toEqual({ signedOut: true })
  expect(await (await signOut(linkedClient)).json()).toEqual({ signedOut: true })
  expect((await browserSession()).status).toBe(401)
  const userInfo = (bearer: string) => app.request('/api/v1/oauth/userinfo', { headers: { authorization: 'Bearer ' + bearer } })
  expect((await userInfo(access.access_token)).status).toBe(401)
  expect((await userInfo(native.accessToken)).status).toBe(200)
})
