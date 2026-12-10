import { beforeEach, expect, it, vi } from 'vitest'
import { generateKeyPair, exportJWK, jwtVerify, SignJWT } from 'jose'
import { Hono } from 'hono'
const mocks = vi.hoisted(() => ({ session: vi.fn(), direct: vi.fn(), groups: vi.fn(), linked: vi.fn(), audit: [] as { eventType: string; clientId?: string; detail?: Record<string, unknown> }[], keys: {} as { privateKey?: CryptoKey; publicKey?: CryptoKey; jwks?: unknown } }))
vi.mock('../db/client.js', () => ({ prisma: { session: { findFirst: mocks.session }, userRoleAssignment: { findMany: mocks.direct }, groupMember: { findMany: mocks.groups } } }))
vi.mock('./installation-access.js', () => ({ INSTALLATION_CLAIM: 'hive_installation', resolveInstallationAccess: mocks.linked }))
vi.mock('../queue/audit-queue.js', () => ({ auditQueue: { add: async (_name: string, event: (typeof mocks.audit)[number]) => { mocks.audit.push(event); return { id: '1' } } } }))
vi.mock('../config/env.js', () => ({ env: { JWT_ISSUER: 'native-identity', JWT_ACCESS_TTL: 3600 } }))
vi.mock('../utils/keys.js', () => ({ getPrivateKey: async () => mocks.keys.privateKey, getSigningKeyId: async () => 'fixture-signing', getPublishedSigningJwks: async () => mocks.keys.jwks }))
const { enrollmentDelegation } = await import('./enrollment-delegation.js')
const { assertLinkedEnrollmentDelegation } = await import('./enrollment-delegation-policy.js')
const { delegate } = await import('./token-exchange.js')
const { verifyAccessToken } = await import('./token-service.js')
const { authMiddleware } = await import('../middleware/auth.js')
const pair = await generateKeyPair('RS256'); mocks.keys.privateKey = pair.privateKey; mocks.keys.publicKey = pair.publicKey; mocks.keys.jwks = { keys: [{ ...await exportJWK(pair.publicKey), kid: 'fixture-signing' }] }
const principal = { sub: 'fixture-subject', actorType: 'USER' as const, sessionId: 'fixture-session', clientId: 'hivexui-oathweave', roles: [], permissions: ['iam:sa:write'], email: undefined, username: undefined }
beforeEach(() => {
 vi.stubEnv('IAM_BROWSER_ISSUER','https://identity.example.com');vi.stubEnv('IAM_ENROLLMENT_PRODUCTS_JSON','{}')
 mocks.session.mockResolvedValue({ id:'fixture-session',createdAt:new Date(),stepUpVerifiedAt:null })
 // The operator holds router keys directly and the HiveMem product-admin grant through a group.
 mocks.direct.mockResolvedValue([{role:{name:'Fixture Role',permissions:JSON.stringify(['router:keys:write'])}}])
 mocks.groups.mockResolvedValue([{group:{roles:[{role:{name:'Fixture Group Role',permissions:JSON.stringify(['hivemem:admin:all'])}}]}}])
 mocks.linked.mockReset()
 mocks.audit.length = 0
})
it('uses a dedicated server identity with exact audience, a 60-second lifetime and downscoped current grants',async()=>{
 const token = await enrollmentDelegation(principal,'hivemem',['hivemem:admin:agents','hivemem:memories:read'])
 const {payload}=await jwtVerify(token,pair.publicKey,{issuer:'https://identity.example.com',audience:'hivemem'})
 expect(payload).toMatchObject({sub:principal.sub,clientId:'oathweave-enrollment',actorType:'USER',sessionId:principal.sessionId,roles:[],permissions:['hivemem:admin:agents','hivemem:memories:read']})
 expect(Number(payload.exp)-Number(payload.iat)).toBe(60)
 expect(await verifyAccessToken(token)).toMatchObject({clientId:'oathweave-enrollment'})
 expect(payload.permissions).not.toContain('hivemem:admin:all')
 // Minted by the token-exchange engine: the enrollment actor acts, and the mint is audited.
 expect(payload.act).toEqual({sub:'oathweave-enrollment'})
 expect(payload.delegationVersion).toBe(1)
 expect(typeof payload.auth_time).toBe('number')
 expect(payload).not.toHaveProperty('scope'); expect(payload).not.toHaveProperty('email'); expect(payload).not.toHaveProperty('username')
 expect(mocks.audit).toContainEqual(expect.objectContaining({eventType:'oauth.token_exchange_delegated',clientId:'oathweave-enrollment',detail:expect.objectContaining({audience:'hivemem',subjectTokenType:'enrollment_session'})}))
 await expect(enrollmentDelegation(principal,'emberpath',['router:keys:write','router:providers:write'])).rejects.toThrow(/operator/)
 await expect(enrollmentDelegation(principal,'hivemem',['hivemem:admin:all'])).rejects.toThrow(/operator/)
})
it('cannot authorize IAM mutations or authenticate service identities, and session revocation is checked again by receiving APIs',async()=>{
 const token=await enrollmentDelegation(principal,'emberpath',['router:keys:write'])
 const app=new Hono().use('*',authMiddleware).get('/api/v1/users',c=>c.json({ok:true})).get('/api/v1/oauth/userinfo',c=>c.json({sub:c.get('principal').sub}))
 expect((await app.request('/api/v1/users',{headers:{Authorization:'Bearer '+token}})).status).toBe(401)
 expect((await app.request('/api/v1/oauth/userinfo',{headers:{Authorization:'Bearer '+token}})).status).toBe(200)
 await expect(enrollmentDelegation({...principal,actorType:'SERVICE_ACCOUNT'},'emberpath',['router:keys:write'])).rejects.toThrow(/interactive/)
 mocks.session.mockResolvedValue(null)
 await expect(verifyAccessToken(token)).rejects.toThrow(/inactive or revoked/)
 await expect(enrollmentDelegation(principal,'emberpath',['router:keys:write'])).rejects.toThrow(/inactive/)
})
it('rejects wrong delegation audiences, missing binding claims and excess token lifetime even with a trusted signing key',async()=>{
 const now=Math.floor(Date.now()/1000)
 for(const mutation of [{aud:'oathweave'},{actorType:'SERVICE_ACCOUNT'},{sessionId:undefined},{delegationVersion:undefined},{exp:now+61}]){
 const token=await new SignJWT({actorType:'USER',clientId:'oathweave-enrollment',delegationVersion:1,sessionId:'fixture-session',roles:[],permissions:['router:keys:write'],aud:'emberpath',exp:now+60,...mutation}).setProtectedHeader({alg:'RS256',kid:'fixture-signing'}).setSubject('fixture-subject').setIssuer('https://identity.example.com').setIssuedAt(now).setJti('fixture-token').sign(pair.privateKey)
 await expect(verifyAccessToken(token)).rejects.toThrow(/delegation/)
 }
})
it('keeps the enrollment ceiling: a wildcard grant does not count, nothing is narrowed silently, and delegated tokens cannot delegate again',async()=>{
 mocks.direct.mockResolvedValue([{role:{name:'Everything',permissions:JSON.stringify(['*'])}}]); mocks.groups.mockResolvedValue([])
 await expect(enrollmentDelegation(principal,'emberpath',['router:keys:write'])).rejects.toThrow(/operator/)
 await expect(enrollmentDelegation(principal,'hivemem',['hivemem:memories:read'])).rejects.toThrow(/operator/)
 mocks.direct.mockResolvedValue([{role:{name:'Reader',permissions:JSON.stringify(['hivemem:memories:read'])}}])
 await expect(enrollmentDelegation(principal,'hivemem',['hivemem:memories:read','hivemem:memories:write'])).rejects.toThrow(/operator/)
 await expect(enrollmentDelegation(principal,'hivemem',[])).rejects.toThrow(/operator/)
 await expect(enrollmentDelegation(principal,'hivemem',['hivemem:*'])).rejects.toThrow(/operator/)
 await expect(enrollmentDelegation({...principal,act:{sub:'gateway'}},'hivemem',['hivemem:memories:read'])).rejects.toThrow(/delegated/)
 expect(mocks.audit).toEqual([])
})
it('binds linked enrollment to one exact product audience and the operator’s current installation access', async () => {
  vi.stubEnv('IAM_ENROLLMENT_PRODUCTS_JSON', '')
  vi.stubEnv('IAM_ENROLLMENT_INSTALLATIONS_JSON', '')
  mocks.direct.mockResolvedValue([])
  mocks.groups.mockResolvedValue([])
  mocks.linked.mockImplementation(async (userId: string, installationId: string) =>
    userId === principal.sub && installationId === 'agents-one'
      ? { roles: ['Fixture Installation Operator'], permissions: ['hivemem:admin:all'] }
      : null)
  const token = await enrollmentDelegation(principal, 'hivemem', ['hivemem:memories:read'], 'agents-one')
  const { payload } = await jwtVerify(token, pair.publicKey, {
    issuer: 'https://identity.example.com', audience: 'hivemem@agents-one',
  })
  expect(payload).toMatchObject({
    hive_installation: 'agents-one', delegationVersion: 1, permissions: ['hivemem:memories:read'],
    act: { sub: 'oathweave-enrollment' }, roles: [],
  })
  await expect(verifyAccessToken(token)).resolves.toMatchObject({ aud: 'hivemem@agents-one' })
  await expect(enrollmentDelegation(principal, 'hivemem', ['hivemem:memories:read'], 'agents-two'))
    .rejects.toMatchObject({ code: 'INSTALLATION_ACCESS_DENIED' })
  await expect(enrollmentDelegation(principal, 'emberpath', ['router:keys:write'], 'agents-one'))
    .rejects.toMatchObject({ code: 'PRODUCT_PERMISSION_REQUIRED' })
  await expect(assertLinkedEnrollmentDelegation({ ...payload, aud: 'hivemem@agents-two' }))
    .rejects.toThrow(/installation-bound/)
  await expect(assertLinkedEnrollmentDelegation({ ...payload, hive_installation: undefined }))
    .rejects.toThrow(/installation-bound/)
  mocks.linked.mockResolvedValue({ roles: ['Fixture Reader'], permissions: ['hivemem:context:read'] })
  await expect(verifyAccessToken(token)).rejects.toThrow(/no longer granted/)
  mocks.linked.mockResolvedValue(null)
  await expect(verifyAccessToken(token)).rejects.toThrow(/inactive or not granted/)
})
it('names the presented token whose expiry ends the delegation',async()=>{
 const now=Math.floor(Date.now()/1000)
 const target={audience:'emberpath',lifetimeSeconds:60,offered:[],allows:()=>true,covered:()=>true}
 const request=(notAfterSource?:'subject_token'|'actor_token')=>delegate({clientId:'gateway',act:{sub:'gateway'},subject:{sub:'fixture-subject',sessionId:'fixture-session',notAfter:now,notAfterSource},target,requested:['router:keys:write'],mode:'narrow',insufficient:()=>new Error('insufficient') as never,identityClaims:true,scopeClaim:true,subjectTokenType:'access_token'})
 await expect(request('actor_token')).rejects.toMatchObject({code:'INVALID_REQUEST',message:'actor_token has expired'})
 await expect(request('subject_token')).rejects.toMatchObject({code:'INVALID_REQUEST',message:'subject_token has expired'})
 await expect(request()).rejects.toMatchObject({message:'subject_token has expired'})
 expect(mocks.audit).toEqual([])
})
