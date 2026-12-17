import { issuerForClient } from './services/browser-policies.js'
import { policyRegistry } from './services/policy-registry.js'
import { establishBrowserSession, browserPrincipal, clearBrowserSession } from './middleware/browser-session.js'
import { separateAuthorizationOrigin } from './config/browser-discovery.js'
import { maintenanceActive } from './release/runtime.js'
import { Hono } from 'hono'
import { cors } from 'hono/cors'
import { bodyLimit } from 'hono/body-limit'
import { env } from './config/env.js'
import { errorHandler } from './middleware/error-handler.js'
import { accessLoggerMiddleware, requestLoggerMiddleware } from './middleware/request-logger.js'
import { allowPublicCaching, securityHeaders } from './middleware/security-headers.js'
import { healthRouter } from './routes/health.js'
import { authRouter } from './routes/auth.js'
import { usersRouter } from './routes/users.js'
import { rolesRouter } from './routes/roles.js'
import { serviceAccountsRouter } from './routes/service-accounts.js'
import { clientsRouter } from './routes/clients.js'
import { tokensRouter } from './routes/tokens.js'
import { sessionsRouter } from './routes/sessions.js'
import { hiveEventsRouter } from './routes/hive-events.js'
import { systemUsersRouter } from './routes/system-users.js'
import { auditRouter } from './routes/audit.js'
import { passwordPolicyRouter } from './routes/password-policy.js'
import { groupsRouter } from './routes/groups.js'
import { docsRouter } from './routes/docs.js'
import { oauthRouter, nativeDiscovery } from './routes/oauth.js'
import { oauthStandardRouter } from './routes/oauth-standard.js'
import { webauthnRouter } from './routes/webauthn.js'
import { devicesRouter } from './routes/devices.js'
import { enrollmentsRouter } from './routes/enrollments.js'
import { keysRouter } from './routes/keys.js'
import { installationsRouter } from './routes/installations.js'
import { enrollmentConfigurations } from './services/enrollment-runtime.js'

/** Where an issuer's discovery documents live: at the root, and under the issuer's path. */
export function issuerDiscoveryPaths(issuer: string): string[] {
  let path = ''
  try {
    const url = new URL(issuer)
    if (url.protocol === 'https:') path = url.pathname.replace(/\/+$/, '')
  } catch {
    path = ''
  }
  const paths = new Set(['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server'])
  if (path) {
    paths.add(`${path}/.well-known/openid-configuration`)
    paths.add(`/.well-known/oauth-authorization-server${path}`)
  }
  return [...paths]
}

export function createApp(): Hono {
  if (Object.keys(enrollmentConfigurations()).length) issuerForClient('oathweave-enrollment', env.JWT_ISSUER)
  // The environment's policies only: a stored policy is checked when it is written, and one
  // that no longer fits the configuration must not stop the server.
  for (const clientId of [...policyRegistry.environmentBrowserClientIds(), ...policyRegistry.environmentBrowserIssuedMachineClients()]) issuerForClient(clientId, env.JWT_ISSUER)
  const app = new Hono()
  app.use('*',async(c,next)=>{if(maintenanceActive(new URL(c.req.url).pathname))return c.json({error:'Hive is undergoing maintenance'},503);await next();return undefined})

  app.use('*', bodyLimit({
    maxSize: env.MAX_REQUEST_BODY_BYTES,
    onError: (c) => c.json({ error: 'PAYLOAD_TOO_LARGE', message: 'Request body too large' }, 413),
  }))

  // ── CORS ──────────────────────────────────────────────────────────
  app.use(
    '*',
    cors({
      origin: env.CORS_ORIGIN.split(',').map((o) => o.trim()),
      allowHeaders: [
        'Authorization',
        'X-Oathweave-Browser',
        'Content-Type',
        'x-client-id',
        'x-client-secret',
        'x-agent-token',
        'x-request-id',
        'x-hive-request-id',
      ],
      allowMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      credentials: true,
    }),
  )

  // ── Request logger ────────────────────────────────────────────────
  app.use('*', accessLoggerMiddleware)
  app.use('*', securityHeaders)
  app.use('/api/v1/*', requestLoggerMiddleware)

  app.use('/api/v1/auth/*', establishBrowserSession)
  app.use('/api/v1/mfa/webauthn/*', establishBrowserSession)
  app.get('/api/v1/browser/session', async c => { const principal=await browserPrincipal(c); c.header('Cache-Control','no-store'); return principal ? c.json({principal}) : c.json({error:'LOGIN_REQUIRED'},401) })
  app.post('/api/v1/browser/logout', async c => { await clearBrowserSession(c); return c.json({ok:true}) })
  // Relay this exact public document at /.well-known/webauthn on the existing RP ID host.
  app.get('/api/v1/mfa/webauthn/related-origins', c => {
    const origin = separateAuthorizationOrigin(env)
    if (!origin || !env.IAM_BROWSER_ISSUER || origin !== env.WEBAUTHN_RP_ORIGIN ||
        new URL(env.IAM_BROWSER_ISSUER).hostname !== env.WEBAUTHN_RP_ID)
      return c.json({ error: 'NOT_FOUND' }, 404)
    c.header('Cache-Control', 'public, max-age=300')
    allowPublicCaching(c)
    return c.json({ origins: [origin] })
  })

  // ── Routes ────────────────────────────────────────────────────────
  app.route('/api/v1/health', healthRouter)
  app.route('/api/v1/auth', authRouter)
  app.route('/api/v1/users', usersRouter)
  app.route('/api/v1/roles', rolesRouter)
  app.route('/api/v1/service-accounts', serviceAccountsRouter)
  app.route('/api/v1/clients', clientsRouter)
  app.route('/api/v1/tokens', tokensRouter)
  app.route('/api/v1/sessions', sessionsRouter)
  app.route('/api/v1/hive', hiveEventsRouter)
  app.route('/api/v1/system-users', systemUsersRouter)
  app.route('/api/v1/audit', auditRouter)
  app.route('/api/v1/password-policy', passwordPolicyRouter)
  app.route('/api/v1/groups', groupsRouter)
  app.route('/api/v1/oauth', oauthRouter)
  app.route('/api/v1/oauth', oauthStandardRouter)
  app.route('/api/v1/mfa/webauthn', webauthnRouter)
  app.route('/api/v1/devices', devicesRouter)
  app.route('/api/v1/enrollments', enrollmentsRouter)
  app.route('/api/v1/keys', keysRouter)
  app.route('/api/v1/installations', installationsRouter)
  app.route('/api/docs', docsRouter)

  // ── Discovery at the issuer (OpenID Connect Discovery §4, RFC 8414 §3) ──
  for (const path of issuerDiscoveryPaths(env.JWT_ISSUER)) app.get(path, nativeDiscovery)

  // ── 404 ──────────────────────────────────────────────────────────
  app.notFound((c) => c.json({ error: 'NOT_FOUND', message: 'Route not found' }, 404))

  // ── Error handler ─────────────────────────────────────────────────
  app.onError(errorHandler)

  return app
}
