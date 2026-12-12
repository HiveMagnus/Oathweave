import 'dotenv/config'
import { PrismaClient, type Prisma } from '../src/db/generated/index.js'
import { PrismaSqlite } from '../src/db/prisma-sqlite/index.js'
import * as argon2 from 'argon2'
import { planSeedClientSecret } from './seed-client-secret.js'
import {
  loadSuiteBootstrap,
  suiteAdminPermissions,
  type SuiteBootstrap,
} from './suite-bootstrap.js'

const ARGON2_OPTIONS: argon2.Options = {
  type: argon2.argon2id,
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 4,
}

async function hashRequiredSeedSecret(secret: string | undefined): Promise<string> {
  if (!secret) throw new Error('Validated confidential client seed secret required')
  return argon2.hash(secret, ARGON2_OPTIONS)
}

const adapter = new PrismaSqlite({
  url: process.env['DATABASE_URL'] ?? 'file:./prisma/iam.db',
})
const prisma = new PrismaClient({ adapter })

const SYSTEM_ROLES = [
  {
    name: 'SUPER_ADMIN',
    label: 'Super Administrator',
    description: 'Full platform control — users, roles, clients, system config',
    isSystem: true,
    permissions: [
      'iam:users:read',
      'iam:users:write',
      'iam:users:delete',
      'iam:roles:read',
      'iam:roles:write',
      'iam:sa:read',
      'iam:sa:write',
      'iam:sa:delete',
      'iam:clients:read',
      'iam:clients:write',
      'iam:audit:read',
      'iam:keys:read',
      'iam:sessions:revoke',
      'iam:system:login',
      'iam:system:sudo',
      'iam:system:deploy',
      'iam:tokens:introspect',
    ],
  },
  {
    name: 'IAM_ADMIN',
    label: 'IAM Administrator',
    description: 'Manage users, roles, service accounts, clients',
    isSystem: true,
    permissions: [
      'iam:users:read',
      'iam:users:write',
      'iam:users:delete',
      'iam:roles:read',
      'iam:roles:write',
      'iam:sa:read',
      'iam:sa:write',
      'iam:sa:delete',
      'iam:clients:read',
      'iam:clients:write',
      'iam:audit:read',
      'iam:keys:read',
      'iam:sessions:revoke',
      'iam:tokens:introspect',
    ],
  },
  {
    name: 'OPERATOR',
    label: 'Operator',
    description:
      'Read all resources, revoke sessions; cannot change roles or users',
    isSystem: true,
    permissions: [
      'iam:users:read',
      'iam:roles:read',
      'iam:sa:read',
      'iam:clients:read',
      'iam:audit:read',
      'iam:keys:read',
      'iam:sessions:revoke',
      'iam:tokens:introspect',
    ],
  },
  {
    name: 'VIEWER',
    label: 'Viewer',
    description: 'Read-only access to audit logs and user listings',
    isSystem: true,
    permissions: ['iam:users:read', 'iam:audit:read'],
  },
  {
    name: 'SERVICE',
    label: 'Service Account',
    description: 'Assigned to service accounts; validate tokens from backends',
    isSystem: true,
    permissions: ['iam:tokens:introspect'],
  },
  {
    name: 'DEPLOY_AGENT',
    label: 'Deploy Agent',
    description: 'Authorize software deployment events via the Ubuntu agent',
    isSystem: true,
    permissions: [
      'iam:system:login',
      'iam:system:deploy',
      'iam:tokens:introspect',
    ],
  },
]

async function seedRecords(
  database: Prisma.TransactionClient,
  suite: SuiteBootstrap | undefined,
) {
  console.log('Seeding IAM database...')

  // Upsert all system roles
  for (const role of SYSTEM_ROLES) {
    const data = {
      ...role,
      permissions: JSON.stringify(role.permissions),
    }
    await database.role.upsert({
      where: { name: role.name },
      update: {
        label: data.label,
        description: data.description,
        permissions: data.permissions,
      },
      create: data,
    })
    console.log(`  ✓ Role: ${role.name}`)
  }

  // Create default super admin user
  const adminEmail = process.env['SEED_ADMIN_EMAIL'] ?? 'admin@iam.local'
  const adminPassword = process.env['SEED_ADMIN_PASSWORD']
  const adminUsername = process.env['SEED_ADMIN_USERNAME'] ?? 'admin'
  if (!adminPassword || adminPassword.length < 16) {
    throw new Error(
      'SEED_ADMIN_PASSWORD is required and must contain at least 16 characters',
    )
  }

  const passwordHash = await argon2.hash(adminPassword, {
    type: argon2.argon2id,
    memoryCost: 65536,
    timeCost: 3,
    parallelism: 4,
  })

  const superAdminRole = await database.role.findUniqueOrThrow({
    where: { name: 'SUPER_ADMIN' },
  })

  const admin = await database.user.upsert({
    where: { email: adminEmail },
    update: {},
    create: {
      ...(suite ? { id: suite.adminId } : {}),
      email: adminEmail,
      username: adminUsername,
      displayName: 'IAM Administrator',
      passwordHash,
      passwordChangedAt: new Date(),
      active: true,
    },
  })

  await database.userRoleAssignment.upsert({
    where: { userId_roleId: { userId: admin.id, roleId: superAdminRole.id } },
    update: {},
    create: { userId: admin.id, roleId: superAdminRole.id },
  })
  console.log(`  ✓ Admin user: ${adminEmail}`)

  // Create default client for Hive
  const hiveClientSecretFromEnv = process.env['SEED_HIVE_CLIENT_SECRET']
  if (hiveClientSecretFromEnv && hiveClientSecretFromEnv.length < 32) {
    throw new Error(
      'SEED_HIVE_CLIENT_SECRET must contain at least 32 characters',
    )
  }
  const existingHiveClient = await database.client.findUnique({
    where: { name: 'hive' },
  })
  const hiveSecretPlan = planSeedClientSecret({
    clientName: 'hive',
    envName: 'SEED_HIVE_CLIENT_SECRET',
    clientExists: existingHiveClient !== null,
    existingSecretHash: existingHiveClient?.secretHash ?? null,
    suppliedSecret: hiveClientSecretFromEnv,
  })
  const hiveClientSecretHash =
    hiveSecretPlan === 'preserve'
      ? undefined
      : await hashRequiredSeedSecret(hiveClientSecretFromEnv)

  const configuredHivePublicUrl = process.env['SEED_HIVE_PUBLIC_URL']?.replace(
    /\/+$/,
    '',
  )
  const hivePublicUrl = configuredHivePublicUrl ?? 'https://hive.example.com'
  await database.client.upsert({
    where: { name: 'hive' },
    update: {
      firstParty: true,
      clientType: 'confidential',
      ...(configuredHivePublicUrl
        ? { redirectUris: JSON.stringify([configuredHivePublicUrl]) }
        : {}),
      grantTypes: '["authorization_code","refresh_token","client_credentials"]',
      ...(hiveSecretPlan === 'provision' && hiveClientSecretHash !== undefined
        ? { secretHash: hiveClientSecretHash }
        : {}),
    },
    create: {
      name: 'hive',
      description: 'Hive Control Plane',
      secretHash: hiveClientSecretHash ?? null,
      active: true,
      clientType: 'confidential',
      firstParty: true,
      redirectUris: JSON.stringify([hivePublicUrl]),
      grantTypes: '["authorization_code","refresh_token","client_credentials"]',
    },
  })
  console.log(`  ✓ Client: hive`)

  const securityExporterSecret =
    process.env['SEED_SECURITY_EXPORTER_CLIENT_SECRET']
  if (securityExporterSecret) {
    if (securityExporterSecret.length < 32) {
      throw new Error(
        'SEED_SECURITY_EXPORTER_CLIENT_SECRET must contain at least 32 characters',
      )
    }
    const existingSecurityExporterClient = await database.client.findUnique({
      where: { id: 'security-exporter' },
    })
    const securityExporterSecretPlan = planSeedClientSecret({
      clientName: 'security-exporter',
      envName: 'SEED_SECURITY_EXPORTER_CLIENT_SECRET',
      clientExists: existingSecurityExporterClient !== null,
      existingSecretHash: existingSecurityExporterClient?.secretHash ?? null,
      suppliedSecret: securityExporterSecret,
    })
    const securityExporterSecretHash =
      securityExporterSecretPlan === 'preserve'
        ? undefined
        : await argon2.hash(securityExporterSecret, ARGON2_OPTIONS)
    await database.client.upsert({
      where: { id: 'security-exporter' },
      update: {
        name: 'security-exporter',
        description: 'Read-only IAM audit and security event exporter',
        firstParty: true,
        clientType: 'confidential',
        redirectUris: '[]',
        grantTypes: '["client_credentials"]',
        ...(securityExporterSecretPlan === 'provision' && securityExporterSecretHash !== undefined
          ? { secretHash: securityExporterSecretHash }
          : {}),
      },
      create: {
        id: 'security-exporter',
        name: 'security-exporter',
        description: 'Read-only IAM audit and security event exporter',
        secretHash: securityExporterSecretHash ?? null,
        active: true,
        clientType: 'confidential',
        firstParty: true,
        redirectUris: '[]',
        grantTypes: '["client_credentials"]',
      },
    })
    console.log('  ✓ Client: security-exporter (iam:audit:read only)')
  }

  const examplePortalSecret = process.env['SEED_EXAMPLE_PORTAL_CLIENT_SECRET']
  if (examplePortalSecret) {
    if (examplePortalSecret.length < 32) {
      throw new Error(
        'SEED_EXAMPLE_PORTAL_CLIENT_SECRET must contain at least 32 characters',
      )
    }
    const existingExamplePortalClient = await database.client.findUnique({
      where: { id: 'example-portal' },
    })
    const examplePortalSecretPlan = planSeedClientSecret({
      clientName: 'example-portal',
      envName: 'SEED_EXAMPLE_PORTAL_CLIENT_SECRET',
      clientExists: existingExamplePortalClient !== null,
      existingSecretHash: existingExamplePortalClient?.secretHash ?? null,
      suppliedSecret: examplePortalSecret,
    })
    const examplePortalSecretHash =
      examplePortalSecretPlan === 'preserve'
        ? undefined
        : await argon2.hash(examplePortalSecret, ARGON2_OPTIONS)
    const examplePortalRedirectUri =
      process.env['SEED_EXAMPLE_PORTAL_REDIRECT_URI'] ??
      'https://client.example.com/api/auth/callback/hive-iam'
    await database.client.upsert({
      where: { id: 'example-portal' },
      update: {
        name: 'example-portal',
        description: 'Example Portal read-only OIDC client',
        firstParty: true,
        clientType: 'confidential',
        redirectUris: JSON.stringify([examplePortalRedirectUri]),
        grantTypes:
          '["authorization_code","refresh_token","client_credentials"]',
        ...(examplePortalSecretPlan === 'provision' && examplePortalSecretHash !== undefined
          ? { secretHash: examplePortalSecretHash }
          : {}),
      },
      create: {
        id: 'example-portal',
        name: 'example-portal',
        description: 'Example Portal read-only OIDC client',
        secretHash: examplePortalSecretHash ?? null,
        active: true,
        clientType: 'confidential',
        firstParty: true,
        redirectUris: JSON.stringify([examplePortalRedirectUri]),
        grantTypes:
          '["authorization_code","refresh_token","client_credentials"]',
      },
    })
    console.log(
      '  ✓ Client: example-portal (aud=example-portal, example-portal:read only)',
    )
  }

  if (suite) {
    const role = await database.role.create({
      data: {
        name: 'SUITE_ADMIN',
        label: 'Suite Administrator',
        description: 'Explicit initial console resource grants',
        isSystem: false,
        permissions: JSON.stringify(suiteAdminPermissions(suite)),
      },
    })
    await database.userRoleAssignment.create({
      data: { userId: admin.id, roleId: role.id },
    })
    for (const client of suite.clients) {
      await database.client.create({
        data: {
          id: client.id,
          name: client.id,
          description: `HiveXUI ${client.audience} browser client`,
          clientType: 'public',
          active: true,
          firstParty: client.firstParty,
          redirectUris: JSON.stringify(client.redirectUris),
          grantTypes: '["authorization_code"]',
        },
      })
    }
    console.log('  ✓ Initial suite resource grants and public browser clients')
  }

  console.log('\nSeed completed.')
}

async function main() {
  const suite = loadSuiteBootstrap(process.env)
  await prisma.$transaction(
    async (database) => {
      if (
        suite &&
        ((await database.user.count()) !== 0 ||
          (await database.client.count()) !== 0)
      )
        throw new Error(
          'Suite bootstrap requires an empty identity store; existing installations require reviewed account linking and client registration',
        )
      await seedRecords(database, suite)
    },
    { timeout: 120_000 },
  )
}

main()
  .catch((e) => {
    console.error(e)
    process.exit(1)
  })
  .finally(() => prisma.$disconnect())
