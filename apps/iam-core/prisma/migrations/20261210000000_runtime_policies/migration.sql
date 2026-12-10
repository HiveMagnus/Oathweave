-- Run-time policies: the database layer of the policy registry. Three new tables and nothing
-- else; no existing table or row is changed. The environment layer (IAM_MACHINE_CLIENT_POLICIES,
-- IAM_BROWSER_CLIENT_POLICIES, IAM_TOKEN_EXCHANGE_POLICIES) keeps working unchanged and wins
-- wherever both layers name the same thing. All three tables start empty.
CREATE TABLE "machine_client_audience_grants" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "clientId" TEXT NOT NULL,
    "audience" TEXT NOT NULL,
    "permissions" TEXT NOT NULL DEFAULT '[]',
    "lifetimeSeconds" INTEGER NOT NULL DEFAULT 900,
    "issuer" TEXT NOT NULL DEFAULT 'native',
    "installationId" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);
CREATE UNIQUE INDEX "machine_client_audience_grants_clientId_audience_key" ON "machine_client_audience_grants"("clientId", "audience");
CREATE INDEX "machine_client_audience_grants_installationId_idx" ON "machine_client_audience_grants"("installationId");
CREATE TABLE "browser_client_policies" (
    "clientId" TEXT NOT NULL PRIMARY KEY,
    "audience" TEXT NOT NULL,
    "permissions" TEXT NOT NULL DEFAULT '[]',
    "installationId" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);
CREATE INDEX "browser_client_policies_installationId_idx" ON "browser_client_policies"("installationId");
CREATE TABLE "token_exchange_policies" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "clientId" TEXT NOT NULL,
    "audience" TEXT NOT NULL,
    "permissions" TEXT NOT NULL,
    "lifetimeSeconds" INTEGER NOT NULL DEFAULT 300,
    "actors" TEXT NOT NULL DEFAULT '[]',
    "subjectAudiences" TEXT NOT NULL DEFAULT '[]',
    "subjectTokenTypes" TEXT NOT NULL DEFAULT '["access_token"]',
    "installationId" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);
CREATE UNIQUE INDEX "token_exchange_policies_clientId_audience_key" ON "token_exchange_policies"("clientId", "audience");
CREATE INDEX "token_exchange_policies_installationId_idx" ON "token_exchange_policies"("installationId");
