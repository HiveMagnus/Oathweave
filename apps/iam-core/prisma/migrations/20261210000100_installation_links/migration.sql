-- Agent server links. Existing clients are tenant-wide until a link explicitly owns a new client.
CREATE TABLE "linked_installations" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "origin" TEXT NOT NULL,
    "ca" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'pending' CHECK ("status" IN ('pending', 'active', 'suspended', 'revoked', 'left')),
    "accessMode" TEXT NOT NULL DEFAULT 'explicit' CHECK ("accessMode" IN ('explicit', 'tenant-wide')),
    "products" TEXT NOT NULL,
    "clientSecretHashes" TEXT NOT NULL,
    "linkProtocol" INTEGER NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);
CREATE INDEX "linked_installations_status_id_idx" ON "linked_installations"("status", "id");
-- A retired installation reserves its ID, but its origin can be enrolled under a new ID.
CREATE UNIQUE INDEX "linked_installations_current_origin_key" ON "linked_installations"("origin")
    WHERE "status" IN ('pending', 'active', 'suspended');

ALTER TABLE "clients" ADD COLUMN "installationId" TEXT REFERENCES "linked_installations"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
CREATE INDEX "clients_installationId_idx" ON "clients"("installationId");

CREATE TABLE "installation_keys" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "installationId" TEXT NOT NULL,
    "publicKey" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "retiredAt" DATETIME,
    CONSTRAINT "installation_keys_installationId_fkey" FOREIGN KEY ("installationId")
        REFERENCES "linked_installations" ("id") ON DELETE RESTRICT ON UPDATE CASCADE
);
CREATE INDEX "installation_keys_installationId_idx" ON "installation_keys"("installationId");
CREATE UNIQUE INDEX "installation_keys_current_key" ON "installation_keys"("installationId") WHERE "retiredAt" IS NULL;

CREATE TABLE "installation_join_tokens" (
    "tokenSha256" TEXT NOT NULL PRIMARY KEY,
    "opsOrigin" TEXT NOT NULL,
    "opsCaSha256" TEXT NOT NULL,
    "issuedBy" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" DATETIME NOT NULL,
    "consumedAt" DATETIME
);
CREATE INDEX "installation_join_tokens_expiresAt_idx" ON "installation_join_tokens"("expiresAt");

CREATE TABLE "installation_link_nonces" (
    "keyId" TEXT NOT NULL,
    "nonce" TEXT NOT NULL,
    "expiresAt" DATETIME NOT NULL,
    PRIMARY KEY ("keyId", "nonce"),
    CONSTRAINT "installation_link_nonces_keyId_fkey" FOREIGN KEY ("keyId")
        REFERENCES "installation_keys" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "installation_link_nonces_keyId_expiresAt_idx" ON "installation_link_nonces"("keyId", "expiresAt");

CREATE TABLE "installation_role_assignments" (
    "installationId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "roleId" TEXT NOT NULL,
    "grantedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "grantedBy" TEXT,
    PRIMARY KEY ("installationId", "userId", "roleId"),
    CONSTRAINT "installation_role_assignments_installationId_fkey" FOREIGN KEY ("installationId")
        REFERENCES "linked_installations" ("id") ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT "installation_role_assignments_userId_fkey" FOREIGN KEY ("userId")
        REFERENCES "users" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "installation_role_assignments_roleId_fkey" FOREIGN KEY ("roleId")
        REFERENCES "roles" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "installation_role_assignments_userId_idx" ON "installation_role_assignments"("userId");
CREATE INDEX "installation_role_assignments_roleId_idx" ON "installation_role_assignments"("roleId");
