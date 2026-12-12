-- Retain attribution for historical events while revoking the former proxy.
UPDATE "clients" SET "active" = false, "grantTypes" = '[]', "firstParty" = false
WHERE "id" = 'hive-router';
