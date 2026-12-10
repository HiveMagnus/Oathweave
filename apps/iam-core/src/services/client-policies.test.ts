import { afterEach, expect, it } from 'vitest';
import { builtinClientPolicies, clientCredentialsPolicy, parseClientPolicies } from './client-policies.js';
import { policyRegistry } from './policy-registry.js';
afterEach(() => policyRegistry.clearDatabaseLayer());
it('defaults to no machine clients and refuses privileged wildcard policies or built-in overrides', () => {
  expect(parseClientPolicies()).toEqual({});
  expect(() => parseClientPolicies('{"hive-router":{}}')).toThrow();
  expect(() => parseClientPolicies(JSON.stringify({ example: { audience: 'example', permissions: ['*'], rotationOwner: 'owner' } }))).toThrow();
  expect(parseClientPolicies(JSON.stringify({ example: { audience: 'example', rotationOwner: 'owner' } })).example?.permissions).toEqual([]);
});
it('keeps client_credentials tokens on the native issuer unless a policy selects the browser issuer', () => {
  const policies = parseClientPolicies(JSON.stringify({
    native: { audience: 'example', rotationOwner: 'owner' },
    browser: { audience: 'example', rotationOwner: 'owner', issuer: 'browser' },
  }));
  expect(policies.native?.issuer).toBe('native');
  expect(policies.browser?.issuer).toBe('browser');
  expect(() => parseClientPolicies(JSON.stringify({ example: { audience: 'example', rotationOwner: 'owner', issuer: 'https://identity.example.com' } }))).toThrow();
});
it('gives a client its built-in or configured policy through the registry while nothing is stored', () => {
  for (const clientId of [...Object.keys(builtinClientPolicies), 'unlisted']) {
    expect(policyRegistry.machineClientPolicy(clientId)).toEqual({ ok: true, policy: clientCredentialsPolicy(clientId), source: clientCredentialsPolicy(clientId) ? 'builtin' : undefined });
    expect(policyRegistry.machinePermissionCeiling(clientId)).toEqual([...(clientCredentialsPolicy(clientId)?.permissions ?? [])]);
  }
});
it('adds stored audience grants to a client without touching the built-in policies', () => {
  expect(policyRegistry.replaceDatabaseLayer({
    machineGrants: [
      { clientId: 'collector', audience: 'cindertrace@alpha', permissions: ['cindertrace:events:read'], installationId: 'alpha' },
      { clientId: 'collector', audience: 'cindertrace@beta', permissions: ['cindertrace:events:read'], installationId: 'beta' },
      // Built-in policies may not be redefined by a stored grant either.
      { clientId: 'security-exporter', audience: 'oathweave', permissions: ['iam:users:write'] },
      { clientId: 'example-portal', audience: 'hive-registry', permissions: [] },
    ],
  })).toHaveLength(2);
  expect(policyRegistry.machineAudiences('collector')).toEqual(['cindertrace@alpha', 'cindertrace@beta']);
  expect(policyRegistry.machineClientPolicy('collector', 'cindertrace@beta')).toMatchObject({ ok: true, source: 'database', policy: { audience: 'cindertrace@beta', lifetimeSeconds: 900, issuer: 'native' } });
  // Several audiences and none of them from the environment: the request must name one.
  expect(policyRegistry.machineClientPolicy('collector')).toEqual({ ok: false, reason: 'audience_required' });
  expect(policyRegistry.machineClientPolicy('collector', 'cindertrace@gamma')).toEqual({ ok: false, reason: 'audience_not_granted' });
  expect(policyRegistry.machineClientPolicy('security-exporter')).toEqual({ ok: true, policy: builtinClientPolicies['security-exporter'], source: 'builtin' });
  expect(policyRegistry.machineAudiences('security-exporter')).toEqual(['hive-router']);
  expect(policyRegistry.machineAudiences('example-portal')).toEqual(['example-portal']);
});
