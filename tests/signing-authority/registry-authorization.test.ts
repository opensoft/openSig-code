// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { after, test, type TestContext } from 'node:test';

import { authorizeAuthority } from '../../src/api/auth/authority.ts';
import { loadOperatorAuthConfig } from '../../src/api/auth/config.ts';
import { createOperatorAuthenticator } from '../../src/api/auth/operator.ts';
import { observeAuthorityRegistry, type RegistryLookup } from '../../src/domain/authority/registry.ts';
import { openDatabase } from '../../src/storage/db/index.ts';
import { insertAuthorityEntity, readAuthorityEntity, readRegistryObservation } from '../../src/storage/repositories/authority-entities.ts';
import { loadMigrations, sha256Hex } from '../../src/storage/schema/migrations.ts';
import { ALPHA, alphaTenantRow, authInput, bearer, cleanup, tenantDatabase } from '../server/support.mjs';
import { createViktoryFixtures } from './fixtures/viktory.ts';

after(cleanup);

const vik = createViktoryFixtures();
const entity = { ...vik.entity, tenantId: String(ALPHA.id) };
const unrelated = { ...vik.otherEntity, tenantId: entity.tenantId };
const otherTenant = vik.otherTenantEntity.tenantId;
const absent = { tenantId: entity.tenantId, entityId: 'missing_authority_entity' };
const missing = { ok: false, status: 404, code: 'not_found' };

function world(t: TestContext) {
  const rows: Record<string, ReturnType<typeof alphaTenantRow>> = {
    [entity.tenantId]: alphaTenantRow(),
    [otherTenant]: alphaTenantRow(),
  };
  const path = tenantDatabase(rows);
  const db = openDatabase({ path });
  t.after(() => db.close());

  // Temporary schema only. The supported chain ends at 0019 and leaves 0020 to T019.
  const chain = loadMigrations();
  assert.equal(db.checkSchema(), chain.length);
  const sql = readFileSync(new URL('../../src/storage/schema/pending/authority-registry.sql', import.meta.url), 'utf8');
  const version = chain.length + 1;
  const staged = [...chain, { version, name: String(version).padStart(4, '0') + '-authority-registry.sql', sql, sha256: sha256Hex(sql) }];
  assert.equal(db.migrate(staged).version, version);
  assert.equal(db.checkSchema(staged), version);
  assert.deepEqual(db.migrate(staged).applied, []);
  const store = db.forTenant(entity.tenantId);
  const other = db.forTenant(otherTenant);
  db.transaction(() => {
    insertAuthorityEntity(store, entity);
    insertAuthorityEntity(store, unrelated);
    insertAuthorityEntity(other, entity);
  });
  return { db, path, store, other };
}

test('[AI-REGISTRY-01] persist dated observations and retain exact prior evidence', async (t) => {
  const { db, store, other } = world(t);
  const identity = { jurisdiction: entity.jurisdiction, registrationId: entity.registrationId, legalName: entity.legalName };
  assert.deepEqual(readAuthorityEntity(store, entity.entityId), { tenantId: entity.tenantId, entityId: entity.entityId, ...identity });

  const responses: RegistryLookup[] = [
    { status: 'found', identity, standing: 'good_standing', source: vik.registry.goodStanding.source, observedAt: vik.registry.goodStanding.observedAt },
    { status: 'found', identity, standing: 'not_in_good_standing', source: 'synthetic_registry', observedAt: '2026-11-24T17:00:00Z' },
    { status: 'found', identity: { ...identity, legalName: vik.registry.mismatch.legalName }, standing: 'good_standing',
      source: 'synthetic_registry', observedAt: '2026-11-24T18:00:00.000Z' },
    { status: 'unavailable', source: vik.registry.unavailable.source, observedAt: '2026-11-24T19:00:00Z' },
  ];
  for (const [index, standing] of ['good_standing', 'not_in_good_standing', 'mismatch', 'unavailable'].entries()) {
    const response = responses[index];
    assert.ok(response);
    const result = await observeAuthorityRegistry(db, entity, {
      async lookup(request) { assert.deepEqual(request, identity); return response; },
    });
    assert.equal(result.status, 'recorded');
    assert.equal(result.observation.standing, standing);
    assert.equal(result.observation.observedAt, new Date(response.observedAt).toISOString());
    assert.equal(result.observation.source, response.source);
    assert.deepEqual(result.observation.identity, response.status === 'found' ? response.identity : null);
    assert.deepEqual(readRegistryObservation(store, entity.entityId, result.observation.id), result.observation);
    assert.equal(readRegistryObservation(store, unrelated.entityId, result.observation.id), undefined);
    assert.equal(readRegistryObservation(other, entity.entityId, result.observation.id), undefined);
  }
  assert.equal(store.count('authority_registry_observations', { entity_id: entity.entityId }), 4);
  const unavailableDate = { async lookup() {
    return { status: 'unavailable', source: 'synthetic_registry', observedAt: '2026-02-30T10:00:00Z' } as const;
  } };
  await assert.rejects(observeAuthorityRegistry(db, entity, unavailableDate), /valid UTC timestamp/);
  assert.equal(store.count('authority_registry_observations', { entity_id: entity.entityId }), 4);
  assert.equal((await observeAuthorityRegistry(db, absent, { async lookup() { assert.fail('missing entity reached provider'); } })).status, 'denied');
});

test('[AI-REGISTRY-02] database refuses overwrites and grants referencing another tenant', async (t) => {
  const { db, path, store, other } = world(t);
  const result = await observeAuthorityRegistry(db, entity, { async lookup() {
    return { status: 'unavailable', source: 'synthetic_registry', observedAt: vik.registry.unavailable.observedAt } as const;
  } });
  assert.equal(result.status, 'recorded');
  assert.throws(() => db.transaction(() => other.insert('authority_entity_grants', {
    entity_id: unrelated.entityId, principal_ref: 'op_synthetic_authority_001', capability: 'reviewer',
  })), /constraint/i);
  const raw = new DatabaseSync(path);
  try {
    const update = raw.prepare("UPDATE authority_registry_observations SET source = 'different' WHERE tenant_id = ? AND id = ?");
    assert.throws(() => update.run(entity.tenantId, result.observation.id), /immutable/);
    const replace = raw.prepare('INSERT OR REPLACE INTO authority_registry_observations SELECT * FROM authority_registry_observations WHERE tenant_id = ? AND id = ?');
    assert.throws(() => replace.run(entity.tenantId, result.observation.id), /already exists/);
  } finally {
    raw.close();
  }
  assert.deepEqual(readRegistryObservation(store, entity.entityId, result.observation.id), result.observation);
});

test('[AI-AUTH-01] human role, scope, tenant, entity and current grant are independently required', (t) => {
  const { db, store } = world(t);
  const auth = createOperatorAuthenticator(loadOperatorAuthConfig(authInput()));
  const scopes = 'authority:read authority:submit authority:review';
  function authenticate(who: string, sub: string, scope = scopes) {
    const result = auth.authenticate({ authorization: 'Bearer ' + bearer(who, { sub, scope }) });
    assert.equal(result.ok, true);
    return result.principal;
  }
  const submitter = authenticate('sender', 'synthetic-authority-submitter');
  const reviewer = authenticate('sender', 'synthetic-authority-reviewer');
  const admin = authenticate('admin', 'synthetic-authority-unassigned-admin');
  const service = authenticate('service', 'synthetic-authority-hermes');
  const wrongScope = authenticate('sender', 'synthetic-authority-reviewer', 'envelopes:read');
  db.transaction(() => {
    store.insert('authority_entity_grants', { entity_id: entity.entityId, principal_ref: submitter.ref, capability: 'submitter' });
    store.insert('authority_entity_grants', { entity_id: entity.entityId, principal_ref: reviewer.ref, capability: 'reviewer' });
  });

  assert.deepEqual(authorizeAuthority(db, 'listAuthoritySubmissions', submitter, entity), { ok: true });
  assert.deepEqual(authorizeAuthority(db, 'listAuthoritySubmissions', reviewer, entity), { ok: true });
  assert.deepEqual(authorizeAuthority(db, 'submitAuthorityEvidence', submitter, entity), { ok: true });
  assert.deepEqual(authorizeAuthority(db, 'readPrivateAuthorityEvidence', reviewer, entity), { ok: true });
  assert.deepEqual(authorizeAuthority(db, 'reviewAuthorityEvidence', reviewer, entity), { ok: true });
  assert.deepEqual(authorizeAuthority(db, 'reviewAuthorityEvidence', submitter, entity), missing);
  assert.deepEqual(authorizeAuthority(db, 'readPrivateAuthorityEvidence', submitter, entity), missing);
  assert.deepEqual(authorizeAuthority(db, 'submitAuthorityEvidence', reviewer, entity), missing);
  assert.deepEqual(authorizeAuthority(db, 'readPrivateAuthorityEvidence', reviewer, unrelated), missing);
  assert.deepEqual(authorizeAuthority(db, 'readPrivateAuthorityEvidence', reviewer, absent), missing);
  assert.deepEqual(authorizeAuthority(db, 'readPrivateAuthorityEvidence', reviewer, { ...entity, tenantId: otherTenant }), missing);
  assert.deepEqual(authorizeAuthority(db, 'readPrivateAuthorityEvidence', admin, entity), missing);
  assert.deepEqual(authorizeAuthority(db, 'reviewAuthorityEvidence', wrongScope, entity), { ok: false, status: 403, code: 'forbidden' });
  assert.deepEqual(authorizeAuthority(db, 'readPrivateAuthorityEvidence', service, entity), { ok: false, status: 403, code: 'forbidden' });
  assert.deepEqual(authorizeAuthority(db, 'readPrivateAuthorityEvidence', null, entity), { ok: false, status: 401, code: 'unauthenticated' });
  db.transaction(() => store.delete('authority_entity_grants', { entity_id: entity.entityId, principal_ref: reviewer.ref, capability: 'reviewer' }));
  assert.deepEqual(authorizeAuthority(db, 'readPrivateAuthorityEvidence', reviewer, entity), missing);
});
