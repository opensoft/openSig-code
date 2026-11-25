// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { after, test, type TestContext } from 'node:test';

import { loadOperatorAuthConfig } from '../../src/api/auth/config.ts';
import { createOperatorAuthenticator } from '../../src/api/auth/operator.ts';
import { writeZip } from '../../src/artifacts/zip.ts';
import {
  AUTHORITY_DOCX, AUTHORITY_PDF, submitAuthorityEvidence, type AuthorityUploadRequest,
} from '../../src/domain/authority/intake.ts';
import { verifyChain } from '../../src/storage/audit/index.ts';
import { openBlobStore } from '../../src/storage/blobs/index.ts';
import { openDatabase } from '../../src/storage/db/index.ts';
import { insertAuthorityEntity } from '../../src/storage/repositories/authority-entities.ts';
import {
  appendEvidenceReview, AUTHORITY_PENDING_BLOBS, evidenceReviewHistory, readEvidenceSubmission, type EvidenceReview,
} from '../../src/storage/repositories/authority-evidence.ts';
import { recoverAuthorityOrphanBlobs } from '../../src/storage/retention/index.ts';
import { loadMigrations, sha256Hex } from '../../src/storage/schema/migrations.ts';
import { ALPHA, alphaTenantRow, authInput, bearer, cleanup, tempDir, tenantDatabase } from '../server/support.mjs';
import { createViktoryFixtures } from './fixtures/viktory.ts';

after(cleanup);
const vik = createViktoryFixtures();
const tenantId = String(ALPHA.id);
const entity = { ...vik.entity, tenantId };
const anotherEntity = { ...vik.otherEntity, tenantId };
const otherTenant = vik.otherTenantEntity.tenantId;
const document = vik.governingDocuments.standing;
const amended = vik.governingDocuments.separateApproval;
const docx = readFileSync(new URL('./fixtures/intake-operating-agreement.docx', import.meta.url));
const now = '2026-11-24T16:00:00.000Z';

function openWorld(t: TestContext) {
  const rows: Record<string, ReturnType<typeof alphaTenantRow>> = { [tenantId]: alphaTenantRow(), [otherTenant]: alphaTenantRow() };
  const path = tenantDatabase(rows);
  const db = openDatabase({ path });
  t.after(() => db.close());
  const migrations = loadMigrations();
  assert.equal(db.checkSchema(), migrations.length);
  // The test DB uses an isolated chain. These staged migrations have no production number.
  const testChain = [...migrations, ...['authority-registry', 'authority-evidence'].map((name, index) => {
    const version = migrations.length + index + 1;
    const sql = readFileSync(new URL('../../src/storage/schema/pending/' + name + '.sql', import.meta.url), 'utf8');
    return { version, name: String(version).padStart(4, '0') + '-' + name + '.sql', sql, sha256: sha256Hex(sql) };
  })];
  assert.equal(db.migrate(testChain).version, testChain.length);
  const store = db.forTenant(tenantId);
  const blobs = openBlobStore({ root: tempDir('authority-evidence-blobs') });
  const auth = createOperatorAuthenticator(loadOperatorAuthConfig(authInput()));
  function operator(who: string, sub: string) {
    const identity = auth.authenticate({ authorization: 'Bearer ' + bearer(who, { sub, scope: 'authority:read authority:submit authority:review' }) });
    assert.equal(identity.ok, true);
    return identity.principal;
  }
  const submitter = operator('sender', 'synthetic-upload-submitter');
  const alternate = operator('sender', 'synthetic-upload-other');
  const reviewer = operator('sender', 'synthetic-upload-reviewer');
  const service = operator('service', 'synthetic-upload-service');
  db.transaction(() => {
    insertAuthorityEntity(store, entity);
    insertAuthorityEntity(store, anotherEntity);
    insertAuthorityEntity(db.forTenant(otherTenant), entity);
    for (const record of [
      [entity.entityId, submitter.ref, 'submitter'], [entity.entityId, alternate.ref, 'submitter'],
      [anotherEntity.entityId, submitter.ref, 'submitter'], [entity.entityId, reviewer.ref, 'reviewer'],
    ] as const) {
      const [entity_id, principal_ref, capability] = record;
      store.insert('authority_entity_grants', { entity_id, principal_ref, capability });
    }
  });
  const deps = { db, blobs, clock: () => new Date(now) };
  const request = (override: Partial<AuthorityUploadRequest> = {}): AuthorityUploadRequest => ({
    principal: submitter, entity, evidenceType: 'operating_agreement', mediaType: AUTHORITY_PDF,
    operationKey: 'authority-upload-retry-001', chunks: [document.bytes], ...override,
  });
  return { deps, db, store, path, blobs, request, submitter, alternate, reviewer, service, testChain };
}

test('[AI-PERSIST-01] keep immutable receipt, scoped blob and complete review history across reopen', async (t) => {
  const { deps, db, path, store, blobs, request, reviewer, testChain } = openWorld(t);
  const result = await submitAuthorityEvidence(deps, request({
    chunks: [document.bytes.subarray(0, 20), document.bytes.subarray(20)], declaredBytes: document.bytes.length,
  }));
  assert.equal(result.ok, true);
  const id = result.receipt.submissionId;
  const stored = readEvidenceSubmission(store, entity.entityId, id);
  assert.ok(stored);
  assert.deepEqual(stored.origin, { kind: 'upload' });
  assert.equal(stored.digest, document.digest);
  assert.equal(stored.submittedAt, now);
  assert.deepEqual(blobs.readRef(tenantId, stored.blobRef), document.bytes);
  assert.equal(readEvidenceSubmission(store, anotherEntity.entityId, id), undefined);
  assert.equal(readEvidenceSubmission(db.forTenant(otherTenant), entity.entityId, id), undefined);
  assert.throws(() => blobs.readRef(otherTenant, stored.blobRef));
  const initial: EvidenceReview = { expectedRevision: 1, reviewerRef: reviewer.ref, reviewedAt: now, disposition: 'needs_evidence' };
  const next: EvidenceReview = {
    expectedRevision: 2, reviewerRef: reviewer.ref, reviewedAt: now, disposition: 'verified',
    corroborationSource: 'records_custodian', corroborationRef: 'synthetic-custodian-01',
    effectiveFrom: '2026-01-01T00:00:00.000Z', notes: 'Synthetic reviewer-only note',
  };
  db.transaction(() => assert.equal(appendEvidenceReview(store, entity.entityId, id, initial), 2));
  assert.throws(() => db.transaction(() => appendEvidenceReview(store, entity.entityId, id, initial)), /stale authority review revision/);
  db.transaction(() => assert.equal(appendEvidenceReview(store, entity.entityId, id, next), 3));
  const raw = new DatabaseSync(path);
  try {
    assert.throws(() => raw.prepare("UPDATE authority_evidence_submissions SET evidence_type = 'bylaws' WHERE id = ?").run(id), /immutable/);
    assert.throws(() => raw.prepare('INSERT OR REPLACE INTO authority_evidence_submissions SELECT * FROM authority_evidence_submissions WHERE id = ?').run(id), /already exists/);
    assert.throws(() => raw.prepare('DELETE FROM authority_evidence_reviews WHERE submission_id = ?').run(id), /immutable/);
    const replaceReview = raw.prepare(
      'INSERT OR REPLACE INTO authority_evidence_reviews ' +
      '(rowid, tenant_id, entity_id, submission_id, revision, expected_revision, reviewer_ref, reviewed_at, disposition) ' +
      "SELECT rowid, tenant_id, entity_id, submission_id, 4, 3, reviewer_ref, reviewed_at, 'rejected' " +
      'FROM authority_evidence_reviews WHERE submission_id = ? AND revision = 2',
    );
    assert.throws(() => replaceReview.run(id), /already exists/);
  } finally {
    raw.close();
  }
  const reopened = openDatabase({ path });
  try {
    assert.equal(reopened.checkSchema(testChain), testChain.length);
    assert.deepEqual(readEvidenceSubmission(reopened.forTenant(tenantId), entity.entityId, id), stored);
    assert.deepEqual([...evidenceReviewHistory(reopened.forTenant(tenantId), entity.entityId, id)],
      [{ ...initial, revision: 2 }, { ...next, revision: 3 }]);
  } finally {
    reopened.close();
  }
});

test('[AI-UPLOAD-01] PDF and DOCX retain bytes, audit once, and replay only within the actor and entity scope', async (t) => {
  const { deps, blobs, store, request, alternate, db } = openWorld(t);
  const [initial, simultaneous] = await Promise.all([
    submitAuthorityEvidence(deps, request()), submitAuthorityEvidence(deps, request()),
  ]);
  assert.equal(initial.ok, true);
  assert.equal(simultaneous.ok, true);
  assert.notEqual(initial.replayed, simultaneous.replayed);
  assert.deepEqual(initial.receipt, simultaneous.receipt);
  assert.equal(store.count('authority_evidence_submissions'), 1);
  assert.equal(store.count('audit_events'), 1);
  assert.equal(verifyChain(db, tenantId).ok, true);
  const audit = store.get('audit_events', { seq: 1 });
  assert.ok(audit);
  assert.equal(audit.type, 'authority.evidence_submitted');
  assert.equal(typeof audit.metadata_json, 'string');
  assert.deepEqual(JSON.parse(String(audit.metadata_json)), {
    byte_count: document.bytes.length, entity_id: entity.entityId,
    evidence_kind: 'operating_agreement', origin: 'upload', submission_id: initial.receipt.submissionId,
  });
  assert.deepEqual(await submitAuthorityEvidence(deps, request({ chunks: [amended.bytes] })),
    { ok: false, status: 409, code: 'idempotency_conflict' });
  const otherActor = await submitAuthorityEvidence(deps, request({ principal: alternate, chunks: [amended.bytes] }));
  const otherEntity = await submitAuthorityEvidence(deps, request({ entity: anotherEntity, chunks: [amended.bytes] }));
  assert.equal(otherActor.ok, true);
  assert.equal(otherEntity.ok, true);
  assert.notEqual(otherActor.receipt.submissionId, initial.receipt.submissionId);
  assert.notEqual(otherEntity.receipt.submissionId, initial.receipt.submissionId);
  const word = await submitAuthorityEvidence(deps, request({
    operationKey: 'authority-upload-docx-0001', mediaType: AUTHORITY_DOCX, chunks: [docx],
  }));
  assert.equal(word.ok, true);
  assert.equal(word.receipt.byteCount, docx.length);
  assert.deepEqual(blobs.read(tenantId, word.receipt.digest), docx);
  assert.equal(store.count('authority_evidence_submissions'), 4);
});

function docxWithRelationship(targetMode?: string, documentMarkup = '<w:p/>'): Buffer {
  const names = ['[Content_Types].xml', '_rels/.rels', 'word/document.xml'];
  const xml = [
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"' +
      (targetMode === undefined ? '' : ' TargetMode="' + targetMode + '"') + '/></Relationships>',
    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' + documentMarkup + '</w:body></w:document>',
  ];
  const placeholders = names.map((name, index) => 'z'.repeat(name.length - 1) + index);
  // The package ZIP writer emits only flat paths. Change both fixed-width name fields for this DOCX fixture.
  const archive = Buffer.from(writeZip(placeholders.map((name, index) => ({ name, data: Buffer.from(xml[index] ?? '') }))));
  for (const [index, name] of names.entries()) {
    const placeholder = placeholders[index] ?? '';
    const local = archive.indexOf(placeholder);
    const central = archive.indexOf(placeholder, local + placeholder.length);
    assert.ok(local >= 0 && central > local);
    archive.write(name, local, name.length, 'ascii');
    archive.write(name, central, name.length, 'ascii');
  }
  return archive;
}

test('[AI-UPLOAD-02] oversize, malformed, unsafe, interrupted and unauthorized inputs create no record or blob', async (t) => {
  const { deps, store, blobs, request, service } = openWorld(t);
  const bounded = { ...deps, maxUploadBytes: 1024 };
  let consumed = false;
  async function* unread() { consumed = true; yield document.bytes; }
  assert.deepEqual(await submitAuthorityEvidence(bounded, request({ declaredBytes: 1025, chunks: unread() })),
    { ok: false, status: 413, code: 'payload_too_large' });
  assert.deepEqual(await submitAuthorityEvidence(bounded, request({ chunks: [Buffer.alloc(512), Buffer.alloc(513)] })),
    { ok: false, status: 413, code: 'payload_too_large' });
  assert.deepEqual(await submitAuthorityEvidence(deps, request({ principal: service, chunks: unread() })),
    { ok: false, status: 403, code: 'forbidden' });
  assert.equal(consumed, false, 'oversize declarations and unauthorized requests never read the stream');
  assert.deepEqual(await submitAuthorityEvidence(deps, request({ declaredBytes: document.bytes.length + 1 })),
    { ok: false, status: 400, code: 'invalid_request' });
  const controller = new AbortController();
  async function* interrupted() {
    yield document.bytes.subarray(0, 50);
    controller.abort();
    yield document.bytes.subarray(50);
  }
  assert.deepEqual(await submitAuthorityEvidence(deps, request({ signal: controller.signal, chunks: interrupted() })),
    { ok: false, status: 400, code: 'invalid_request' });
  assert.deepEqual(await submitAuthorityEvidence(deps, request({ chunks: [document.bytes.subarray(0, 12)] })),
    { ok: false, status: 422, code: 'unsupported_pdf' });
  assert.deepEqual(await submitAuthorityEvidence(deps, request({ mediaType: 'text/plain' })),
    { ok: false, status: 415, code: 'unsupported_media_type' });
  for (const bytes of [docx.subarray(0, 100), docxWithRelationship('External'), docxWithRelationship(undefined, '<w:instrText>Untrusted field</w:instrText>')]) {
    assert.deepEqual(await submitAuthorityEvidence(deps, request({ mediaType: AUTHORITY_DOCX, chunks: [bytes] })),
      { ok: false, status: 422, code: 'invalid_request' });
  }
  assert.equal(store.count('authority_evidence_submissions'), 0);
  assert.equal(store.count('audit_events'), 0);
  assert.deepEqual(blobs.list(tenantId), []);
  assert.equal((await submitAuthorityEvidence(deps, request({ mediaType: AUTHORITY_DOCX, chunks: [docxWithRelationship()] }))).ok, true);
});

test('[AI-UPLOAD-03] revoked grant or failed audit prevents a reviewable submission', async (t) => {
  const { deps, db, store, path, request, submitter } = openWorld(t);
  async function* revokedWhileReading() {
    yield document.bytes;
    db.transaction(() => store.delete('authority_entity_grants', { entity_id: entity.entityId, principal_ref: submitter.ref, capability: 'submitter' }));
  }
  assert.deepEqual(await submitAuthorityEvidence(deps, request({ chunks: revokedWhileReading() })),
    { ok: false, status: 404, code: 'not_found' });
  assert.deepEqual(deps.blobs.list(tenantId), []);
  db.transaction(() => store.insert('authority_entity_grants', { entity_id: entity.entityId, principal_ref: submitter.ref, capability: 'submitter' }));
  const raw = new DatabaseSync(path);
  try {
    raw.exec("CREATE TRIGGER test_fail_audit BEFORE INSERT ON audit_events WHEN NEW.type = 'authority.evidence_submitted' BEGIN SELECT RAISE(ABORT, 'test audit write failed'); END");
    await assert.rejects(submitAuthorityEvidence(deps, request()), /test audit write failed/);
    assert.equal(store.count('authority_evidence_submissions'), 0);
    assert.equal(store.count('audit_events'), 0);
    assert.equal(store.count(AUTHORITY_PENDING_BLOBS), 1);
    raw.exec('DROP TRIGGER test_fail_audit');
  } finally {
    raw.close();
  }
  const rerun = await submitAuthorityEvidence(deps, request());
  assert.equal(rerun.ok, true);
  assert.equal(rerun.replayed, false);
  assert.equal(store.count(AUTHORITY_PENDING_BLOBS), 0);
  assert.equal(store.count('authority_evidence_submissions'), 1);
  assert.equal(store.count('audit_events'), 1);
});

test('recover only this tenant’s recorded failed evidence writes after reopening', async (t) => {
  const { deps, db, path, request, store, testChain } = openWorld(t);
  const initial = await submitAuthorityEvidence(deps, request());
  assert.equal(initial.ok, true);
  const shared = deps.blobs.put(tenantId, Buffer.from('untracked synthetic bytes'));
  const sameBytesOtherTenant = deps.blobs.put(otherTenant, amended.bytes);
  const missing = sha256Hex('synthetic interruption before publication');
  db.transaction(() => {
    store.insert(AUTHORITY_PENDING_BLOBS, { digest: missing });
    store.insert(AUTHORITY_PENDING_BLOBS, { digest: document.digest });
    db.forTenant(otherTenant).insert(AUTHORITY_PENDING_BLOBS, { digest: sameBytesOtherTenant.digest });
  });
  const raw = new DatabaseSync(path);
  try {
    raw.exec("CREATE TRIGGER test_fail_orphan_audit BEFORE INSERT ON audit_events WHEN NEW.type = 'authority.evidence_submitted' BEGIN SELECT RAISE(ABORT, 'synthetic orphan failure'); END");
    await assert.rejects(submitAuthorityEvidence(deps, request({
      operationKey: 'authority-upload-orphan-001', chunks: [amended.bytes],
    })), /synthetic orphan failure/);
    assert.equal(store.count(AUTHORITY_PENDING_BLOBS), 3);
    assert.equal(deps.blobs.check(tenantId, amended.digest), 'ok');
    assert.equal(store.count('authority_evidence_submissions'), 1);
    raw.exec('DROP TRIGGER test_fail_orphan_audit');
  } finally {
    raw.close();
  }
  db.close();
  const reopened = openDatabase({ path });
  try {
    assert.equal(reopened.checkSchema(testChain), testChain.length);
    assert.equal(recoverAuthorityOrphanBlobs(reopened, deps.blobs, tenantId, new Date(now)), 1);
    assert.equal(recoverAuthorityOrphanBlobs(reopened, deps.blobs, tenantId, new Date(now)), 0);
    assert.equal(reopened.forTenant(tenantId).count(AUTHORITY_PENDING_BLOBS), 0);
    assert.equal(reopened.forTenant(otherTenant).count(AUTHORITY_PENDING_BLOBS), 1);
    assert.equal(deps.blobs.check(tenantId, amended.digest), 'missing');
    assert.equal(deps.blobs.check(tenantId, document.digest), 'ok');
    assert.equal(deps.blobs.check(tenantId, shared.digest), 'ok');
    assert.equal(deps.blobs.check(otherTenant, amended.digest), 'ok');
    assert.equal(verifyChain(reopened, tenantId).ok, true);
  } finally {
    reopened.close();
  }
});
