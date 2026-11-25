// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { after, test, type TestContext } from 'node:test';

import { loadOperatorAuthConfig } from '../../src/api/auth/config.ts';
import { createOperatorAuthenticator } from '../../src/api/auth/operator.ts';
import { AUTHORITY_PDF, submitAuthorityEvidence } from '../../src/domain/authority/intake.ts';
import {
  reviewAuthorityEvidence, type AuthorityReviewRequest, type CorroborationResolver, type EstablishedCorroboration,
} from '../../src/domain/authority/review.ts';
import { verifyChain } from '../../src/storage/audit/index.ts';
import { openBlobStore } from '../../src/storage/blobs/index.ts';
import { openDatabase } from '../../src/storage/db/index.ts';
import { insertAuthorityEntity } from '../../src/storage/repositories/authority-entities.ts';
import { evidenceReviewHistory } from '../../src/storage/repositories/authority-evidence.ts';
import { loadMigrations, sha256Hex } from '../../src/storage/schema/migrations.ts';
import { ALPHA, alphaTenantRow, authInput, bearer, cleanup, tempDir, tenantDatabase } from '../server/support.mjs';
import { createViktoryFixtures } from './fixtures/viktory.ts';

after(cleanup);
const vik = createViktoryFixtures();
const tenantId = String(ALPHA.id);
const entity = { ...vik.entity, tenantId };
const otherEntity = { ...vik.otherEntity, tenantId };
const standing = vik.governingDocuments.standing;
const amended = vik.governingDocuments.separateApproval;
const reviewedAt = '2026-11-25T12:00:00.000Z';
const reference = 'synthetic-counsel-ref';
const verifiedDecision = {
  disposition: 'verified', corroborationReference: reference, effectiveFrom: '2026-11-01', effectiveUntil: '2026-12-01',
} as const;
const stateConflict = { ok: false, status: 409, code: 'state_conflict' };
const versionConflict = { ok: false, status: 409, code: 'version_conflict' };

async function openWorld(t: TestContext) {
  const path = tenantDatabase({ [tenantId]: alphaTenantRow() });
  const db = openDatabase({ path });
  t.after(() => db.close());
  const chain = loadMigrations();
  const pending = ['authority-registry', 'authority-evidence'].map((name, index) => {
    const version = chain.length + index + 1;
    const sql = readFileSync(new URL('../../src/storage/schema/pending/' + name + '.sql', import.meta.url), 'utf8');
    return { version, name: String(version).padStart(4, '0') + '-' + name + '.sql', sql, sha256: sha256Hex(sql) };
  });
  db.migrate([...chain, ...pending]);
  const store = db.forTenant(tenantId);
  const blobs = openBlobStore({ root: tempDir('authority-review-blobs') });
  const auth = createOperatorAuthenticator(loadOperatorAuthConfig(authInput()));
  function operator(role: string, sub: string) {
    const result = auth.authenticate({ authorization: 'Bearer ' + bearer(role, { sub, scope: 'authority:read authority:submit authority:review' }) });
    assert.equal(result.ok, true);
    return result.principal;
  }
  const submitter = operator('sender', 'synthetic-review-submitter');
  const reviewer = operator('sender', 'synthetic-review-reviewer');
  const service = operator('service', 'synthetic-review-service');
  db.transaction(() => {
    insertAuthorityEntity(store, entity);
    insertAuthorityEntity(store, otherEntity);
    store.insert('authority_entity_grants', { entity_id: entity.entityId, principal_ref: submitter.ref, capability: 'submitter' });
    store.insert('authority_entity_grants', { entity_id: entity.entityId, principal_ref: reviewer.ref, capability: 'reviewer' });
  });
  const clock = () => new Date(reviewedAt);
  async function upload(operationKey: string, bytes = standing.bytes, evidenceType: 'operating_agreement' | 'bylaws' = 'operating_agreement') {
    const result = await submitAuthorityEvidence({ db, blobs, clock }, {
      principal: submitter, entity, evidenceType, mediaType: AUTHORITY_PDF, operationKey, chunks: [bytes],
    });
    assert.equal(result.ok, true);
    return { tenantId, entityId: entity.entityId, evidenceId: result.receipt.submissionId };
  }
  const submission = await upload('authority-review-submission-01');
  const proofs = new Map<string, EstablishedCorroboration>();
  const corroboration: CorroborationResolver = { lookup: async (_subject, ref) => proofs.get(ref) };
  const deps = { db, clock, corroboration };
  function establish(subject = submission, documentDigest = standing.digest, overrides: Partial<EstablishedCorroboration> = {}) {
    const proof: EstablishedCorroboration = {
      ...subject, documentDigest, reference, source: 'company_counsel', effectiveFrom: '2026-10-01',
      effectiveUntil: '2027-01-01', ...overrides,
    };
    proofs.set(reference, proof);
  }
  function request(decision: AuthorityReviewRequest['decision'], expectedRevision = 1, subject: AuthorityReviewRequest['submission'] = submission): AuthorityReviewRequest {
    return { principal: reviewer, submission: subject, decision, expectedRevision };
  }
  const review = (...args: Parameters<typeof request>) => reviewAuthorityEvidence(deps, request(...args));
  const history = (subject = submission) => [...evidenceReviewHistory(store, subject.entityId, subject.evidenceId)];
  return { db, deps, store, submission, reviewer, submitter, service, upload, establish, request, review, history };
}

test('a scoped human reviewer can request evidence and reject with append-only, private notes', async (t) => {
  const { deps, db, store, submission, submitter, service, request, review, history } = await openWorld(t);
  const missing = { ok: false, status: 404, code: 'not_found' };
  assert.deepEqual(await reviewAuthorityEvidence(deps, { ...request(verifiedDecision), principal: submitter }), missing);
  assert.deepEqual(await reviewAuthorityEvidence(deps, { ...request(verifiedDecision), principal: service }),
    { ok: false, status: 403, code: 'forbidden' });
  assert.deepEqual(await review(verifiedDecision, 1, { ...submission, entityId: otherEntity.entityId }), missing);
  assert.deepEqual(await review(verifiedDecision, 1, { ...submission, evidenceId: 'unknown-evidence-00001' }), missing);
  assert.deepEqual(await review({ disposition: 'needs_evidence', notes: 'Private request for adoption record' }), {
    ok: true, review: { entityId: entity.entityId, submissionId: submission.evidenceId, revision: 2, status: 'needs_evidence', reviewedAt },
  });
  assert.deepEqual(await review({ disposition: 'rejected' }), versionConflict);
  assert.equal((await review({ disposition: 'rejected', notes: 'Private explanation' }, 2)).ok, true);
  assert.deepEqual(history().map(({ revision, disposition, notes }) => ({ revision, disposition, notes })), [
    { revision: 2, disposition: 'needs_evidence', notes: 'Private request for adoption record' },
    { revision: 3, disposition: 'rejected', notes: 'Private explanation' },
  ]);
  const audits = store.list('audit_events', { type: 'authority.evidence_reviewed' }, { orderBy: [['seq', 'asc']], limit: 10 });
  assert.equal(audits.length, 2);
  assert.deepEqual(JSON.parse(String(audits[0]?.metadata_json)), {
    entity_id: entity.entityId, submission_id: submission.evidenceId, review_revision: 2, disposition: 'needs_evidence',
  });
  assert.equal(verifyChain(db, tenantId).ok, true);
});

test('verification requires independent corroboration for the exact bytes, scope and effective period', async (t) => {
  const { store, submission, establish, review, history } = await openWorld(t);
  assert.deepEqual(await review(verifiedDecision), stateConflict);
  for (const overrides of [
    { tenantId: vik.otherTenantEntity.tenantId }, { entityId: otherEntity.entityId }, { evidenceId: 'different-evidence-id' },
    { documentDigest: amended.digest }, { reference: 'different-reference' },
    { effectiveFrom: '2026-11-02' }, { effectiveUntil: '2026-11-30' },
  ]) {
    establish(submission, standing.digest, overrides);
    assert.deepEqual(await review(verifiedDecision), stateConflict);
  }
  establish();
  assert.deepEqual(await review({ ...verifiedDecision, effectiveUntil: undefined }), stateConflict);
  for (const effectiveFrom of ['2026-02-30', '2026-12-01', '2026-11-01T00:00:00-04:00']) {
    assert.deepEqual(await review({ ...verifiedDecision, effectiveFrom }),
      { ok: false, status: 400, code: 'invalid_request' });
  }
  assert.equal(history().length, 0);
  assert.equal(store.count('audit_events'), 1);
  const result = await review(verifiedDecision);
  assert.deepEqual(result, {
    ok: true, review: { entityId: entity.entityId, submissionId: submission.evidenceId, revision: 2, status: 'verified', reviewedAt },
  });
  const [decision] = history();
  assert.equal(decision?.corroborationRef, reference);
  assert.equal(decision?.corroborationSource, 'company_counsel');
  assert.equal(decision?.effectiveFrom, '2026-11-01T00:00:00.000Z');
  assert.equal(decision?.effectiveUntil, '2026-12-01T00:00:00.000Z');
  const [audit] = store.list('audit_events', { type: 'authority.evidence_reviewed' }, { limit: 1 });
  assert.equal(String(audit?.metadata_json).includes(reference), false);
});

test('supersession records the exact applicable replacement revision and preserves both histories', async (t) => {
  const { submission, upload, establish, review, history } = await openWorld(t);
  const replacement = await upload('authority-review-replacement-01', amended.bytes);
  const duplicate = await upload('authority-review-duplicate-001');
  const otherType = await upload('authority-review-other-type-01', amended.bytes, 'bylaws');
  const supersede = { disposition: 'superseded', replacementSubmissionId: replacement.evidenceId } as const;
  establish();
  assert.equal((await review(verifiedDecision)).ok, true);
  const prior = history()[0];
  assert.deepEqual(await review(supersede, 2), stateConflict);
  establish(duplicate);
  assert.equal((await review(verifiedDecision, 1, duplicate)).ok, true);
  assert.deepEqual(await review({ ...supersede, replacementSubmissionId: duplicate.evidenceId }, 2), stateConflict);
  establish(otherType, amended.digest);
  assert.equal((await review(verifiedDecision, 1, otherType)).ok, true);
  assert.deepEqual(await review({ ...supersede, replacementSubmissionId: otherType.evidenceId }, 2), stateConflict);

  establish(replacement, amended.digest);
  assert.equal((await review({ ...verifiedDecision, effectiveUntil: reviewedAt }, 1, replacement)).ok, true);
  assert.deepEqual(await review(supersede, 2), stateConflict, 'the effective end is exclusive');
  assert.equal((await review({ ...verifiedDecision, effectiveFrom: '2026-11-26' }, 2, replacement)).ok, true);
  assert.deepEqual(await review(supersede, 2), stateConflict, 'future evidence is not currently applicable');
  assert.equal((await review({ ...verifiedDecision, effectiveFrom: reviewedAt }, 3, replacement)).ok, true);
  assert.equal((await review(supersede, 2)).ok, true);
  assert.equal((await review({ disposition: 'rejected' }, 4, replacement)).ok, true);
  assert.deepEqual(await review({ disposition: 'rejected' }, 3, submission), stateConflict);
  assert.deepEqual(history()[0], prior);
  assert.equal(history()[1]?.replacementSubmissionId, replacement.evidenceId);
  assert.equal(history()[1]?.replacementReviewRevision, 4);
  assert.equal(history()[1]?.effectiveFrom, reviewedAt);
  assert.deepEqual(history(replacement).map(({ disposition }) => disposition), ['verified', 'verified', 'verified', 'rejected']);
});

test('concurrent changes and revoked grants are checked again after corroboration', async (t) => {
  const { deps, db, store, reviewer, establish, review, request, history } = await openWorld(t);
  establish();
  for (const revoke of [false, true]) {
    const entered = Promise.withResolvers<void>();
    const resume = Promise.withResolvers<void>();
    const initialRevision = revoke ? 2 : 1;
    const outstanding = reviewAuthorityEvidence({
      ...deps, corroboration: { lookup: async (subject, ref) => {
        entered.resolve();
        await resume.promise;
        return deps.corroboration.lookup(subject, ref);
      } },
    }, request(verifiedDecision, initialRevision));
    await entered.promise;
    try {
      if (revoke) {
        db.transaction(() => store.delete('authority_entity_grants', {
          entity_id: entity.entityId, principal_ref: reviewer.ref, capability: 'reviewer',
        }));
      } else {
        assert.equal((await review({ disposition: 'needs_evidence' })).ok, true);
      }
    } finally {
      resume.resolve();
    }
    assert.deepEqual(await outstanding, revoke ? { ok: false, status: 404, code: 'not_found' } : versionConflict);
  }
  assert.deepEqual(history().map(({ disposition }) => disposition), ['needs_evidence']);
  assert.equal(store.count('audit_events'), 2);
});
