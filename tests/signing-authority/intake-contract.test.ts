// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { after, test } from 'node:test';

import {
  cleanup, digest, DOCX, docx, entity, expectError, expectGenericDenial, expectList, expectStatus, expectSubmission,
  fixtures, openIntake, PDF,
} from './direct-intake-harness.ts';

after(cleanup);
const original = fixtures.governingDocuments.standing;
const replacement = fixtures.governingDocuments.separateApproval;

test('[AI-01] tenant and entity scope protects listing, upload, review and exact private reads', async (t) => {
  const app = await openIntake(t);
  assert.deepEqual(expectList(await app.list('submitter')), []);
  const { receipt } = expectSubmission(await app.submit('submitter', 'vik-contract-scope-01', original.bytes), 201, 'submit scoped evidence');
  assert.equal(receipt.entity_id, entity);
  const visible = await app.file('reviewer', receipt);
  expectStatus(visible, 200, 'reviewer reads private evidence');
  assert.deepEqual(visible.bytes, original.bytes);

  for (const actor of ['otherTenant', 'otherEntity'] as const) {
    const denied = await app.file(actor, receipt);
    const missing = await app.file(actor, { ...receipt, submission_id: 'evidence_vik_missing_001' });
    expectGenericDenial(denied);
    expectGenericDenial(missing);
    assert.equal(denied.status, missing.status, 'missing and out-of-scope files do not differ');
    const normalize = (body: unknown) => {
      assert.ok(body && typeof body === 'object');
      const { correlation_id: _requestId, ...error } = body as Record<string, unknown>;
      return error;
    };
    assert.deepEqual(normalize(denied.json), normalize(missing.json), 'denial does not confirm existence');
    for (const reply of [await app.list(actor), await app.review(actor, receipt, 1, 'verified'),
      await app.submit(actor, 'vik-contract-denied-01', original.bytes)]) {
      expectGenericDenial(reply);
    }
  }
  assert.equal(expectList(await app.list('submitter')).length, 1);
});

test('[AI-02] only scoped human operators can submit or review', async (t) => {
  const app = await openIntake(t);
  const initial = expectSubmission(await app.submit('submitter', 'vik-contract-roles-01', original.bytes), 201, 'human submitter can upload');
  for (const actor of ['service', 'recipient'] as const) {
    expectGenericDenial(await app.list(actor));
    expectGenericDenial(await app.file(actor, initial.receipt));
    expectGenericDenial(await app.submit(actor, 'vik-contract-nonhuman-01', original.bytes));
    expectGenericDenial(await app.review(actor, initial.receipt, initial.review_revision, 'verified'));
  }
  expectGenericDenial(await app.file('submitter', initial.receipt));
  expectGenericDenial(await app.review('submitter', initial.receipt, initial.review_revision, 'verified'));
  const result = expectSubmission(await app.review('reviewer', initial.receipt, initial.review_revision, 'verified'), 200, 'human reviewer can verify');
  assert.equal(result.status, 'verified');
  assert.equal(result.review_revision, initial.review_revision + 1);
});

test('[AI-03] only bounded, valid PDF and DOCX create reviewable submissions', async (t) => {
  const app = await openIntake(t);
  const files = [[PDF, original.bytes], [DOCX, docx()]] as const;
  assert.deepEqual(expectList(await app.list('submitter')), []);
  for (const [index, [mediaType, bytes]] of files.entries()) {
    const { receipt, status } = expectSubmission(await app.submit('submitter', 'vik-contract-format-' + index, bytes, mediaType), 201, 'accepted supported file');
    assert.equal(receipt.origin, 'upload');
    assert.equal(receipt.evidence_type, 'operating_agreement');
    assert.equal(receipt.byte_count, bytes.length);
    assert.equal(receipt.digest, digest(bytes));
    assert.equal(status, 'awaiting_review');
    const retained = await app.file('reviewer', receipt);
    expectStatus(retained, 200, 'read exact accepted bytes');
    assert.deepEqual(retained.bytes, bytes);

    // A declared size above any bounded intake limit must fail before the body is needed.
    expectError(await app.submit('submitter', 'vik-contract-oversize-' + index, bytes, mediaType, {
      headers: { 'content-length': '1000000000000' },
    }), 413, 'payload_too_large', 'oversized declared ' + mediaType);
    const damaged = await app.submit('submitter', 'vik-contract-truncated-' + index, bytes.subarray(0, 12), mediaType);
    assert.ok([400, 422].includes(damaged.status ?? 0), 'truncated ' + mediaType + ' is rejected');
  }
  expectError(await app.submit('submitter', 'vik-contract-unsupported-01', original.bytes, 'text/plain'),
    415, 'unsupported_media_type', 'unsupported media type');
  assert.equal(expectList(await app.list('submitter')).length, 2, 'failed submissions created no reviewable row');
});

test('[AI-04] a scoped retry returns the original immutable receipt and changed bytes conflict', async (t) => {
  const app = await openIntake(t);
  const key = 'vik-contract-retry-0001';
  const initial = expectSubmission(await app.submit('submitter', key, original.bytes), 201, 'initial submission');
  const retry = await app.submit('submitter', key, original.bytes);
  assert.ok(retry.status === 200 || retry.status === 201, 'retry succeeds');
  assert.deepEqual(expectSubmission(retry, retry.status, 'identical retry').receipt, initial.receipt);
  expectError(await app.submit('submitter', key, replacement.bytes), 409, 'idempotency_conflict', 'changed bytes under the same key');

  const independent = expectSubmission(await app.submit('anotherSubmitter', key, replacement.bytes), 201, 'same key in another actor scope');
  assert.notEqual(independent.receipt.submission_id, initial.receipt.submission_id);
  assert.equal(expectList(await app.list('submitter')).length, 2);
  const exact = await app.file('reviewer', initial.receipt);
  expectStatus(exact, 200, 'original version remains readable');
  assert.deepEqual(exact.bytes, original.bytes);
});

test('[AI-05] append-only review keeps the receipt and rejects stale decisions', async (t) => {
  const app = await openIntake(t);
  const initial = expectSubmission(await app.submit('submitter', 'vik-contract-review-01', original.bytes), 201, 'submit revision');
  const review = (revision: number, disposition: 'needs_evidence' | 'verified') =>
    app.review('reviewer', initial.receipt, revision, disposition);
  const needs = expectSubmission(await review(initial.review_revision, 'needs_evidence'), 200, 'request more evidence');
  assert.equal(needs.review_revision, initial.review_revision + 1);
  assert.equal(needs.status, 'needs_evidence');
  const stale = await review(initial.review_revision, 'verified');
  expectError(stale, 409, 'version_conflict', 'stale review revision');
  assert.deepEqual(expectSubmission(await app.read('reviewer', initial.receipt), 200, 'read after stale review'), needs);
  const verified = expectSubmission(await review(needs.review_revision, 'verified'), 200, 'verify with corroboration');
  assert.equal(verified.review_revision, needs.review_revision + 1);
  assert.equal(verified.status, 'verified');
  assert.deepEqual(verified.receipt, initial.receipt);
  assert.deepEqual(verified.reviews.map(({ disposition }) => disposition), ['needs_evidence', 'verified']);
});

test('private version reads require the exact digest and expose only private attachment headers', async (t) => {
  const app = await openIntake(t);
  const filename = 'Viktory – operating agreement.pdf';
  const created = expectSubmission(await app.submit('submitter', 'vik-contract-headers-01', original.bytes, PDF, {
    headers: { 'x-evidence-filename': encodeURIComponent(filename) },
  }), 201, 'submit with a scoped display filename');
  const version = await app.file('reviewer', created.receipt);
  expectStatus(version, 200, 'read the exact immutable version');
  assert.equal(version.headers['cache-control'], 'no-store');
  assert.equal(version.headers['x-content-type-options'], 'nosniff');
  assert.match(String(version.headers['content-disposition']), /^attachment; filename=.*filename\*=UTF-8''Viktory/);
  assert.deepEqual(version.bytes, original.bytes);
  expectError(await app.file('reviewer', { ...created.receipt, version: '0'.repeat(64) }), 404, 'not_found', 'wrong immutable version');
  expectError(await app.submit('submitter', 'vik-contract-invalid-name', original.bytes, PDF, {
    headers: { 'x-evidence-filename': encodeURIComponent('../bad.pdf') },
  }), 400, 'invalid_request', 'unsafe display filename');
});

test('active scoped grants are the source of UI capabilities and access to review notes', async (t) => {
  const app = await openIntake(t);
  assert.deepEqual(expectList(await app.request('submitter', '/v1/authority/entities')).map((row) => {
    const item = row as { entity_id: string; can_submit: boolean; can_review: boolean; can_read_private: boolean };
    return [item.entity_id, item.can_submit, item.can_review, item.can_read_private];
  }), [[entity, true, false, false]]);
  for (const actor of ['service', 'recipient'] as const) expectGenericDenial(await app.request(actor, '/v1/authority/entities'));
  const { receipt, review_revision: revision } = expectSubmission(
    await app.submit('submitter', 'vik-contract-proof-0001', original.bytes), 201, 'submit proof target',
  );
  const forged = await app.review('reviewer', receipt, revision, 'verified', {
    corroboration: { source: 'records_custodian', reference: 'arbitrary-claim', effective_from: '2026-01-01' },
  });
  expectError(forged, 409, 'state_conflict', 'reviewer supplied claim does not establish provenance');
  const note = 'Private synthetic reviewer note';
  expectStatus(await app.review('reviewer', receipt, revision, 'needs_evidence', { notes: note }), 200, 'reviewer records a private note');
  const reviewer = await app.read('reviewer', receipt);
  const submitter = await app.read('submitter', receipt);
  expectStatus(reviewer, 200, 'reviewer reads the decision');
  expectStatus(submitter, 200, 'submitter sees the status');
  assert.ok(reviewer.text.includes(note));
  assert.ok(!submitter.text.includes(note));

  const unavailable = await openIntake(t, { resolver: false });
  const uncorroborated = expectSubmission(
    await unavailable.submit('submitter', 'vik-contract-no-proof-01', original.bytes), 201, 'upload with verification provider absent',
  );
  expectError(await unavailable.review('reviewer', uncorroborated.receipt, uncorroborated.review_revision, 'verified'),
    409, 'state_conflict', 'verification fails closed without a trusted provider');
});
