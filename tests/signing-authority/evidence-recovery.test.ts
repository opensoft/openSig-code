// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { after, test, type TestContext } from 'node:test';

import { createBackup, restoreBackup } from '../../src/storage/backup/index.ts';
import { cleanup, expectGenericDenial, expectStatus, expectSubmission, fixtures, openIntake, tempDir } from './direct-intake-harness.ts';

after(cleanup);

const original = fixtures.governingDocuments.standing;
const replacement = fixtures.governingDocuments.separateApproval;

async function reviewedPair(t: TestContext) {
  const app = await openIntake(t);
  const old = expectSubmission(await app.submit('submitter', 'vik-recovery-original01', original.bytes), 201, 'submit original evidence');
  const needs = expectSubmission(await app.review('reviewer', old.receipt, old.review_revision, 'needs_evidence'), 200, 'request corroboration');
  const verified = expectSubmission(await app.review('reviewer', old.receipt, needs.review_revision, 'verified'), 200, 'verify original');
  const submitted = expectSubmission(await app.submit('submitter', 'vik-recovery-replaced01', replacement.bytes), 201, 'submit replacement bytes');
  assert.notEqual(old.receipt.submission_id, submitted.receipt.submission_id);
  const current = expectSubmission(await app.review('reviewer', submitted.receipt, submitted.review_revision, 'verified'), 200, 'verify replacement');
  const previous = expectSubmission(await app.review('reviewer', old.receipt, verified.review_revision, 'superseded',
    { replacement_submission_id: current.receipt.submission_id }), 200, 'supersede original after replacement verification');
  assert.deepEqual(previous.receipt, old.receipt);
  assert.equal(previous.status, 'superseded');
  assert.deepEqual(previous.reviews.map(({ disposition }) => disposition), ['needs_evidence', 'verified', 'superseded']);
  assert.equal(current.status, 'verified');
  return { app, previous, current };
}

async function assertRecovered({ app, previous, current }: Awaited<ReturnType<typeof reviewedPair>>) {
  for (const [expected, bytes] of [[previous, original.bytes], [current, replacement.bytes]] as const) {
    assert.deepEqual(expectSubmission(await app.read('reviewer', expected.receipt), 200, 'read persisted evidence and review history'), expected);
    const response = await app.file('reviewer', expected.receipt);
    expectStatus(response, 200, 'authorized download after recovery');
    assert.deepEqual(response.bytes, bytes);
    expectGenericDenial(await app.file('otherEntity', expected.receipt));
    expectGenericDenial(await app.file('otherTenant', expected.receipt));
  }
}

test('[VIK-06-RECOVERY] restart preserves original and replacement bytes, review revisions and history', async (t) => {
  const world = await reviewedPair(t);
  const before = world.app.auditHead();
  assert.ok(before.head, 'committed intake and review operations produced an audit trail');
  await world.app.close();
  await world.app.open();
  await assertRecovered(world);
  const after = world.app.auditHead();
  assert.ok(after.head && after.head.seq >= before.head.seq, 'recovery retains the committed audit sequence');
});

test('[VIK-06-RESTORE] authorized restore retains exact evidence even after supersession', async (t) => {
  const world = await reviewedPair(t);
  const before = world.app.auditHead();
  assert.ok(before.head, 'committed intake and review operations produced an audit trail');
  await world.app.close();
  const backup = tempDir('authority-backup');
  const backupDir = join(backup, 'snapshot');
  const ledgerPath = join(backup, 'exported-heads.json');
  await createBackup({ ...world.app.storage, outDir: backupDir, ledgerPath, migrations: world.app.migrations, firstBackup: true, clock: () => new Date() });
  const restored = tempDir('authority-restored');
  const target = { databasePath: join(restored, 'restored.db'), blobRoot: join(restored, 'blobs') };
  restoreBackup({ backupDir, ledgerPath, migrations: world.app.migrations, ...target });
  assert.deepEqual(world.app.auditHead(target.databasePath).head, before.head, 'restore landed the exact exported audit head');
  await world.app.open(target);
  await assertRecovered(world);
});
