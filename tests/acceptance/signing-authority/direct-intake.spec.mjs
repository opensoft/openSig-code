// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { after, test } from 'node:test';

import { launchLocked } from '../us2/browser.mjs';
import { cleanup, fixtures, INTAKE_PAGE, openIntake } from '../../signing-authority/direct-intake-harness.ts';

after(cleanup);

test('[VIK-02-INTAKE] synthetic Viktory direct upload reaches human review without signing', { timeout: 60_000 }, async (t) => {
  const app = await openIntake(t, { assets: true });
  const { browser } = await launchLocked();
  t.after(() => browser.close());
  const requests = [];
  const external = [];

  async function visitAs(actor) {
    const context = await browser.newContext({ serviceWorkers: 'block' });
    await context.route('**/*', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.origin !== app.origin) {
        external.push(url.origin);
        await route.abort();
        return;
      }
      requests.push({ method: request.method(), path: url.pathname });
      await route.continue({ headers: { ...request.headers(), ...app.credentials(actor) } });
    });
    const page = await context.newPage();
    page.setDefaultTimeout(7_000);
    const result = await page.goto(app.origin + INTAKE_PAGE);
    assert.equal(result?.status(), 200, 'standalone authority intake page is served');
    await page.getByRole('heading', { name: 'Corporate records' }).waitFor();
    return page;
  }

  const fileName = 'viktory-operating-agreement.pdf';
  const evidence = fixtures.governingDocuments.standing;
  const submitter = await visitAs('submitter');
  await submitter.getByLabel('Entity').selectOption({ label: fixtures.entity.legalName });
  await submitter.getByLabel('Evidence type').selectOption({ label: 'Operating agreement' });
  await submitter.getByLabel('Evidence file').setInputFiles({ name: fileName, mimeType: evidence.mediaType, buffer: evidence.bytes });
  await submitter.getByRole('button', { name: 'Submit for review' }).click();
  await submitter.getByText('Awaiting review', { exact: true }).waitFor();
  await submitter.getByText(evidence.digest, { exact: true }).waitFor();
  assert.equal(await submitter.getByRole('button', { name: 'Verify evidence' }).count(), 0);

  const reviewer = await visitAs('reviewer');
  await reviewer.getByLabel('Entity').selectOption({ label: fixtures.entity.legalName });
  await reviewer.getByRole('link', { name: fileName, exact: true }).click();
  await reviewer.getByText(evidence.digest, { exact: true }).waitFor();
  const download = reviewer.waitForEvent('download');
  await reviewer.getByRole('button', { name: 'Download original' }).click();
  const downloaded = await download;
  assert.equal(downloaded.suggestedFilename(), fileName);
  assert.deepEqual(await readFile(await downloaded.path()), evidence.bytes);
  await reviewer.getByRole('button', { name: 'Request more evidence' }).click();
  await reviewer.getByText('Needs evidence', { exact: true }).waitFor();
  await reviewer.getByLabel('Corroboration source').selectOption({ label: 'Records custodian' });
  await reviewer.getByLabel('Corroboration reference').fill('fixture_viktory_custodian');
  await reviewer.getByLabel('Effective from').fill('2026-01-01');
  await reviewer.getByRole('button', { name: 'Verify evidence' }).click();
  await reviewer.getByText('Verified', { exact: true }).waitFor();
  await reviewer.reload();
  await reviewer.getByText('Verified', { exact: true }).waitFor();
  await reviewer.getByText(evidence.digest, { exact: true }).waitFor();

  // VIK-06 and VIK-12 cover intake only. Synthetic browser and delivery remain local.
  assert.deepEqual(external, [], 'browser made no off-origin requests');
  assert.ok(requests.some(({ method }) => method === 'POST'), 'browser exercised the real intake workflow');
  assert.ok(requests.every(({ path }) => !path.startsWith('/v1/recipient-session') && !path.startsWith('/v1/invitations')),
    'intake did not perform signing-time proof or recipient actions');
  assert.equal(app.mailCount(), 0, 'intake did not send signing mail');
  assert.equal(await reviewer.getByText('Signing authority verified', { exact: true }).count(), 0, 'intake shows no certification badge');
});
