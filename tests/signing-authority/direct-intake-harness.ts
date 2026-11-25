// SPDX-License-Identifier: Apache-2.0
// Shared synthetic listener and UI setup for Feature 002 direct intake.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import type { TestContext } from 'node:test';

import { buildUi } from '../../scripts/build-ui.mjs';
import { loadOperatorAuthConfig } from '../../src/api/auth/config.ts';
import { createOperatorAuthenticator } from '../../src/api/auth/operator.ts';
import type { CorroborationResolver } from '../../src/domain/authority/review.ts';
import { insertAuthorityEntity } from '../../src/storage/repositories/authority-entities.ts';
import { readEvidenceSubmission } from '../../src/storage/repositories/authority-evidence.ts';
import { loadMigrations, sha256Hex } from '../../src/storage/schema/migrations.ts';
import type { AuthorityReviewStatus } from '../../src/domain/authority/types.ts';
import { startServer } from '../../src/server/main.ts';
import { verifyChain } from '../../src/storage/audit/index.ts';
import { openDatabase } from '../../src/storage/db/index.ts';
import { ALPHA, alphaTenantRow, authFile, authInput, bearer, cleanup, composedEnv, send, tempDir, tenantDatabase } from '../server/support.mjs';
import { createViktoryFixtures } from './fixtures/viktory.ts';

export { cleanup, tempDir };

export const INTAKE_PAGE = '/authority-intake';
export const DOCX = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
export const PDF = 'application/pdf';
export const CORROBORATION = Object.freeze({
  source: 'records_custodian',
  reference: 'fixture_viktory_custodian',
  effective_from: '2026-01-01T00:00:00Z',
});
export const fixtures = createViktoryFixtures();
export const entity = fixtures.entity.entityId;
export const docx = () => readFileSync(new URL('./fixtures/intake-operating-agreement.docx', import.meta.url));
export const digest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');

export type Actor = 'submitter' | 'anotherSubmitter' | 'reviewer' | 'otherEntity' | 'otherTenant' | 'service' | 'recipient';
type RequestHeaders = Record<string, string>;

interface Receipt {
  readonly submission_id: string;
  readonly entity_id: string;
  readonly evidence_type: string;
  readonly origin: 'upload';
  readonly version: string;
  readonly byte_count: number;
  readonly digest: string;
}

interface Review {
  readonly revision: number;
  readonly disposition: AuthorityReviewStatus;
}

interface Submission {
  readonly receipt: Receipt;
  readonly status: AuthorityReviewStatus;
  readonly review_revision: number;
  readonly reviews: readonly Review[];
}

interface Reply {
  readonly status: number | undefined;
  readonly json: unknown;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly text: string;
  readonly bytes: Buffer;
}

interface Request {
  readonly method?: 'GET' | 'POST';
  readonly headers?: RequestHeaders;
  readonly body?: Uint8Array | string;
}

function jsonBody(reply: Reply): Record<string, unknown> {
  assert.ok(reply.json && typeof reply.json === 'object' && !Array.isArray(reply.json), 'response has a JSON object body');
  return reply.json as Record<string, unknown>;
}

export function expectStatus(reply: Reply, status: number, operation: string): void {
  assert.equal(reply.status, status, operation + ' returned ' + reply.status);
}

export function expectSubmission(reply: Reply, status: number, operation: string): Submission {
  expectStatus(reply, status, operation);
  const value = jsonBody(reply);
  assert.ok(value.receipt && typeof value.receipt === 'object', 'submission has a receipt');
  const receipt = value.receipt as Record<string, unknown>;
  assert.ok(typeof receipt.submission_id === 'string' && receipt.submission_id.length > 0);
  assert.ok(typeof receipt.version === 'string' && receipt.version.length > 0);
  assert.ok(typeof receipt.digest === 'string' && /^[0-9a-f]{64}$/.test(receipt.digest));
  assert.ok(Number.isSafeInteger(receipt.byte_count));
  assert.ok(Number.isSafeInteger(value.review_revision));
  assert.ok(Array.isArray(value.reviews));
  return value as unknown as Submission;
}

export function expectError(reply: Reply, status: number, code: string, operation: string): void {
  expectStatus(reply, status, operation);
  assert.equal(jsonBody(reply).code, code, operation + ' gives the expected public error code');
}

const submissions = (entityId: string) => '/v1/authority/entities/' + encodeURIComponent(entityId) + '/submissions';
const record = (entityId: string, id: string) => submissions(entityId) + '/' + encodeURIComponent(id);

/** Uses the product's listener, auth policy, database and blob store. No intake handler is stubbed. */
export async function openIntake(t: TestContext, { assets = false, resolver = true } = {}) {
  const configured = authInput().tenants[0];
  assert.ok(configured, 'synthetic operator policy supplies a tenant');
  const primary = { ...configured, tenantId: fixtures.entity.tenantId };
  const secondary = {
    ...primary, tenantId: fixtures.otherTenantEntity.tenantId,
    issuer: 'https://authority-secondary.example.invalid', audience: 'opensig-authority-secondary',
  };
  const rows: Record<string, ReturnType<typeof alphaTenantRow>> = {
    [primary.tenantId]: alphaTenantRow(),
    [secondary.tenantId]: { ...alphaTenantRow(), oidc_issuer: secondary.issuer, oidc_audience: secondary.audience },
  };
  const databasePath = tenantDatabase(rows);
  const operators = { tenants: [primary, secondary] };
  const env = composedEnv({ OPENSIG_DATABASE: databasePath, OPENSIG_OPERATOR_AUTH_FILE: authFile(operators) });
  const chain = loadMigrations();
  const pending = ['authority-registry', 'authority-evidence'].map((name, index) => {
    const version = chain.length + index + 1;
    const sql = readFileSync(new URL('../../src/storage/schema/pending/' + name + '.sql', import.meta.url), 'utf8');
    return { version, name: String(version).padStart(4, '0') + '-' + name + '.sql', sql, sha256: sha256Hex(sql) };
  });
  const migrations = [...chain, ...pending];
  const db = openDatabase({ path: databasePath });
  try {
    db.migrate(migrations);
    const auth = createOperatorAuthenticator(loadOperatorAuthConfig(operators));
    db.transaction(() => {
      const main = db.forTenant(primary.tenantId);
      const other = db.forTenant(secondary.tenantId);
      insertAuthorityEntity(main, fixtures.entity);
      insertAuthorityEntity(main, fixtures.otherEntity);
      insertAuthorityEntity(other, fixtures.otherTenantEntity);
      for (const [actor, tenantId, entityId, capability] of [
        ['submitter', primary.tenantId, entity, 'submitter'],
        ['anotherSubmitter', primary.tenantId, entity, 'submitter'],
        ['reviewer', primary.tenantId, entity, 'reviewer'],
        ['otherEntity', primary.tenantId, fixtures.otherEntity.entityId, 'reviewer'],
        ['otherTenant', secondary.tenantId, fixtures.otherTenantEntity.entityId, 'reviewer'],
      ] as const) {
        const result = auth.authenticate(credentials(actor));
        assert.equal(result.ok, true, actor);
        db.forTenant(tenantId).insert('authority_entity_grants', {
          entity_id: entityId, principal_ref: result.principal.ref, capability,
        });
      }
    });
  } finally {
    db.close();
  }
  const distDir = assets ? tempDir('authority-compiled-assets') : undefined;
  if (distDir) buildUi({ out: distDir });
  const storage = { databasePath, blobRoot: join(env.OPENSIG_DATA_DIR, 'blobs') };
  let running: Awaited<ReturnType<typeof startServer>> | undefined;
  async function close() {
    const open = running;
    running = undefined;
    await open?.close();
  }
  t.after(close);
  async function open(target?: typeof storage) {
    await close();
    const input = target ? { ...env, OPENSIG_DATABASE: target.databasePath,
      OPENSIG_DATA_DIR: join(target.blobRoot, '..') } : env;
    const knownDigests = new Set([fixtures.governingDocuments.standing.digest, fixtures.governingDocuments.separateApproval.digest]);
    const authorityCorroboration: CorroborationResolver | undefined = resolver ? {
      lookup: async (subject, reference) => {
        if (reference !== CORROBORATION.reference || subject.tenantId !== primary.tenantId || subject.entityId !== entity) return undefined;
        // Only the independently prepared fixture bytes are corroborated.
        const db = running?.composition.db;
        assert.ok(db);
        const record = readEvidenceSubmission(db.forTenant(subject.tenantId), subject.entityId, subject.evidenceId);
        if (!record || !knownDigests.has(record.digest)) return undefined;
        return { ...subject, reference, documentDigest: record.digest, source: CORROBORATION.source, effectiveFrom: CORROBORATION.effective_from };
      },
    } : undefined;
    running = await startServer(input, { logSink: () => {}, migrations, authorityCorroboration, distDir });
  }
  await open();

  function credentials(actor: Actor): RequestHeaders {
    if (actor === 'recipient') {
      return { cookie: '__Host-opensig_rs=synthetic-recipient-session' };
    }
    const role = actor === 'reviewer' ? 'admin' : actor === 'service' ? 'service' : 'sender';
    const tenant = actor === 'otherTenant' ? secondary : primary;
    const sub = actor === 'submitter' || actor === 'reviewer' || actor === 'service' ? {} : { sub: 'qa-authority-' + actor };
    const token = bearer(role, {
      ...sub, iss: tenant.issuer, aud: tenant.audience,
      [ALPHA.oidc.claims.tenant]: tenant.tenantId,
      scope: 'authority:read authority:submit authority:review envelopes:read',
    });
    return { authorization: 'Bearer ' + token };
  }
  async function request(actor: Actor, path: string, input: Request = {}): Promise<Reply> {
    assert.ok(running, 'test server is open');
    const headers = { ...credentials(actor), ...input.headers };
    const options = { method: input.method, path, headers, body: input.body };
    return send(running.port, options);
  }
  return {
    get origin() { assert.ok(running); return 'http://127.0.0.1:' + running.port; },
    storage, migrations, close, open, credentials, request,
    list: (actor: Actor, entityId = entity) => request(actor, submissions(entityId)),
    read: (actor: Actor, receipt: Receipt) => request(actor, record(receipt.entity_id, receipt.submission_id)),
    file: (actor: Actor, receipt: Receipt) => request(actor, record(receipt.entity_id, receipt.submission_id) + '/versions/' + encodeURIComponent(receipt.version) + '/content'),
    submit: (actor: Actor, key: string, bytes: Uint8Array, mediaType = PDF, options: { readonly entityId?: string; readonly headers?: RequestHeaders } = {}) =>
      request(actor, submissions(options.entityId ?? entity) + '?evidence_type=operating_agreement', {
        method: 'POST', headers: { 'content-type': mediaType, 'idempotency-key': key, ...options.headers }, body: bytes,
      }),
    review: (actor: Actor, receipt: Receipt, revision: number, disposition: AuthorityReviewStatus, extra: { readonly replacement_submission_id?: string; readonly notes?: string; readonly corroboration?: object } = {}) =>
      request(actor, record(receipt.entity_id, receipt.submission_id) + '/reviews', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ expected_review_revision: revision, disposition, ...(disposition === 'verified' ? { corroboration: CORROBORATION } : {}), ...extra }),
      }),
    mailCount: () => !existsSync(env.OPENSIG_SPOOL_DIR) ? 0 : readdirSync(env.OPENSIG_SPOOL_DIR, { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile()).length,
    auditHead(database = databasePath) {
      const db = openDatabase({ path: database });
      try {
        const chain = verifyChain(db, primary.tenantId);
        assert.equal(chain.ok, true);
        return chain;
      } finally {
        db.close();
      }
    },
  };
}

export function expectList(reply: Reply): readonly unknown[] {
  expectStatus(reply, 200, 'list scoped corporate evidence');
  const body = jsonBody(reply);
  assert.ok(Array.isArray(body.items), 'response lists scoped items');
  return body.items;
}

export function expectGenericDenial(reply: Reply): void {
  assert.ok([401, 403, 404].includes(reply.status ?? 0), 'request is denied');
  const body = jsonBody(reply);
  assert.ok(['unauthenticated', 'forbidden', 'not_found'].includes(String(body.code)));
  assert.ok(Object.keys(body).every((key) => ['code', 'correlation_id', 'details', 'message'].includes(key)));
  assert.ok(!body.details || (Array.isArray(body.details) && body.details.length === 0), 'denial contains no private details');
}
