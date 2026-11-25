// SPDX-License-Identifier: Apache-2.0

import { createHmac, timingSafeEqual } from 'node:crypto';

import { MAX_AUTHORITY_UPLOAD_BYTES, submitAuthorityEvidence, type AuthorityIntakeDependencies } from '../../domain/authority/intake.ts';
import { reviewAuthorityEvidence, type CorroborationResolver, type ReviewDecision } from '../../domain/authority/review.ts';
import type { AuthorityEntityRef, AuthorityEvidenceType } from '../../domain/authority/types.ts';
import { HttpError, type RequestContext, type RouteHandler } from '../../server/types.ts';
import { readAuthorityEntity } from '../../storage/repositories/authority-entities.ts';
import {
  AUTHORITY_DOCX, AUTHORITY_EVIDENCE_TYPES, evidenceReviewHistory, latestEvidenceReview,
  listEvidenceSubmissions, readEvidenceSubmission, type EvidenceSubmission, type RecordedEvidenceReview,
} from '../../storage/repositories/authority-evidence.ts';
import { authorizeAuthority } from '../auth/authority.ts';
import type { AuthorityOperationId } from '../auth/matrix.ts';
import type { OperatorPrincipal } from '../auth/operator.ts';
import { ID_PATTERN, idempotencyKeyOf, jsonBody, principalOf } from '../envelopes/request.ts';
import { acquireUploadSlot } from '../envelopes/uploads.ts';

export const AUTHORITY_INTAKE = 'authorityIntake';

export interface AuthorityIntake extends AuthorityIntakeDependencies {
  readonly cursorKey: Uint8Array;
  readonly corroboration: CorroborationResolver;
}

const PAGE_SIZE = 50;
const NOT_FOUND = () => new HttpError(404, 'not_found');
const INVALID = () => new HttpError(400, 'invalid_request');

function intake(ctx: RequestContext): AuthorityIntake {
  const deps = ctx.locals.get(AUTHORITY_INTAKE) as AuthorityIntake | undefined;
  if (!deps) throw NOT_FOUND();
  return deps;
}

function entityScope(ctx: RequestContext, operation: AuthorityOperationId) {
  const deps = intake(ctx);
  const principal = principalOf(ctx);
  const entityId = ctx.params['entity_id'];
  if (entityId === undefined) throw NOT_FOUND();
  const entity = { tenantId: principal.tenant_id, entityId };
  const allowed = authorizeAuthority(deps.db, operation, principal, entity);
  if (!allowed.ok) throw new HttpError(allowed.status, allowed.code);
  return { deps, principal, entity, store: deps.db.forTenant(entity.tenantId) };
}

function receipt(record: EvidenceSubmission) {
  return {
    submission_id: record.id, entity_id: record.entityId, evidence_type: record.evidenceType,
    media_type: record.mediaType, submitted_at: record.submittedAt, origin: record.origin.kind,
    version: record.digest, byte_count: record.byteCount, digest: record.digest,
    ...(record.filename === undefined ? {} : { filename: record.filename }),
  };
}

function reviewView(value: RecordedEvidenceReview, privateReview: boolean) {
  return {
    revision: value.revision, disposition: value.disposition, reviewed_at: value.reviewedAt,
    ...(privateReview ? {
      notes: value.notes, corroboration_source: value.corroborationSource, corroboration_reference: value.corroborationRef,
      effective_from: value.effectiveFrom, effective_until: value.effectiveUntil,
      replacement_submission_id: value.replacementSubmissionId, replacement_review_revision: value.replacementReviewRevision,
    } : {}),
  };
}

function summary(record: EvidenceSubmission, latest: RecordedEvidenceReview | undefined) {
  return { receipt: receipt(record), status: latest?.disposition ?? 'awaiting_review', review_revision: latest?.revision ?? 1 };
}

function detail(scope: ReturnType<typeof entityScope>, record: EvidenceSubmission) {
  const { deps, principal, entity, store } = scope;
  const privateReview = authorizeAuthority(deps.db, 'readPrivateAuthorityEvidence', principal, entity).ok;
  const reviews = [...evidenceReviewHistory(store, entity.entityId, record.id)];
  return { ...summary(record, reviews.at(-1)), reviews: reviews.map((value) => reviewView(value, privateReview)) };
}

function loadSubmission(ctx: RequestContext, scope: ReturnType<typeof entityScope>): EvidenceSubmission {
  const id = ctx.params['submission_id'];
  const record = id && readEvidenceSubmission(scope.store, scope.entity.entityId, id);
  if (!record) throw NOT_FOUND();
  return record;
}

function query(ctx: RequestContext, name: string): string | undefined {
  const values = new URLSearchParams(ctx.request.url?.split('?', 2)[1]).getAll(name);
  if (values.length > 1) throw INVALID();
  return values[0];
}

function cursorToken(key: Uint8Array, principal: OperatorPrincipal, entity: AuthorityEntityRef, id: string): string {
  const signature = createHmac('sha256', key)
    .update(JSON.stringify([principal.tenant_id, principal.ref, entity.entityId, id])).digest('base64url');
  return id + '.' + signature;
}

const listEntities: RouteHandler = async (ctx) => {
  const deps = intake(ctx);
  const principal = principalOf(ctx);
  const store = deps.db.forTenant(principal.tenant_id);
  const ids = new Set<string>();
  let after: string | undefined;
  for (;;) {
    const rows = store.list('authority_entity_grants', {
      principal_ref: principal.ref, ...(after === undefined ? {} : { entity_id: { op: '>', value: after } }),
    }, { orderBy: [['entity_id', 'asc']], limit: PAGE_SIZE });
    for (const row of rows) ids.add(String(row['entity_id']));
    if (rows.length < PAGE_SIZE) break;
    // The two grants on a page boundary still identify just one entity.
    after = String(rows.at(-1)?.['entity_id']);
  }
  const items = [...ids].flatMap((id) => {
    const entity = readAuthorityEntity(store, id);
    if (!entity) return [];
    const permits = (operation: AuthorityOperationId) => authorizeAuthority(deps.db, operation, principal, entity).ok;
    return [{
      entity_id: id, legal_name: entity.legalName, jurisdiction: entity.jurisdiction,
      can_submit: permits('submitAuthorityEvidence'), can_review: permits('reviewAuthorityEvidence'),
      can_read_private: permits('readPrivateAuthorityEvidence'),
    }];
  });
  return { status: 200, json: { items } };
};

const listAuthoritySubmissions: RouteHandler = async (ctx) => {
  const { deps, principal, entity, store } = entityScope(ctx, 'listAuthoritySubmissions');
  const cursor = query(ctx, 'cursor');
  let after: string | undefined;
  if (cursor !== undefined) {
    const [id] = cursor.split('.', 1);
    if (id === undefined || !ID_PATTERN.test(id)) throw INVALID();
    const expected = Buffer.from(cursorToken(deps.cursorKey, principal, entity, id));
    const input = Buffer.from(cursor);
    if (input.length !== expected.length || !timingSafeEqual(expected, input)) throw INVALID();
    after = id;
  }
  const records = listEvidenceSubmissions(store, entity.entityId, PAGE_SIZE + 1, after);
  const page = records.slice(0, PAGE_SIZE);
  const items = page.map((record) => summary(record, latestEvidenceReview(store, entity.entityId, record.id)));
  const last = page.at(-1);
  return { status: 200, json: { items, next_cursor: last && records.length > PAGE_SIZE ? cursorToken(deps.cursorKey, principal, entity, last.id) : null } };
};

const readAuthoritySubmission: RouteHandler = async (ctx) => {
  const scope = entityScope(ctx, 'readAuthoritySubmission');
  return { status: 200, json: detail(scope, loadSubmission(ctx, scope)) };
};

const upload: RouteHandler = async (ctx) => {
  const scope = entityScope(ctx, 'submitAuthorityEvidence');
  const evidenceType = query(ctx, 'evidence_type') as AuthorityEvidenceType;
  if (!AUTHORITY_EVIDENCE_TYPES.includes(evidenceType)) throw INVALID();
  const operationKey = idempotencyKeyOf(ctx);
  const mediaType = ctx.request.headers['content-type']?.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  const rawFilename = ctx.request.headers['x-evidence-filename'];
  let filename: string | undefined;
  if (rawFilename !== undefined) {
    if (typeof rawFilename !== 'string' || rawFilename.length > 2_000) throw INVALID();
    try { filename = decodeURIComponent(rawFilename); } catch { throw INVALID(); }
  }
  const declared = ctx.request.headers['content-length'];
  const declaredBytes = declared === undefined ? undefined : Number(declared);
  const slot = acquireUploadSlot(scope.entity.tenantId);
  if (!slot) throw new HttpError(429, 'rate_limited', { headers: { 'retry-after': '1' } });
  try {
    let bodyError: unknown;
    async function* chunks() {
      try { yield* ctx.evidence(); } catch (error) { bodyError = error; throw error; }
    }
    const maxUploadBytes = Math.min(MAX_AUTHORITY_UPLOAD_BYTES, ctx.config.limits.pdfBytes);
    const result = await submitAuthorityEvidence({ ...scope.deps, maxUploadBytes }, {
      principal: scope.principal, entity: scope.entity, evidenceType, mediaType, operationKey, declaredBytes, filename, chunks: chunks(),
    });
    if (bodyError !== undefined) throw bodyError;
    if (!result.ok) throw new HttpError(result.status, result.code);
    const record = readEvidenceSubmission(scope.store, scope.entity.entityId, result.receipt.submissionId);
    if (!record) throw new HttpError(500, 'internal');
    return { status: result.replayed ? 200 : 201, json: detail(scope, record) };
  } finally {
    slot.release();
  }
};

function object(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw INVALID();
  return value as Record<string, unknown>;
}

const review: RouteHandler = async (ctx) => {
  const scope = entityScope(ctx, 'reviewAuthorityEvidence');
  const record = loadSubmission(ctx, scope);
  const input = object(await jsonBody(ctx));
  const expectedRevision = input['expected_review_revision'];
  if (typeof expectedRevision !== 'number') throw INVALID();
  const notes = input['notes'];
  if (notes !== undefined && typeof notes !== 'string') throw INVALID();
  const disposition = input['disposition'];
  let decision: ReviewDecision;
  let corroboration = scope.deps.corroboration;
  if (disposition === 'verified') {
    const { reference, source, effective_from: from, effective_until: until } = object(input['corroboration']);
    if (typeof reference !== 'string' || typeof from !== 'string' || (until !== undefined && typeof until !== 'string')) throw INVALID();
    if (source !== undefined) {
      if (source !== 'records_custodian' && source !== 'company_counsel' && source !== 'official_record') throw INVALID();
      const resolver = corroboration;
      corroboration = { lookup: async (subject, claimed) => {
        const established = await resolver.lookup(subject, claimed);
        return established?.source === source ? established : undefined;
      } };
    }
    decision = { disposition, corroborationReference: reference, effectiveFrom: from, effectiveUntil: until };
  } else if (disposition === 'superseded') {
    const replacementSubmissionId = input['replacement_submission_id'];
    if (typeof replacementSubmissionId !== 'string') throw INVALID();
    decision = { disposition, replacementSubmissionId };
  } else if (disposition === 'needs_evidence' || disposition === 'rejected') {
    decision = { disposition };
  } else {
    throw INVALID();
  }
  const result = await reviewAuthorityEvidence({ ...scope.deps, corroboration }, {
    principal: scope.principal, submission: { ...scope.entity, evidenceId: record.id },
    expectedRevision, decision: { ...decision, notes },
  });
  if (!result.ok) throw new HttpError(result.status, result.code);
  return { status: 200, json: detail(scope, record) };
};

const readPrivate: RouteHandler = async (ctx) => {
  const scope = entityScope(ctx, 'readPrivateAuthorityEvidence');
  const record = loadSubmission(ctx, scope);
  if (ctx.params['evidence_version'] !== record.digest) throw NOT_FOUND();
  const fallback = record.mediaType === AUTHORITY_DOCX ? 'corporate-evidence.docx' : 'corporate-evidence.pdf';
  const filename = encodeURIComponent(record.filename ?? fallback)
    .replace(/[!'()*]/g, (char) => '%' + char.charCodeAt(0).toString(16));
  return {
    status: 200, body: scope.deps.blobs.readRef(scope.entity.tenantId, record.blobRef), contentType: record.mediaType,
    headers: { 'content-disposition': "attachment; filename=" + fallback + "; filename*=UTF-8''" + filename },
  };
};

export const AUTHORITY_HANDLERS = Object.freeze({
  listAuthorityEntities: listEntities, listAuthoritySubmissions, readAuthoritySubmission,
  submitAuthorityEvidence: upload, reviewAuthorityEvidence: review, readPrivateAuthorityEvidence: readPrivate,
} satisfies Record<AuthorityOperationId, RouteHandler>);
