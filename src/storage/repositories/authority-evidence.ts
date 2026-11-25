// SPDX-License-Identifier: Apache-2.0

import type { AuthorityEntityId, AuthorityEvidenceId, AuthorityEvidenceType, AuthorityReviewRevision, AuthorityReviewStatus } from '../../domain/authority/types.ts';
import { StorageUsageError, type Row, type TenantStore } from '../db/index.ts';

export const AUTHORITY_EVIDENCE_TYPES = [
  'bylaws', 'operating_agreement', 'amendment', 'formation', 'appointment', 'resolution', 'corroboration',
] as const satisfies readonly AuthorityEvidenceType[];

export const AUTHORITY_PENDING_BLOBS = 'authority_evidence_pending_blobs';

export const AUTHORITY_PDF = 'application/pdf';
export const AUTHORITY_DOCX = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
export type AuthorityMediaType = typeof AUTHORITY_PDF | typeof AUTHORITY_DOCX;

export type EvidenceOrigin = { readonly kind: 'upload' } | {
  readonly kind: 'sharepoint';
  readonly bindingId: string;
  readonly itemId: string;
  readonly version: string;
  readonly tag: string | null;
};

export interface EvidenceSubmission {
  readonly id: AuthorityEvidenceId;
  readonly entityId: AuthorityEntityId;
  readonly submitterRef: string;
  readonly evidenceType: AuthorityEvidenceType;
  readonly mediaType: AuthorityMediaType;
  readonly submittedAt: string;
  readonly byteCount: number;
  readonly filename?: string;
  readonly digest: string;
  readonly blobRef: string;
  readonly origin: EvidenceOrigin;
  readonly operationKeyDigest: string;
  readonly requestDigest: string;
}

export interface EvidenceReview {
  readonly expectedRevision: AuthorityReviewRevision;
  readonly reviewerRef: string;
  readonly reviewedAt: string;
  readonly disposition: Exclude<AuthorityReviewStatus, 'awaiting_review'>;
  readonly corroborationSource?: string;
  readonly corroborationRef?: string;
  readonly effectiveFrom?: string;
  readonly effectiveUntil?: string;
  readonly notes?: string;
  readonly replacementSubmissionId?: AuthorityEvidenceId;
  readonly replacementReviewRevision?: AuthorityReviewRevision;
}

function text(row: Row, column: string): string {
  const value = row[column];
  if (typeof value !== 'string') throw new StorageUsageError('invalid authority evidence storage row');
  return value;
}

function number(row: Row, column: string): number {
  const value = row[column];
  if (typeof value !== 'number' || !Number.isSafeInteger(value)) throw new StorageUsageError('invalid authority evidence storage row');
  return value;
}

function optionalText(row: Row, column: string): string | null {
  return row[column] === null ? null : text(row, column);
}

function submission(row: Row): EvidenceSubmission {
  const kind = text(row, 'origin');
  const evidenceType = text(row, 'evidence_type');
  const mediaType = text(row, 'media_type');
  if (!(AUTHORITY_EVIDENCE_TYPES as readonly string[]).includes(evidenceType)) throw new StorageUsageError('invalid authority evidence type');
  if (mediaType !== AUTHORITY_PDF && mediaType !== AUTHORITY_DOCX) throw new StorageUsageError('invalid authority evidence media type');
  if (kind !== 'upload' && kind !== 'sharepoint') throw new StorageUsageError('invalid authority evidence origin');
  const origin: EvidenceOrigin = kind === 'upload' ? { kind } : {
    kind, bindingId: text(row, 'source_binding_id'), itemId: text(row, 'source_item_id'),
    version: text(row, 'source_version'), tag: optionalText(row, 'source_tag'),
  };
  return {
    id: text(row, 'id'), entityId: text(row, 'entity_id'), submitterRef: text(row, 'submitter_ref'),
    evidenceType: evidenceType as AuthorityEvidenceType, mediaType, submittedAt: text(row, 'submitted_at'),
    byteCount: number(row, 'byte_count'), filename: optionalText(row, 'filename') ?? undefined, digest: text(row, 'digest'), blobRef: text(row, 'blob_ref'), origin,
    operationKeyDigest: text(row, 'operation_key_digest'), requestDigest: text(row, 'request_digest'),
  };
}

/** Writes require the caller's transaction so the receipt and audit event commit together. */
export function insertEvidenceSubmission(store: TenantStore, record: EvidenceSubmission): void {
  const { origin } = record;
  const provider = origin.kind === 'sharepoint' ? origin : null;
  store.insert('authority_evidence_submissions', {
    entity_id: record.entityId, id: record.id, submitter_ref: record.submitterRef,
    evidence_type: record.evidenceType, media_type: record.mediaType, submitted_at: record.submittedAt,
    byte_count: record.byteCount, filename: record.filename ?? null, digest: record.digest, blob_ref: record.blobRef,
    origin: origin.kind, source_binding_id: provider?.bindingId ?? null, source_item_id: provider?.itemId ?? null,
    source_version: provider?.version ?? null, source_tag: provider?.tag ?? null,
    operation_key_digest: record.operationKeyDigest, request_digest: record.requestDigest,
  });
}

export function readEvidenceSubmission(store: TenantStore, entityId: AuthorityEntityId, id: AuthorityEvidenceId): EvidenceSubmission | undefined {
  const row = store.get('authority_evidence_submissions', { entity_id: entityId, id });
  return row && submission(row);
}

export function listEvidenceSubmissions(
  store: TenantStore, entityId: AuthorityEntityId, limit: number, after?: AuthorityEvidenceId,
): EvidenceSubmission[] {
  return store.list('authority_evidence_submissions', {
    entity_id: entityId, ...(after === undefined ? {} : { id: { op: '>', value: after } }),
  }, { orderBy: [['id', 'asc']], limit }).map(submission);
}

export function findUploadReplay(store: TenantStore, entityId: AuthorityEntityId, submitterRef: string, operationKeyDigest: string): EvidenceSubmission | undefined {
  const row = store.get('authority_evidence_submissions', {
    entity_id: entityId, submitter_ref: submitterRef, origin: 'upload', operation_key_digest: operationKeyDigest,
  });
  return row && submission(row);
}

/** The initial revision is 1. The database admits each next revision once. */
export function appendEvidenceReview(store: TenantStore, entityId: AuthorityEntityId, id: AuthorityEvidenceId, review: EvidenceReview): AuthorityReviewRevision {
  const revision = review.expectedRevision + 1;
  store.insert('authority_evidence_reviews', {
    entity_id: entityId, submission_id: id, revision, expected_revision: review.expectedRevision,
    reviewer_ref: review.reviewerRef, reviewed_at: review.reviewedAt, disposition: review.disposition,
    corroboration_source: review.corroborationSource ?? null, corroboration_ref: review.corroborationRef ?? null,
    effective_from: review.effectiveFrom ?? null, effective_until: review.effectiveUntil ?? null,
    notes: review.notes ?? null, replacement_submission_id: review.replacementSubmissionId ?? null,
    replacement_review_revision: review.replacementReviewRevision ?? null,
  });
  return revision;
}

export type RecordedEvidenceReview = EvidenceReview & { readonly revision: AuthorityReviewRevision };

function recordedReview(row: Row): RecordedEvidenceReview {
  const disposition = text(row, 'disposition');
  if (disposition !== 'needs_evidence' && disposition !== 'verified' && disposition !== 'rejected' && disposition !== 'superseded') {
    throw new StorageUsageError('invalid authority review disposition');
  }
  return {
    ...readReviewDetails(row),
    revision: number(row, 'revision'), expectedRevision: number(row, 'expected_revision'),
    reviewerRef: text(row, 'reviewer_ref'), reviewedAt: text(row, 'reviewed_at'), disposition,
    ...(row.replacement_review_revision === null ? {} : { replacementReviewRevision: number(row, 'replacement_review_revision') }),
  };
}

export function latestEvidenceReview(store: TenantStore, entityId: AuthorityEntityId, id: AuthorityEvidenceId): RecordedEvidenceReview | undefined {
  const [row] = store.list('authority_evidence_reviews', { entity_id: entityId, submission_id: id }, {
    orderBy: [['revision', 'desc']], limit: 1,
  });
  return row && recordedReview(row);
}

/** Iterate exact decisions in order without discarding earlier review records. */
export function* evidenceReviewHistory(store: TenantStore, entityId: AuthorityEntityId, id: AuthorityEvidenceId): IterableIterator<RecordedEvidenceReview> {
  for (const row of store.iterate('authority_evidence_reviews', { entity_id: entityId, submission_id: id }, { orderBy: [['revision', 'asc']] })) {
    yield recordedReview(row);
  }
}

function readReviewDetails(row: Row): Partial<EvidenceReview> {
  const values = {
    corroborationSource: optionalText(row, 'corroboration_source'), corroborationRef: optionalText(row, 'corroboration_ref'),
    effectiveFrom: optionalText(row, 'effective_from'), effectiveUntil: optionalText(row, 'effective_until'),
    notes: optionalText(row, 'notes'), replacementSubmissionId: optionalText(row, 'replacement_submission_id'),
  };
  return Object.fromEntries(Object.entries(values).filter(([, value]) => value !== null));
}
