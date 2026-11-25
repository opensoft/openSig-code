// SPDX-License-Identifier: Apache-2.0

import { authorizeAuthority, type AuthorityAuthorization } from '../../api/auth/authority.ts';
import type { OperatorPrincipal } from '../../api/auth/operator.ts';
import { AuditWriter } from '../../storage/audit/index.ts';
import type { Database } from '../../storage/db/index.ts';
import {
  appendEvidenceReview, latestEvidenceReview, readEvidenceSubmission, type EvidenceReview,
} from '../../storage/repositories/authority-evidence.ts';
import type { AuthorityEvidenceRef, AuthorityReviewRevision } from './types.ts';

type CorroborationSource = 'records_custodian' | 'company_counsel' | 'official_record';

interface EffectivePeriod {
  readonly effectiveFrom: string;
  readonly effectiveUntil?: string;
}

/** Established independently of the review request, through a trusted local/provider boundary. */
export interface EstablishedCorroboration extends AuthorityEvidenceRef, EffectivePeriod {
  readonly reference: string;
  readonly source: CorroborationSource;
  readonly documentDigest: string;
}

export interface CorroborationResolver {
  lookup(subject: AuthorityEvidenceRef, reference: string): Promise<EstablishedCorroboration | undefined>;
}

export type ReviewDecision =
  | { readonly disposition: 'needs_evidence' | 'rejected' }
  | ({ readonly disposition: 'verified'; readonly corroborationReference: string } & EffectivePeriod)
  | { readonly disposition: 'superseded'; readonly replacementSubmissionId: string };

export interface AuthorityReviewRequest {
  readonly principal: OperatorPrincipal | null;
  readonly submission: AuthorityEvidenceRef;
  readonly expectedRevision: AuthorityReviewRevision;
  readonly decision: ReviewDecision & { readonly notes?: string };
}

export interface AuthorityReviewDependencies {
  readonly db: Database;
  readonly clock: () => Date;
  readonly corroboration: CorroborationResolver;
}

type ReviewError = Exclude<AuthorityAuthorization, { ok: true }> |
  { readonly ok: false; readonly status: 400; readonly code: 'invalid_request' } |
  { readonly ok: false; readonly status: 409; readonly code: 'version_conflict' | 'state_conflict' };
export type AuthorityReviewResult = ReviewError | {
  readonly ok: true;
  readonly review: {
    readonly submissionId: string;
    readonly entityId: string;
    readonly revision: AuthorityReviewRevision;
    readonly status: EvidenceReview['disposition'];
    readonly reviewedAt: string;
  };
};

const INVALID = Object.freeze({ ok: false, status: 400, code: 'invalid_request' } as const);
const VERSION = Object.freeze({ ok: false, status: 409, code: 'version_conflict' } as const);
const STATE = Object.freeze({ ok: false, status: 409, code: 'state_conflict' } as const);
const MISSING = Object.freeze({ ok: false, status: 404, code: 'not_found' } as const);
const ID = /^[A-Za-z0-9_-]{16,64}$/;
const REFERENCE = /^[A-Za-z0-9_-]{1,128}$/;
const SOURCES = new Set<CorroborationSource>(['records_custodian', 'company_counsel', 'official_record']);

function utc(value: string): string | undefined {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z)?$/.test(value)) return undefined;
  const canonical = value.length === 10 ? value + 'T00:00:00.000Z' :
    value.length === 20 ? value.slice(0, -1) + '.000Z' : value;
  const date = new Date(canonical);
  return Number.isFinite(date.getTime()) && date.toISOString() === canonical ? canonical : undefined;
}

/** Periods use UTC with an inclusive start and an exclusive end. */
function normalizedPeriod(value: EffectivePeriod): EffectivePeriod | undefined {
  const effectiveFrom = utc(value.effectiveFrom);
  if (effectiveFrom === undefined) return undefined;
  if (value.effectiveUntil === undefined) return { effectiveFrom };
  const effectiveUntil = utc(value.effectiveUntil);
  return effectiveUntil !== undefined && effectiveUntil > effectiveFrom ? { effectiveFrom, effectiveUntil } : undefined;
}

function within(observed: EffectivePeriod, reviewed: EffectivePeriod): boolean {
  return observed.effectiveFrom <= reviewed.effectiveFrom &&
    (observed.effectiveUntil === undefined ||
      (reviewed.effectiveUntil !== undefined && reviewed.effectiveUntil <= observed.effectiveUntil));
}

function notesValid(notes: unknown): boolean {
  return notes === undefined || (typeof notes === 'string' && notes.length <= 4000 && !notes.includes('\0'));
}

/** Record one scoped decision. A stale action never appends a review or an audit event. */
export async function reviewAuthorityEvidence(
  { db, clock, corroboration }: AuthorityReviewDependencies,
  { principal, submission, expectedRevision, decision }: AuthorityReviewRequest,
): Promise<AuthorityReviewResult> {
  const subject = Object.freeze({ tenantId: submission.tenantId, entityId: submission.entityId, evidenceId: submission.evidenceId });
  const allowed = () => authorizeAuthority(db, 'reviewAuthorityEvidence', principal, subject);
  const permission = allowed();
  if (!permission.ok) return permission;
  if (principal === null) return { ok: false, status: 401, code: 'unauthenticated' };
  if (typeof subject.evidenceId !== 'string' || !ID.test(subject.evidenceId) ||
    !Number.isSafeInteger(expectedRevision) || expectedRevision < 1 ||
    expectedRevision >= Number.MAX_SAFE_INTEGER || !notesValid(decision.notes)) return INVALID;

  const store = db.forTenant(principal.tenant_id);
  const { disposition, notes } = decision;
  const record = readEvidenceSubmission(store, subject.entityId, subject.evidenceId);
  if (!record) return MISSING;

  function checkCurrent(): ReviewError | undefined {
    const latest = latestEvidenceReview(store, subject.entityId, subject.evidenceId);
    if ((latest?.revision ?? 1) !== expectedRevision) return VERSION;
    if (latest?.disposition === 'superseded') return STATE;
    return undefined;
  }

  const conflict = checkCurrent();
  if (conflict) return conflict;
  let details: Partial<EvidenceReview> = {};
  let replacementId: string | undefined;
  switch (disposition) {
    case 'needs_evidence':
    case 'rejected':
      break;
    case 'verified': {
      const reference = decision.corroborationReference;
      const period = normalizedPeriod(decision);
      if (typeof reference !== 'string' || !REFERENCE.test(reference) || !period) return INVALID;
      // This lookup is server-owned. A label or claim on the request grants no provenance.
      const proof = await corroboration.lookup(subject, reference);
      const established = proof && normalizedPeriod(proof);
      if (!proof || !established || !SOURCES.has(proof.source) || proof.reference !== reference ||
        proof.tenantId !== subject.tenantId || proof.entityId !== subject.entityId ||
        proof.evidenceId !== subject.evidenceId || proof.documentDigest !== record.digest || !within(established, period)) {
        return STATE;
      }
      details = { ...period, corroborationSource: proof.source, corroborationRef: proof.reference };
      break;
    }
    case 'superseded':
      replacementId = decision.replacementSubmissionId;
      if (typeof replacementId !== 'string' || !ID.test(replacementId) || replacementId === subject.evidenceId) return INVALID;
      break;
    default:
      return INVALID;
  }

  return db.transaction(() => {
    const permission = allowed();
    if (!permission.ok) return permission;
    const stale = checkCurrent();
    if (stale) return stale;
    const reviewedAt = clock().toISOString();
    if (replacementId !== undefined) {
      const replacement = readEvidenceSubmission(store, subject.entityId, replacementId);
      const verified = latestEvidenceReview(store, subject.entityId, replacementId);
      if (!replacement || replacement.evidenceType !== record.evidenceType || replacement.digest === record.digest ||
        verified?.disposition !== 'verified' || verified.effectiveFrom === undefined ||
        verified.effectiveFrom > reviewedAt || (verified.effectiveUntil !== undefined && verified.effectiveUntil <= reviewedAt)) {
        return STATE;
      }
      details = { replacementSubmissionId: replacementId, replacementReviewRevision: verified.revision, effectiveFrom: reviewedAt };
    }
    const revision = appendEvidenceReview(store, subject.entityId, subject.evidenceId, {
      ...details, expectedRevision, disposition, reviewerRef: principal.ref, reviewedAt, notes,
    });
    new AuditWriter(db, { clock: () => new Date(reviewedAt) }).append(subject.tenantId, {
      type: 'authority.evidence_reviewed', actor: { kind: 'human-operator', ref: principal.ref }, subjectDigest: record.digest,
      metadata: {
        entity_id: subject.entityId, submission_id: subject.evidenceId, review_revision: revision, disposition,
        ...(details.replacementSubmissionId === undefined ? {} : {
          replacement_submission_id: details.replacementSubmissionId,
          replacement_review_revision: details.replacementReviewRevision ?? null,
        }),
      },
    });
    return { ok: true, review: { submissionId: subject.evidenceId, entityId: subject.entityId, revision, status: disposition, reviewedAt } };
  });
}
