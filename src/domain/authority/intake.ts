// SPDX-License-Identifier: Apache-2.0

import { createHash, randomUUID } from 'node:crypto';
import { authorizeAuthority, type AuthorityAuthorization } from '../../api/auth/authority.ts';
import type { OperatorPrincipal } from '../../api/auth/operator.ts';
import { parsePdf } from '../../pdf/service.ts';
import { AuditWriter } from '../../storage/audit/index.ts';
import type { BlobStore } from '../../storage/blobs/index.ts';
import type { Database } from '../../storage/db/index.ts';
import {
  AUTHORITY_DOCX, AUTHORITY_EVIDENCE_TYPES, AUTHORITY_PDF, AUTHORITY_PENDING_BLOBS,
  findUploadReplay, insertEvidenceSubmission,
  type AuthorityMediaType, type EvidenceSubmission,
} from '../../storage/repositories/authority-evidence.ts';
import { IDEMPOTENCY_KEY_PATTERN, idempotencyRequestDigest } from '../../storage/repositories/idempotency.ts';
import { isSupportedDocx } from './docx.ts';
import type { AuthorityEntityRef, AuthorityEvidenceType } from './types.ts';

export { AUTHORITY_DOCX, AUTHORITY_PDF };
export const MAX_AUTHORITY_UPLOAD_BYTES = 8 * 1024 * 1024;

export interface AuthorityUploadRequest {
  readonly principal: OperatorPrincipal | null;
  readonly entity: AuthorityEntityRef;
  readonly evidenceType: AuthorityEvidenceType;
  readonly mediaType: string;
  readonly operationKey: string;
  readonly chunks: AsyncIterable<Uint8Array> | Iterable<Uint8Array>;
  readonly declaredBytes?: number;
  readonly filename?: string;
  readonly signal?: AbortSignal;
}

export interface AuthorityIntakeDependencies {
  readonly db: Database;
  readonly blobs: BlobStore;
  readonly clock: () => Date;
  /** Deployment may lower the limit. */
  readonly maxUploadBytes?: number;
}

export interface UploadReceipt {
  readonly submissionId: string;
  readonly entityId: string;
  readonly evidenceType: AuthorityEvidenceType;
  readonly mediaType: AuthorityMediaType;
  readonly submittedAt: string;
  readonly byteCount: number;
  readonly digest: string;
  readonly origin: 'upload';
}

type UploadError = Exclude<AuthorityAuthorization, { ok: true }> |
  { readonly ok: false; readonly status: 400 | 409 | 413 | 415 | 422 | 429 | 500;
    readonly code: 'invalid_request' | 'idempotency_conflict' | 'payload_too_large' | 'unsupported_media_type' | 'unsupported_pdf' | 'rate_limited' | 'internal' };

export type AuthorityUploadResult = UploadError |
  { readonly ok: true; readonly receipt: UploadReceipt; readonly replayed: boolean };

const INVALID = Object.freeze({ ok: false, status: 400, code: 'invalid_request' } as const);
const OVERSIZE = Object.freeze({ ok: false, status: 413, code: 'payload_too_large' } as const);
const CONFLICT = Object.freeze({ ok: false, status: 409, code: 'idempotency_conflict' } as const);

async function stage(
  chunks: AuthorityUploadRequest['chunks'], limit: number, declared: number | undefined, signal: AbortSignal | undefined,
): Promise<UploadError | { readonly ok: true; readonly bytes: Buffer; readonly digest: string }> {
  const hash = createHash('sha256');
  let bytes = Buffer.allocUnsafe(declared ?? Math.min(limit, 64 * 1024));
  let size = 0;
  if (signal?.aborted) return INVALID;
  try {
    for await (const chunk of chunks) {
      if (signal?.aborted || !(chunk instanceof Uint8Array)) return INVALID;
      if (chunk.byteLength === 0) continue;
      const next = size + chunk.byteLength;
      if (next > limit) return OVERSIZE;
      if (declared !== undefined && next > declared) return INVALID;
      if (next > bytes.length) {
        const grown = Buffer.allocUnsafe(Math.min(limit, Math.max(next, bytes.length * 2)));
        bytes.copy(grown, 0, 0, size);
        bytes = grown;
      }
      bytes.set(chunk, size);
      hash.update(bytes.subarray(size, next));
      size = next;
    }
  } catch {
    return INVALID;
  }
  if (signal?.aborted || size === 0 || (declared !== undefined && declared !== size)) return INVALID;
  return { ok: true, bytes: bytes.subarray(0, size), digest: hash.digest('hex') };
}

function uploadReceipt(submission: EvidenceSubmission, replayed: boolean): AuthorityUploadResult {
  return { ok: true, replayed, receipt: {
    submissionId: submission.id, entityId: submission.entityId, evidenceType: submission.evidenceType,
    mediaType: submission.mediaType, submittedAt: submission.submittedAt, byteCount: submission.byteCount,
    digest: submission.digest, origin: 'upload',
  } };
}

/** Stage and validate before storage. The database transaction publishes the receipt and audit together. */
export async function submitAuthorityEvidence(
  { db, blobs, clock, maxUploadBytes = MAX_AUTHORITY_UPLOAD_BYTES }: AuthorityIntakeDependencies,
  { principal, entity: requestedEntity, evidenceType, mediaType, operationKey, chunks, declaredBytes, filename, signal }: AuthorityUploadRequest,
): Promise<AuthorityUploadResult> {
  const entity = { tenantId: requestedEntity.tenantId, entityId: requestedEntity.entityId };
  const authorize = () => authorizeAuthority(db, 'submitAuthorityEvidence', principal, entity);
  const permission = authorize();
  if (!permission.ok) return permission;
  if (principal === null) return { ok: false, status: 401, code: 'unauthenticated' };
  if (!Number.isSafeInteger(maxUploadBytes) || maxUploadBytes < 1 || maxUploadBytes > MAX_AUTHORITY_UPLOAD_BYTES) {
    throw new RangeError('authority upload limit is out of bounds');
  }
  if (typeof operationKey !== 'string' || !IDEMPOTENCY_KEY_PATTERN.test(operationKey) || !AUTHORITY_EVIDENCE_TYPES.includes(evidenceType)) return INVALID;
  if (mediaType !== AUTHORITY_PDF && mediaType !== AUTHORITY_DOCX) {
    return { ok: false, status: 415, code: 'unsupported_media_type' };
  }
  if (filename !== undefined && (typeof filename !== 'string' || filename.length === 0 || filename.length > 160 ||
    !filename.isWellFormed() || !filename.trim() || /[\u0000-\u001f\u007f-\u009f/\\]/u.test(filename) ||
    filename === '.' || filename === '..')) return INVALID;
  if (declaredBytes !== undefined) {
    if (!Number.isSafeInteger(declaredBytes) || declaredBytes < 1) return INVALID;
    if (declaredBytes > maxUploadBytes) return OVERSIZE;
  }
  const staged = await stage(chunks, maxUploadBytes, declaredBytes, signal);
  if (!staged.ok) return staged;

  const { bytes, digest } = staged;
  const actor = principal.ref;
  const store = db.forTenant(entity.tenantId);
  const keyDigest = idempotencyRequestDigest(operationKey);
  const requestDigest = idempotencyRequestDigest({
    evidence_type: evidenceType, media_type: mediaType, digest, byte_count: bytes.length,
    ...(filename === undefined ? {} : { filename }),
  });
  function existing(): AuthorityUploadResult | undefined {
    const grant = authorize();
    if (!grant.ok) return grant;
    if (signal?.aborted) return INVALID;
    const previous = findUploadReplay(store, entity.entityId, actor, keyDigest);
    return previous === undefined ? undefined : previous.requestDigest === requestDigest ? uploadReceipt(previous, true) : CONFLICT;
  }
  const replay = existing();
  if (replay) return replay;

  if (mediaType === AUTHORITY_PDF) {
    const parsed = await parsePdf(bytes, { limits: { maxBytes: maxUploadBytes } });
    if (!parsed.ok) return { ok: false, status: parsed.status, code: parsed.code };
  } else if (!isSupportedDocx(bytes)) {
    return { ok: false, status: 422, code: 'invalid_request' };
  }

  // Commit a marker before any transaction can introduce new bytes. A crash
  // or rollback after the write then leaves recoverable intent.
  for (;;) {
    const result = db.transaction(() => {
      const replay = existing();
      if (replay) return replay;
      if (!store.get(AUTHORITY_PENDING_BLOBS, { digest }) && blobs.check(entity.tenantId, digest) === 'missing') {
        store.insert(AUTHORITY_PENDING_BLOBS, { digest });
        return undefined;
      }
      const submittedAt = clock().toISOString();
      const blob = blobs.put(entity.tenantId, bytes, { expectedDigest: digest });
      const submission: EvidenceSubmission = {
        id: randomUUID(), entityId: entity.entityId, submitterRef: actor, evidenceType, mediaType,
        submittedAt, byteCount: bytes.length, filename, digest, blobRef: blob.ref, origin: { kind: 'upload' },
        operationKeyDigest: keyDigest, requestDigest,
      };
      insertEvidenceSubmission(store, submission);
      new AuditWriter(db, { clock: () => new Date(submittedAt) }).append(entity.tenantId, {
        type: 'authority.evidence_submitted', actor: { kind: 'human-operator', ref: actor }, subjectDigest: digest,
        metadata: { entity_id: entity.entityId, submission_id: submission.id, evidence_kind: evidenceType, origin: 'upload', byte_count: bytes.length },
      });
      store.delete(AUTHORITY_PENDING_BLOBS, { digest });
      return uploadReceipt(submission, false);
    });
    if (result) return result;
  }
}
