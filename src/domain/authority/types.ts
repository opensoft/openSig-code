// SPDX-License-Identifier: Apache-2.0

export type AuthorityEntityId = string;
export type AuthorityEvidenceId = string;

/** The current evidence review revision, starting at 1 and increasing on each decision. */
export type AuthorityReviewRevision = number;

/** Entity and evidence identifiers are scoped to the owning tenant. */
export interface AuthorityEntityRef {
  readonly tenantId: string;
  readonly entityId: AuthorityEntityId;
}

export interface AuthorityEvidenceRef extends AuthorityEntityRef {
  readonly evidenceId: AuthorityEvidenceId;
}

export interface AuthorityReviewRef extends AuthorityEvidenceRef {
  readonly revision: AuthorityReviewRevision;
}

export type AuthorityEvidenceType =
  | 'bylaws'
  | 'operating_agreement'
  | 'amendment'
  | 'formation'
  | 'appointment'
  | 'resolution'
  | 'corroboration';

export type AuthorityReviewStatus =
  | 'awaiting_review'
  | 'needs_evidence'
  | 'verified'
  | 'rejected'
  | 'superseded';
