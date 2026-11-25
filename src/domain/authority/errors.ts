// SPDX-License-Identifier: Apache-2.0

const pendingMessages = Object.freeze({
  registry_verification_required: 'Entity registry verification is required.',
  governing_evidence_required: 'Verified governing evidence is required.',
  authority_review_required: 'Signing authority review is required.',
  resolution_required: 'A verified resolution is required.',
  signer_verification_required: 'Signing-time identity and authority verification is required.',
  additional_signatures_required: 'Additional verified signatures are required.',
});

export type AuthorityPendingReason = keyof typeof pendingMessages;

export interface AuthorityPending {
  readonly status: 'pending';
  readonly code: AuthorityPendingReason;
  readonly message: string;
}

export interface AuthorityDenial {
  readonly status: 'denied';
  readonly code: 'not_found';
  readonly message: string;
}

export type AuthorityUnresolved = AuthorityPending | AuthorityDenial;

/** A safe missing-check reason for an authorized participant. */
export function authorityPending(reason: AuthorityPendingReason): AuthorityPending {
  // A runtime caller may supply an untyped value. Only known codes and fixed copy can escape.
  const code = Object.hasOwn(pendingMessages, reason) ? reason : 'authority_review_required';
  return { status: 'pending', code, message: pendingMessages[code] };
}

/** Use the same denial for missing and out-of-scope evidence to avoid confirming its existence. */
export function authorityDenied(): AuthorityDenial {
  return { status: 'denied', code: 'not_found', message: 'The requested record is unavailable.' };
}
