// SPDX-License-Identifier: Apache-2.0

import type { AuthorityEntityRef } from '../../domain/authority/types.ts';
import type { Database } from '../../storage/db/index.ts';
import { authorize, type AuthorizationResult, type AuthorityOperationId } from './matrix.ts';
import type { OperatorPrincipal } from './operator.ts';

const grants = {
  listAuthorityEntities: ['submitter', 'reviewer'],
  readAuthoritySubmission: ['submitter', 'reviewer'],
  listAuthoritySubmissions: ['submitter', 'reviewer'],
  submitAuthorityEvidence: ['submitter'],
  reviewAuthorityEvidence: ['reviewer'],
  readPrivateAuthorityEvidence: ['reviewer'],
} as const satisfies Record<AuthorityOperationId, readonly ('submitter' | 'reviewer')[]>;

export type AuthorityAuthorization =
  | AuthorizationResult
  | { readonly ok: false; readonly status: 404; readonly code: 'not_found' };

/** The caller supplies the entity reference. Storage scope comes from the authenticated tenant. */
export function authorizeAuthority(
  db: Database,
  operation: AuthorityOperationId,
  principal: OperatorPrincipal | null,
  entity: AuthorityEntityRef,
): AuthorityAuthorization {
  const coarse = authorize(operation, principal);
  if (!coarse.ok) return coarse;
  if (principal === null) return { ok: false, status: 401, code: 'unauthenticated' };

  const denied = { ok: false, status: 404, code: 'not_found' } as const;
  if (principal.tenant_id !== entity.tenantId) return denied;
  const store = db.forTenant(principal.tenant_id);
  for (const capability of grants[operation]) {
    const grant = store.get('authority_entity_grants', {
      entity_id: entity.entityId,
      principal_ref: principal.ref,
      capability,
    });
    if (grant) return { ok: true };
  }
  return denied;
}
