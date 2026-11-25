// SPDX-License-Identifier: Apache-2.0

import { randomUUID } from 'node:crypto';
import type { Database } from '../../storage/db/index.ts';
import {
  insertRegistryObservation, readAuthorityEntity,
  type RegistryIdentity, type RegistryObservation, type RegistryStanding,
} from '../../storage/repositories/authority-entities.ts';
import { authorityDenied, type AuthorityDenial } from './errors.ts';
import type { AuthorityEntityRef } from './types.ts';

export type RegistryLookup = { readonly source: string; readonly observedAt: string } & (
  | { readonly status: 'found'; readonly identity: RegistryIdentity; readonly standing: RegistryStanding }
  | { readonly status: 'unavailable' }
);

export interface RegistryProvider {
  lookup(identity: RegistryIdentity): Promise<RegistryLookup>;
}

export type RegistryResult = { readonly status: 'recorded'; readonly observation: RegistryObservation } | AuthorityDenial;

function utcTimestamp(source: string): string {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(source)) {
    throw new TypeError('registry observation needs a UTC timestamp');
  }
  const expected = source.includes('.') ? source : source.replace(/Z$/, '.000Z');
  const date = new Date(source);
  if (!Number.isFinite(date.getTime()) || date.toISOString() !== expected) {
    throw new TypeError('registry observation needs a valid UTC timestamp');
  }
  return expected;
}

/** Lookups run outside the transaction. Persist each result beside prior observations. */
export async function observeAuthorityRegistry(
  db: Database,
  entity: AuthorityEntityRef,
  provider: RegistryProvider,
): Promise<RegistryResult> {
  const store = db.forTenant(entity.tenantId);
  const stored = readAuthorityEntity(store, entity.entityId);
  if (!stored) return authorityDenied();

  const expected = { jurisdiction: stored.jurisdiction, registrationId: stored.registrationId, legalName: stored.legalName };
  const result = await provider.lookup({ ...expected });
  const base = { id: randomUUID(), source: result.source, observedAt: utcTimestamp(result.observedAt) };
  let observation: RegistryObservation;
  if (result.status === 'unavailable') {
    observation = { ...base, standing: 'unavailable', identity: null };
  } else {
    const { jurisdiction, registrationId, legalName } = result.identity;
    const matches = jurisdiction === expected.jurisdiction && registrationId === expected.registrationId && legalName === expected.legalName;
    observation = { ...base, standing: matches ? result.standing : 'mismatch', identity: { jurisdiction, registrationId, legalName } };
  }
  db.transaction(() => insertRegistryObservation(store, entity.entityId, observation));
  return { status: 'recorded', observation };
}
