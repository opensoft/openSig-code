// SPDX-License-Identifier: Apache-2.0

import { StorageUsageError, type Row, type TenantStore } from '../db/index.ts';
import type { AuthorityEntityId, AuthorityEntityRef } from '../../domain/authority/types.ts';

export interface RegistryIdentity {
  readonly jurisdiction: string;
  readonly registrationId: string;
  readonly legalName: string;
}

export interface AuthorityEntity extends AuthorityEntityRef, RegistryIdentity {}

export type RegistryStanding = 'good_standing' | 'not_in_good_standing';

interface RegistryObservationBase {
  readonly id: string;
  readonly source: string;
  readonly observedAt: string;
}

export type RegistryObservation = RegistryObservationBase & (
  | { readonly standing: RegistryStanding | 'mismatch'; readonly identity: RegistryIdentity }
  | { readonly standing: 'unavailable'; readonly identity: null }
);

function text(row: Row, column: string): string {
  const value = row[column];
  if (typeof value !== 'string') throw new StorageUsageError('invalid authority storage row');
  return value;
}

function identity(row: Row): RegistryIdentity {
  return { jurisdiction: text(row, 'jurisdiction'), registrationId: text(row, 'registration_id'), legalName: text(row, 'legal_name') };
}

export function insertAuthorityEntity(store: TenantStore, entity: Omit<AuthorityEntity, 'tenantId'>): void {
  store.insert('authority_entities', {
    id: entity.entityId,
    jurisdiction: entity.jurisdiction,
    registration_id: entity.registrationId,
    legal_name: entity.legalName,
  });
}

export function readAuthorityEntity(store: TenantStore, entityId: AuthorityEntityId): AuthorityEntity | undefined {
  const row = store.get('authority_entities', { id: entityId });
  return row && { tenantId: store.tenantId, entityId, ...identity(row) };
}

export function insertRegistryObservation(store: TenantStore, entityId: AuthorityEntityId, value: RegistryObservation): void {
  store.insert('authority_registry_observations', {
    id: value.id,
    entity_id: entityId,
    jurisdiction: value.identity?.jurisdiction ?? null,
    registration_id: value.identity?.registrationId ?? null,
    legal_name: value.identity?.legalName ?? null,
    source: value.source,
    standing: value.standing,
    observed_at: value.observedAt,
  });
}

function observation(row: Row): RegistryObservation {
  const base = { id: text(row, 'id'), source: text(row, 'source'), observedAt: text(row, 'observed_at') };
  const standing = row.standing;
  if (standing === 'unavailable') return { ...base, standing, identity: null };
  if (standing === 'good_standing' || standing === 'not_in_good_standing' || standing === 'mismatch') {
    return { ...base, standing, identity: identity(row) };
  }
  throw new StorageUsageError('invalid authority registry standing');
}

export function readRegistryObservation(store: TenantStore, entityId: AuthorityEntityId, id: string): RegistryObservation | undefined {
  const row = store.get('authority_registry_observations', { entity_id: entityId, id });
  return row && observation(row);
}
