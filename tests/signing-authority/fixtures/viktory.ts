// SPDX-License-Identifier: Apache-2.0
// Synthetic Feature 002 records. All bytes and identities are generated for isolated QA.

import { createHash } from 'node:crypto';

import type { AuthorityEntityRef, AuthorityEvidenceRef, AuthorityEvidenceType, AuthorityReviewStatus } from '../../../src/domain/authority/types.ts';
import { basicObjects, classicPdf, streamObject } from '../../pdf-parse/pdf-builder.mjs';

const entity = {
  tenantId: 'tenant_viktory_qa_01',
  entityId: 'entity_viktory_qa_01',
  legalName: 'Viktory Management, LLC',
  jurisdiction: 'US-CO',
  registrationId: 'QA-VIKTORY-NOT-REGISTERED',
} as const satisfies AuthorityEntityRef & {
  readonly legalName: string;
  readonly jurisdiction: string;
  readonly registrationId: string;
};
const otherEntity = {
  tenantId: entity.tenantId,
  entityId: 'entity_viktory_qa_02',
  legalName: 'Synthetic Unrelated Company, LLC',
  jurisdiction: 'US-CO',
  registrationId: 'QA-UNRELATED-NOT-REGISTERED',
} as const;
const otherTenantEntity = {
  ...otherEntity,
  tenantId: 'tenant_viktory_qa_02',
  entityId: 'entity_viktory_qa_03',
  legalName: 'Synthetic Separate Tenant, LLC',
  registrationId: 'QA-SEPARATE-TENANT-NOT-REGISTERED',
} as const;
const recipient = 'MedxRx LLC';
const act = 'registered_agent_consent';
const suite = 'Suite 485';
const signingTime = '2026-11-24T16:00:00Z';
const scope = { entityId: entity.entityId, act, suite, recipient } as const;
const current = { effectiveFrom: '2026-01-01T00:00:00Z', effectiveUntil: null } as const;
const expired = { ...current, effectiveUntil: '2026-10-01T00:00:00Z' } as const;
const manager = { id: 'human_qa_manager_01', name: 'Morgan Example', email: 'morgan@example.invalid', capacity: 'manager' } as const;
const coSigner = { id: 'human_qa_manager_02', name: 'Casey Example', email: 'casey@example.invalid', capacity: 'co_manager' } as const;
const wrongHuman = { id: 'human_qa_other_0001', name: 'Ellis Example', email: 'ellis@example.invalid', capacity: 'manager' } as const;
const competentBody = 'members';
const source = 'synthetic_registry';

function pdfText(text: string): string {
  return text.replace(/[\\()]/g, '\\$&');
}

function pdf(title: string, lines: readonly string[]) {
  const content = [
    'BT /F1 12 Tf 16 TL 54 740 Td',
    ...['SYNTHETIC QA ONLY - NOT FOR SIGNING OR FILING', title, '', ...lines]
      .map((line) => '(' + pdfText(line) + ') Tj T*'),
    'ET',
  ].join('\n');
  const bytes = classicPdf([
    ...basicObjects({ page: '/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R' }),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObject('', content),
  ]);
  return { mediaType: 'application/pdf' as const, bytes, digest: createHash('sha256').update(bytes).digest('hex') };
}

function evidence(
  owner: AuthorityEntityRef,
  evidenceId: string,
  type: AuthorityEvidenceType,
  sourceVersion: string,
  status: AuthorityReviewStatus,
  title: string,
  lines: readonly string[],
) {
  const ref = { tenantId: owner.tenantId, entityId: owner.entityId, evidenceId } as const satisfies AuthorityEvidenceRef;
  return { ...ref, type, sourceVersion, status, ...pdf(title, lines) };
}

function appointment(id: string, person: typeof manager | typeof coSigner, period: typeof current | typeof expired, verified: boolean) {
  return {
    ...evidence(entity, id, 'appointment', '1', verified ? 'verified' : 'awaiting_review',
      'Mock officer appointment', [entity.legalName, 'Appointee: ' + person.name + ' as ' + person.capacity,
        'Effective from: ' + period.effectiveFrom, 'Effective until: ' + (period.effectiveUntil ?? 'open')]),
    ...period,
    personId: person.id,
    capacity: person.capacity,
  } as const;
}

type ResolutionScope = {
  readonly entityId: string;
  readonly act: string;
  readonly suite: string;
  readonly recipient: string;
};

function resolution(
  id: string,
  owner: typeof entity | typeof otherEntity,
  resolutionScope: ResolutionScope,
  adoptedBy: string,
  period: typeof current | typeof expired,
  conflictsWithRestriction = false,
) {
  return {
    ...evidence(owner, id, 'resolution', '1', 'verified', 'Mock transaction resolution', [
      owner.legalName, 'Adopted by: ' + adoptedBy,
      'Act: ' + resolutionScope.act + ' for ' + resolutionScope.recipient + ', ' + resolutionScope.suite,
      'Authorized capacity: manager',
      'Effective from: ' + period.effectiveFrom, 'Effective until: ' + (period.effectiveUntil ?? 'open'),
      ...(conflictsWithRestriction ? ['This grant purports to override the binding co-signature restriction.'] : []),
    ]),
    ...period,
    scope: { ...resolutionScope },
    adoptedBy,
    authorizedCapacity: manager.capacity,
    conflictsWithRestriction,
  } as const;
}

/** Return a fresh set so byte mutation in one test cannot affect another. */
export function createViktoryFixtures() {
  const consentLines = [
    'From: ' + entity.legalName,
    'To: ' + recipient,
    'This mock consent concerns use of ' + suite + ' for registered-agent purposes.',
    '',
    'Authorized signature: __________________________',
    'Date: ____________________',
  ];
  const goodStanding = { ...entity, source, observedAt: '2026-11-24T15:00:00Z', standing: 'good_standing' } as const;

  return {
    entity: { ...entity },
    otherEntity: { ...otherEntity },
    otherTenantEntity: { ...otherTenantEntity },
    signingTime,
    scope: { ...scope },
    consent: {
      initial: { revision: 1, ...pdf('Mock Viktory Registered-Agent Consent', consentLines) },
      revised: {
        revision: 2,
        ...pdf('Mock Viktory Registered-Agent Consent', [...consentLines, 'Revised scope: limited to the 2027 QA term.']),
      },
    },
    signers: { manager: { ...manager }, coSigner: { ...coSigner }, wrongHuman: { ...wrongHuman } },
    registry: {
      goodStanding,
      adverse: { ...goodStanding, standing: 'not_in_good_standing' },
      mismatch: { ...goodStanding, legalName: otherEntity.legalName, registrationId: otherEntity.registrationId },
      unavailable: { source, observedAt: goodStanding.observedAt, standing: 'unavailable' },
    },
    governingDocuments: {
      standing: {
        ...evidence(entity, 'evidence_vik_standing_01', 'operating_agreement', '2', 'verified',
          'Mock operating agreement, standing authority', [entity.legalName, 'Section 4: the current manager may sign Suite 485 consents.']),
        ...current, scope: { ...scope }, clause: '4', resolutionRequired: false, requiredCapacities: [manager.capacity],
      },
      separateApproval: {
        ...evidence(entity, 'evidence_vik_limited_0001', 'operating_agreement', '2', 'verified',
          'Mock operating agreement, separate approval', [entity.legalName, 'Section 5: the members must adopt a resolution for this consent.']),
        ...current, scope: { ...scope }, clause: '5', resolutionRequired: true, competentBody, requiredCapacities: [manager.capacity],
      },
      superseded: {
        ...evidence(entity, 'evidence_vik_standing_00', 'operating_agreement', '1', 'superseded',
          'Mock operating agreement, superseded version', [entity.legalName, 'Section 3: earlier grant, superseded on 2026-01-01.']),
        effectiveFrom: '2025-01-01T00:00:00Z', effectiveUntil: current.effectiveFrom, clause: '3',
      },
      unverified: {
        ...evidence(entity, 'evidence_vik_unverified_1', 'operating_agreement', '2', 'awaiting_review',
          'Mock uncorroborated operating agreement', [entity.legalName, 'Section 4: the current manager may sign Suite 485 consents.']),
        ...current, clause: '4',
      },
      coSignatureAmendment: {
        ...evidence(entity, 'evidence_vik_amendment_01', 'amendment', '1', 'verified',
          'Mock co-signature amendment', [entity.legalName, 'Section 5A: two distinct managers must sign this consent.']),
        ...current, scope: { ...scope }, clause: '5A', requiredCapacities: [manager.capacity, coSigner.capacity],
      },
    },
    appointments: {
      manager: appointment('evidence_vik_manager_001', manager, current, true),
      coSigner: appointment('evidence_vik_cosigner_01', coSigner, current, true),
      unverified: appointment('evidence_vik_unverified_2', manager, current, false),
      withdrawn: appointment('evidence_vik_withdrawn_01', manager, expired, true),
    },
    resolutions: {
      missing: null,
      valid: resolution('evidence_vik_resolution_1', entity, scope, competentBody, current),
      unauthorizedApprover: resolution('evidence_vik_resolution_2', entity, scope, 'individual officer', current),
      conflictingGrant: resolution('evidence_vik_resolution_3', entity, scope, competentBody, current, true),
      expired: resolution('evidence_vik_resolution_4', entity, scope, competentBody, expired),
      wrongAct: resolution('evidence_vik_resolution_5', entity, { ...scope, act: 'lease_amendment' }, competentBody, current),
      wrongEntity: resolution('evidence_vik_resolution_6', otherEntity, { ...scope, entityId: otherEntity.entityId }, competentBody, current),
    },
  } as const;
}
