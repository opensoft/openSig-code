-- SPDX-License-Identifier: Apache-2.0
-- Feature 002 T007/T008. Number and activate after integrating the reserved
-- Feature 001 migration 0020. The active migration chain remains contiguous.

CREATE TABLE authority_entities (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  id TEXT NOT NULL CHECK (length(id) BETWEEN 16 AND 64 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
  jurisdiction TEXT NOT NULL CHECK (length(jurisdiction) BETWEEN 2 AND 32),
  registration_id TEXT NOT NULL CHECK (length(registration_id) BETWEEN 1 AND 128),
  legal_name TEXT NOT NULL CHECK (length(legal_name) BETWEEN 1 AND 256),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, jurisdiction, registration_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE authority_registry_observations (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL CHECK (length(id) BETWEEN 16 AND 64 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
  entity_id TEXT NOT NULL,
  jurisdiction TEXT CHECK (length(jurisdiction) BETWEEN 2 AND 32),
  registration_id TEXT CHECK (length(registration_id) BETWEEN 1 AND 128),
  legal_name TEXT CHECK (length(legal_name) BETWEEN 1 AND 256),
  source TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 256),
  standing TEXT NOT NULL CHECK (standing IN ('good_standing', 'not_in_good_standing', 'unavailable', 'mismatch')),
  observed_at TEXT NOT NULL
    CHECK (observed_at GLOB '[0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9].[0-9][0-9][0-9]Z'),
  CHECK (
    (standing = 'unavailable' AND jurisdiction IS NULL AND registration_id IS NULL AND legal_name IS NULL)
    OR (standing <> 'unavailable' AND jurisdiction IS NOT NULL AND registration_id IS NOT NULL AND legal_name IS NOT NULL)
  ),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, entity_id) REFERENCES authority_entities (tenant_id, id)
) STRICT, WITHOUT ROWID;

CREATE INDEX authority_registry_observations_entity_time
  ON authority_registry_observations (tenant_id, entity_id, observed_at DESC, id DESC);

CREATE TABLE authority_entity_grants (
  tenant_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  principal_ref TEXT NOT NULL CHECK (length(principal_ref) BETWEEN 16 AND 64 AND principal_ref NOT GLOB '*[^A-Za-z0-9_-]*'),
  capability TEXT NOT NULL CHECK (capability IN ('submitter', 'reviewer')),
  PRIMARY KEY (tenant_id, entity_id, principal_ref, capability),
  FOREIGN KEY (tenant_id, entity_id) REFERENCES authority_entities (tenant_id, id)
) STRICT, WITHOUT ROWID;

CREATE INDEX authority_grants_of_principal ON authority_entity_grants (tenant_id, principal_ref, entity_id);

CREATE TRIGGER authority_entities_immutable_update BEFORE UPDATE ON authority_entities
BEGIN
  SELECT RAISE(ABORT, 'authority entity identity is immutable');
END;
CREATE TRIGGER authority_entities_immutable_delete BEFORE DELETE ON authority_entities
BEGIN
  SELECT RAISE(ABORT, 'authority entity identity is immutable');
END;
CREATE TRIGGER authority_entities_no_replace BEFORE INSERT ON authority_entities
WHEN EXISTS (
  SELECT 1 FROM authority_entities WHERE tenant_id = NEW.tenant_id AND
  (id = NEW.id OR (jurisdiction = NEW.jurisdiction AND registration_id = NEW.registration_id))
)
BEGIN
  SELECT RAISE(ABORT, 'authority entity identity already exists');
END;

CREATE TRIGGER authority_registry_observations_immutable_update BEFORE UPDATE ON authority_registry_observations
BEGIN
  SELECT RAISE(ABORT, 'authority registry observations are immutable');
END;
CREATE TRIGGER authority_registry_observations_immutable_delete BEFORE DELETE ON authority_registry_observations
BEGIN
  SELECT RAISE(ABORT, 'authority registry observations are immutable');
END;
CREATE TRIGGER authority_registry_observations_no_replace BEFORE INSERT ON authority_registry_observations
WHEN EXISTS (SELECT 1 FROM authority_registry_observations WHERE tenant_id = NEW.tenant_id AND id = NEW.id)
BEGIN
  SELECT RAISE(ABORT, 'authority registry observation already exists');
END;
