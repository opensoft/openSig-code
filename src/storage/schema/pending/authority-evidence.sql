-- SPDX-License-Identifier: Apache-2.0
-- Feature 002 evidence intake. Number after the staged authority registry migration.

-- Durable intent for new blob writes. A committed submission removes its
-- marker in the same database transaction that publishes its receipt.
CREATE TABLE authority_evidence_pending_blobs (
  tenant_id TEXT NOT NULL,
  digest TEXT NOT NULL CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
  PRIMARY KEY (tenant_id, digest),
  FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id)
) STRICT;

CREATE TABLE authority_evidence_submissions (
  tenant_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  id TEXT NOT NULL CHECK (length(id) BETWEEN 16 AND 64 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
  submitter_ref TEXT NOT NULL CHECK (length(submitter_ref) BETWEEN 16 AND 64 AND submitter_ref NOT GLOB '*[^A-Za-z0-9_-]*'),
  evidence_type TEXT NOT NULL CHECK (evidence_type IN ('bylaws', 'operating_agreement', 'amendment', 'formation', 'appointment', 'resolution', 'corroboration')),
  media_type TEXT NOT NULL CHECK (media_type IN ('application/pdf', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document')),
  submitted_at TEXT NOT NULL
    CHECK (submitted_at GLOB '[0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9].[0-9][0-9][0-9]Z'),
  byte_count INTEGER NOT NULL CHECK (byte_count > 0),
  filename TEXT CHECK (length(filename) BETWEEN 1 AND 160),
  digest TEXT NOT NULL CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
  blob_ref TEXT NOT NULL CHECK (blob_ref = 'tenants/' || tenant_id || '/sha256/' || digest),
  origin TEXT NOT NULL CHECK (origin IN ('upload', 'sharepoint')),
  source_binding_id TEXT CHECK (length(source_binding_id) BETWEEN 1 AND 256),
  source_item_id TEXT CHECK (length(source_item_id) BETWEEN 1 AND 256),
  source_version TEXT CHECK (length(source_version) BETWEEN 1 AND 256),
  source_tag TEXT CHECK (length(source_tag) BETWEEN 1 AND 256),
  operation_key_digest TEXT NOT NULL CHECK (length(operation_key_digest) = 64 AND operation_key_digest NOT GLOB '*[^0-9a-f]*'),
  request_digest TEXT NOT NULL CHECK (length(request_digest) = 64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
  CHECK (
    (origin = 'upload' AND source_binding_id IS NULL AND source_item_id IS NULL AND source_version IS NULL AND source_tag IS NULL)
    OR (origin = 'sharepoint' AND source_binding_id IS NOT NULL AND source_item_id IS NOT NULL AND source_version IS NOT NULL)
  ),
  PRIMARY KEY (tenant_id, entity_id, id),
  UNIQUE (tenant_id, entity_id, submitter_ref, origin, operation_key_digest),
  FOREIGN KEY (tenant_id, entity_id) REFERENCES authority_entities (tenant_id, id)
) STRICT;

CREATE INDEX authority_evidence_blob ON authority_evidence_submissions (tenant_id, blob_ref);

CREATE TABLE authority_evidence_reviews (
  tenant_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  submission_id TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK (revision >= 2),
  expected_revision INTEGER NOT NULL CHECK (expected_revision = revision - 1),
  reviewer_ref TEXT NOT NULL CHECK (length(reviewer_ref) BETWEEN 16 AND 64 AND reviewer_ref NOT GLOB '*[^A-Za-z0-9_-]*'),
  reviewed_at TEXT NOT NULL
    CHECK (reviewed_at GLOB '[0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9].[0-9][0-9][0-9]Z'),
  disposition TEXT NOT NULL CHECK (disposition IN ('needs_evidence', 'verified', 'rejected', 'superseded')),
  corroboration_source TEXT CHECK (length(corroboration_source) BETWEEN 1 AND 128),
  corroboration_ref TEXT CHECK (length(corroboration_ref) BETWEEN 1 AND 256),
  effective_from TEXT CHECK (effective_from GLOB '[0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9].[0-9][0-9][0-9]Z'),
  effective_until TEXT CHECK (effective_until GLOB '[0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9].[0-9][0-9][0-9]Z' AND effective_until > effective_from),
  notes TEXT CHECK (length(notes) <= 4000),
  replacement_submission_id TEXT,
  replacement_review_revision INTEGER,
  CHECK ((corroboration_source IS NULL) = (corroboration_ref IS NULL)),
  CHECK (disposition <> 'verified' OR (corroboration_ref IS NOT NULL AND effective_from IS NOT NULL)),
  CHECK (effective_until IS NULL OR effective_from IS NOT NULL),
  CHECK ((disposition = 'superseded') = (replacement_submission_id IS NOT NULL)),
  CHECK ((replacement_submission_id IS NULL) = (replacement_review_revision IS NULL)),
  CHECK (replacement_submission_id IS NULL OR replacement_submission_id <> submission_id),
  PRIMARY KEY (tenant_id, entity_id, submission_id, revision),
  FOREIGN KEY (tenant_id, entity_id, submission_id) REFERENCES authority_evidence_submissions (tenant_id, entity_id, id),
  FOREIGN KEY (tenant_id, entity_id, replacement_submission_id, replacement_review_revision)
    REFERENCES authority_evidence_reviews (tenant_id, entity_id, submission_id, revision)
) STRICT;

CREATE TRIGGER authority_evidence_submissions_no_replace BEFORE INSERT ON authority_evidence_submissions
WHEN EXISTS (
  SELECT 1 FROM authority_evidence_submissions
  WHERE rowid = NEW.rowid OR (tenant_id = NEW.tenant_id AND entity_id = NEW.entity_id AND (
    id = NEW.id OR (submitter_ref = NEW.submitter_ref AND origin = NEW.origin AND operation_key_digest = NEW.operation_key_digest)
  ))
)
BEGIN
  SELECT RAISE(ABORT, 'authority submission already exists');
END;

CREATE TRIGGER authority_evidence_reviews_next_revision BEFORE INSERT ON authority_evidence_reviews
WHEN NEW.expected_revision <> coalesce((
  SELECT max(revision) FROM authority_evidence_reviews
  WHERE tenant_id = NEW.tenant_id AND entity_id = NEW.entity_id AND submission_id = NEW.submission_id
), 1)
BEGIN
  SELECT RAISE(ABORT, 'stale authority review revision');
END;

-- TenantStore.iterate adds rowid as a keyset tie-breaker. Protect it as well
-- as the logical keys so an explicit rowid cannot replace an immutable record.
CREATE TRIGGER authority_evidence_reviews_no_replace BEFORE INSERT ON authority_evidence_reviews
WHEN EXISTS (SELECT 1 FROM authority_evidence_reviews WHERE rowid = NEW.rowid)
BEGIN SELECT RAISE(ABORT, 'authority review already exists'); END;
CREATE TRIGGER authority_evidence_submissions_positive_rowid AFTER INSERT ON authority_evidence_submissions
WHEN NEW.rowid <= 0
BEGIN SELECT RAISE(ABORT, 'authority submission rowid must be positive'); END;
CREATE TRIGGER authority_evidence_reviews_positive_rowid AFTER INSERT ON authority_evidence_reviews
WHEN NEW.rowid <= 0
BEGIN SELECT RAISE(ABORT, 'authority review rowid must be positive'); END;

CREATE TRIGGER authority_evidence_submissions_immutable_update BEFORE UPDATE ON authority_evidence_submissions
BEGIN SELECT RAISE(ABORT, 'authority submissions are immutable'); END;
CREATE TRIGGER authority_evidence_submissions_immutable_delete BEFORE DELETE ON authority_evidence_submissions
BEGIN SELECT RAISE(ABORT, 'authority submissions are immutable'); END;
CREATE TRIGGER authority_evidence_reviews_immutable_update BEFORE UPDATE ON authority_evidence_reviews
BEGIN SELECT RAISE(ABORT, 'authority reviews are immutable'); END;
CREATE TRIGGER authority_evidence_reviews_immutable_delete BEFORE DELETE ON authority_evidence_reviews
BEGIN SELECT RAISE(ABORT, 'authority reviews are immutable'); END;
