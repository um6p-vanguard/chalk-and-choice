"""Enforce artifact ownership, immutable object identity and submission pins."""
from importlib import import_module

from django.db import migrations

# Reinstall the precise earlier functions on rollback. The prior migration is protected history.
WP06 = import_module("foundation.migrations.0013_attempt_guards").FORWARD


def old_function(name):
    start = WP06.index(f"CREATE FUNCTION {name}(")
    end = WP06.index("END $$;", start) + len("END $$;")
    return WP06[start:end].replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)


OLD_START = old_function("computorium_attempt_start_guard")
OLD_CHANGE = old_function("computorium_attempt_change_guard")
NEW_START = OLD_START.replace(
    "AND q.kind NOT IN ('numeric','mcq','multi_select','short_answer','structured')",
    """AND q.kind NOT IN ('numeric','mcq','multi_select','short_answer','structured')
    AND NOT computorium_artifact_supported(q.kind,q.response_schema,q.marking_contract)""",
)
NEW_CHANGE = OLD_CHANGE.replace(
    "'submitted_at','response_digest','submit_request_id'",
    "'submitted_at','response_digest','submit_request_id','digest_version'",
).replace(
    " IF NEW.state='submitted' AND (",
    """ IF NEW.state='submitted' AND NEW.digest_version IS DISTINCT FROM (CASE WHEN EXISTS (
   SELECT 1 FROM foundation_attemptresponse p WHERE p.attempt_id=OLD.id
    AND (p.artifact_id IS NOT NULL OR p.source_artifact_id IS NOT NULL)
 ) THEN 2 ELSE 1 END) THEN
  RAISE EXCEPTION 'Submission digest schema must match the referenced artifacts' USING ERRCODE='23514';
 END IF;
 IF NEW.state='submitted' AND (""",
)

FORWARD = r"""
ALTER TABLE foundation_artifact ADD CONSTRAINT artifact_attempt_offering_fk
 FOREIGN KEY(attempt_id,offering_id) REFERENCES foundation_assessmentattempt(id,offering_id) ON DELETE RESTRICT;
ALTER TABLE foundation_artifact ADD CONSTRAINT artifact_enrollment_offering_fk
 FOREIGN KEY(enrollment_id,offering_id) REFERENCES foundation_enrollment(id,offering_id) ON DELETE RESTRICT;
ALTER TABLE foundation_attemptresponse ADD CONSTRAINT response_source_offering_fk
 FOREIGN KEY(source_artifact_id,offering_id) REFERENCES foundation_artifact(id,offering_id) ON DELETE RESTRICT;
ALTER TABLE foundation_attemptresponse ADD CONSTRAINT response_artifact_offering_fk
 FOREIGN KEY(artifact_id,offering_id) REFERENCES foundation_artifact(id,offering_id) ON DELETE RESTRICT;

CREATE FUNCTION computorium_artifact_supported(kind text, schema jsonb, marking jsonb) RETURNS boolean
 LANGUAGE sql IMMUTABLE AS $$
 SELECT COALESCE(marking->>'evaluation'='manual' AND CASE
  WHEN kind IN ('code_script','code_function','code_class') THEN schema->>'language' IN ('python','c','cpp','java','javascript','julia','r')
  WHEN kind='plot_artifact' THEN (schema->'allowed_types') ? 'image/png'
  WHEN kind='file_artifact' THEN (schema->'allowed_types') ?| ARRAY['text/plain','text/csv','image/png']
  ELSE false END, false)
$$;

CREATE FUNCTION computorium_artifact_create() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE a foundation_assessmentattempt%ROWTYPE; q foundation_questionversion%ROWTYPE;
 source foundation_artifact%ROWTYPE; scope_owner bigint;
BEGIN
 IF NEW.state<>'pending' OR NEW.revision<>1 THEN
  RAISE EXCEPTION 'Artifact must reserve a generated private key' USING ERRCODE='23514';
 END IF;

 IF NEW.scope_kind='curriculum' THEN
  IF NOT EXISTS (
   SELECT 1 FROM foundation_curriculumauthorgrant g
   JOIN foundation_servicemembership m ON m.principal_id=g.principal_id
   JOIN foundation_principal p ON p.auth_user_id=m.principal_id
   WHERE g.curriculum_id=NEW.curriculum_id AND g.principal_id=NEW.owner_id
   AND g.revoked_at IS NULL AND m.status='active' AND m.role IN ('educator','service_admin') AND p.local_active
  ) THEN RAISE EXCEPTION 'Private curriculum staging requires a current grant' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;

 SELECT * INTO a FROM foundation_assessmentattempt WHERE id=NEW.attempt_id FOR UPDATE;
 SELECT principal_id INTO scope_owner FROM foundation_enrollment WHERE id=a.enrollment_id;
 SELECT v.* INTO q FROM foundation_taskpart p JOIN foundation_questionversion v ON v.id=p.question_version_id
  WHERE p.id=NEW.task_part_id AND p.assessment_version_id=a.assessment_version_id;
 IF NOT FOUND OR NOT computorium_attempt_writable(a) OR NEW.enrollment_id IS DISTINCT FROM a.enrollment_id
  OR NEW.owner_id IS DISTINCT FROM scope_owner
  OR NOT computorium_artifact_supported(q.kind,q.response_schema,q.marking_contract)
  OR NOT (
   (NEW.purpose='source' AND q.kind IN ('code_script','code_function','code_class','plot_artifact'))
   OR (NEW.purpose='file_response' AND q.kind='file_artifact'
      AND NEW.media_type IN ('text/plain','text/csv','image/png') AND (q.response_schema->'allowed_types') ? NEW.media_type
      AND NEW.byte_size<=(q.response_schema->>'max_bytes')::integer)
   OR (NEW.purpose='plot' AND q.kind='plot_artifact' AND NEW.byte_size<=(q.response_schema->>'max_bytes')::integer)
  )
 THEN RAISE EXCEPTION 'Artifact must match the pinned draft and published profile' USING ERRCODE='23514'; END IF;
 IF NEW.purpose='plot' THEN
  SELECT * INTO source FROM foundation_artifact WHERE id=NEW.bound_source_id;
  IF NOT FOUND OR source.state<>'ready' OR source.purpose<>'source'
   OR source.attempt_id IS DISTINCT FROM NEW.attempt_id OR source.task_part_id IS DISTINCT FROM NEW.task_part_id
   OR source.owner_id IS DISTINCT FROM NEW.owner_id OR source.sha256 IS DISTINCT FROM NEW.source_sha256
  THEN RAISE EXCEPTION 'Plot must pin a ready source from the same part' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_artifact_transition() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE a foundation_assessmentattempt%ROWTYPE;
BEGIN
 IF (to_jsonb(NEW)-ARRAY['state','revision','updated_at','completed_at'])
   IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['state','revision','updated_at','completed_at'])
   OR NEW.revision<>OLD.revision+1 OR NEW.completed_at<NEW.created_at
 THEN RAISE EXCEPTION 'Artifact identity and content are immutable' USING ERRCODE='23514'; END IF;

 IF NEW.state='retained' AND OLD.state='ready' AND NEW.completed_at=OLD.completed_at THEN
  IF NOT EXISTS (
   SELECT 1 FROM foundation_attemptresponse r JOIN foundation_assessmentattempt submitted_attempt ON submitted_attempt.id=r.attempt_id
   WHERE submitted_attempt.id=NEW.attempt_id AND submitted_attempt.state='submitted' AND (r.artifact_id=NEW.id OR r.source_artifact_id=NEW.id)
  ) THEN RAISE EXCEPTION 'Retention requires a submitted reference' USING ERRCODE='23514'; END IF;
 ELSIF (OLD.state='pending' AND NEW.state IN ('ready','quarantined'))
     OR (OLD.state='quarantined' AND NEW.state='ready') THEN
  IF NEW.scope_kind='delivery' THEN
   SELECT * INTO a FROM foundation_assessmentattempt WHERE id=NEW.attempt_id FOR UPDATE;
   IF NOT computorium_attempt_writable(a) THEN
    RAISE EXCEPTION 'Artifact completion requires a writable draft' USING ERRCODE='23514';
   END IF;
  END IF;
 ELSE RAISE EXCEPTION 'Illegal artifact state transition' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;

CREATE INDEX artifact_audit_revision_idx ON foundation_auditevent
 (target_id,((changes->'result'->>'revision'))) WHERE target_type='Artifact' AND action LIKE 'artifact.%';

CREATE FUNCTION computorium_artifact_audit() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE operation text;
BEGIN
 IF TG_OP='UPDATE' AND OLD.state='quarantined' THEN operation:='artifact.reviewed';
 ELSE operation:='artifact.'||NEW.state;
 END IF;
 IF NOT EXISTS (
  SELECT 1 FROM foundation_auditevent x WHERE x.target_id=NEW.id::text AND x.target_type='Artifact'
    AND x.action LIKE 'artifact.%' AND x.action=operation AND x.changes->'result'->>'revision'=NEW.revision::text
    AND x.offering_id IS NOT DISTINCT FROM NEW.offering_id
 ) THEN RAISE EXCEPTION 'Artifact transitions require an audit receipt' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;

CREATE FUNCTION computorium_response_artifacts() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE source foundation_artifact%ROWTYPE; stored foundation_artifact%ROWTYPE;
BEGIN
 IF NEW.source_artifact_id IS NOT NULL THEN
  SELECT * INTO source FROM foundation_artifact WHERE id=NEW.source_artifact_id FOR SHARE;
  IF NOT FOUND OR source.state<>'ready' OR source.purpose<>'source'
   OR source.attempt_id IS DISTINCT FROM NEW.attempt_id OR source.task_part_id IS DISTINCT FROM NEW.task_part_id
  THEN RAISE EXCEPTION 'Response must reference a ready scoped source' USING ERRCODE='23514'; END IF;
 END IF;
 IF NEW.artifact_id IS NOT NULL THEN
  SELECT * INTO stored FROM foundation_artifact WHERE id=NEW.artifact_id FOR SHARE;
  IF NOT FOUND OR stored.state<>'ready'
   OR stored.attempt_id IS DISTINCT FROM NEW.attempt_id OR stored.task_part_id IS DISTINCT FROM NEW.task_part_id
   OR (NEW.kind='file_artifact' AND stored.purpose<>'file_response')
   OR (NEW.kind='plot_artifact' AND (stored.purpose<>'plot' OR stored.bound_source_id IS DISTINCT FROM source.id
       OR stored.source_sha256 IS DISTINCT FROM source.sha256))
  THEN RAISE EXCEPTION 'Response must reference a ready scoped file or matching plot' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_submitted_artifacts() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.state='submitted' AND NEW.digest_version=2 AND EXISTS (
  SELECT 1 FROM foundation_attemptresponse r
  JOIN foundation_artifact a ON a.id=r.artifact_id OR a.id=r.source_artifact_id
  WHERE r.attempt_id=NEW.id AND a.state<>'retained'
 ) THEN RAISE EXCEPTION 'Submitted artifacts must be retained in the same transaction' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;

CREATE TRIGGER artifact_create BEFORE INSERT ON foundation_artifact FOR EACH ROW EXECUTE FUNCTION computorium_artifact_create();
CREATE TRIGGER artifact_transition BEFORE UPDATE ON foundation_artifact FOR EACH ROW EXECUTE FUNCTION computorium_artifact_transition();
CREATE TRIGGER artifact_preserve BEFORE DELETE ON foundation_artifact FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();
CREATE CONSTRAINT TRIGGER artifact_audit AFTER INSERT OR UPDATE ON foundation_artifact
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_artifact_audit();
CREATE TRIGGER wp07_response_artifacts BEFORE INSERT OR UPDATE ON foundation_attemptresponse
 FOR EACH ROW EXECUTE FUNCTION computorium_response_artifacts();
CREATE CONSTRAINT TRIGGER wp07_submitted_artifacts AFTER UPDATE ON foundation_assessmentattempt
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_submitted_artifacts();
""" + "\n" + NEW_START + "\n" + NEW_CHANGE

REVERSE = OLD_START + "\n" + OLD_CHANGE + r"""
DROP TRIGGER wp07_submitted_artifacts ON foundation_assessmentattempt;
DROP TRIGGER wp07_response_artifacts ON foundation_attemptresponse;
DROP TRIGGER artifact_audit ON foundation_artifact;
DROP TRIGGER artifact_preserve ON foundation_artifact;
DROP TRIGGER artifact_transition ON foundation_artifact;
DROP TRIGGER artifact_create ON foundation_artifact;
DROP FUNCTION computorium_submitted_artifacts();
DROP FUNCTION computorium_response_artifacts();
DROP FUNCTION computorium_artifact_audit();
DROP FUNCTION computorium_artifact_transition();
DROP FUNCTION computorium_artifact_create();
DROP FUNCTION computorium_artifact_supported(text,jsonb,jsonb);
DROP INDEX artifact_audit_revision_idx;
ALTER TABLE foundation_attemptresponse DROP CONSTRAINT response_artifact_offering_fk;
ALTER TABLE foundation_attemptresponse DROP CONSTRAINT response_source_offering_fk;
ALTER TABLE foundation_artifact DROP CONSTRAINT artifact_enrollment_offering_fk;
ALTER TABLE foundation_artifact DROP CONSTRAINT artifact_attempt_offering_fk;
"""


class Migration(migrations.Migration):
    dependencies = [("foundation", "0014_private_artifacts")]
    operations = [migrations.RunSQL(FORWARD, REVERSE)]
