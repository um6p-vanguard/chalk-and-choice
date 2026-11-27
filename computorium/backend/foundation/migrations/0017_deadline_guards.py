"""Keep learner guards and add one audited deadline transition."""
from importlib import import_module

from django.db import migrations

WP07 = import_module("foundation.migrations.0015_artifact_guards")
OLD_CHANGE = WP07.NEW_CHANGE
OLD_RECEIPT = WP07.old_function("computorium_attempt_receipt_guard")

MACHINE_CHANGE = r"""
 IF OLD.state='draft' AND NEW.state='draft' AND NEW.revision=OLD.revision
    AND (to_jsonb(NEW)-ARRAY['deadline_check_after','deadline_issue']) =
        (to_jsonb(OLD)-ARRAY['deadline_check_after','deadline_issue']) THEN
  IF OLD.deadline_at>statement_timestamp() THEN
   RAISE EXCEPTION 'Deadline checks require an expired draft' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.deadline_finalized_at IS NOT NULL THEN
  IF OLD.state<>'draft' OR NEW.state<>'submitted' OR NEW.revision<>OLD.revision+1
     OR NEW.deadline_finalized_at>clock_timestamp()
     OR (to_jsonb(NEW)-ARRAY['updated_at','revision','state','deadline_finalized_at','response_digest',
                             'digest_version','deadline_issue','deadline_check_after'])
        IS DISTINCT FROM
        (to_jsonb(OLD)-ARRAY['updated_at','revision','state','deadline_finalized_at','response_digest',
                             'digest_version','deadline_issue','deadline_check_after'])
     OR NEW.digest_version IS DISTINCT FROM (CASE WHEN EXISTS (
        SELECT 1 FROM foundation_attemptresponse ar WHERE ar.attempt_id=OLD.id
        AND (ar.artifact_id IS NOT NULL OR ar.source_artifact_id IS NOT NULL)
     ) THEN 2 ELSE 1 END)
     OR NOT EXISTS (
        SELECT 1 FROM foundation_assessmentrelease r
        JOIN foundation_releaserecipient rr ON rr.release_id=r.id
        JOIN foundation_enrollment e ON e.id=rr.enrollment_id
        JOIN foundation_enrollmentperiod ep ON ep.enrollment_id=e.id
        JOIN foundation_principal p ON p.auth_user_id=e.principal_id
        JOIN foundation_servicemembership m ON m.principal_id=p.auth_user_id
        WHERE r.id=OLD.release_id AND rr.id=OLD.recipient_id AND e.id=OLD.enrollment_id
          AND r.offering_id=OLD.offering_id AND rr.offering_id=OLD.offering_id
          AND e.offering_id=OLD.offering_id AND ep.offering_id=OLD.offering_id
          AND r.status IN ('scheduled','open','closed') AND rr.revoked_at IS NULL
          AND e.status='active' AND ep.status='active' AND p.local_active AND m.status='active'
          AND ep.valid_from<=NEW.deadline_finalized_at
          AND (ep.valid_until IS NULL OR ep.valid_until>NEW.deadline_finalized_at)
     )
  THEN RAISE EXCEPTION 'Deadline finalization requires an eligible captured draft' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
"""

MACHINE_RECEIPT = r"""
 IF TG_OP='UPDATE' THEN
  IF NEW.revision=OLD.revision THEN RETURN NULL; END IF;
  IF NEW.deadline_finalized_at IS NOT NULL THEN
   IF NOT EXISTS (
    SELECT 1 FROM foundation_auditevent x WHERE x.offering_id=NEW.offering_id
     AND x.target_id=NEW.id::text AND x.target_type='AssessmentAttempt'
     AND x.action='attempt.deadline_finalize' AND x.machine_actor='holon_worker'
     AND x.request_id IS NOT NULL AND x.changes->'result'->>'revision'=NEW.revision::text
     AND x.changes->'result'->>'response_digest'=NEW.response_digest
     AND (x.changes->'result'->>'deadline_finalized_at')::timestamptz=NEW.deadline_finalized_at
   ) THEN RAISE EXCEPTION 'Deadline finalization requires a machine audit receipt' USING ERRCODE='23514'; END IF;
   RETURN NULL;
  END IF;
 END IF;
"""

FORWARD = (
    "CREATE UNIQUE INDEX attempt_deadline_audit_unique ON foundation_auditevent (offering_id,target_id) "
    "WHERE target_type='AssessmentAttempt' AND action='attempt.deadline_finalize';\n"
    + OLD_CHANGE.replace("BEGIN\n", "BEGIN\n" + MACHINE_CHANGE, 1)
    + "\n"
    + OLD_RECEIPT.replace("BEGIN\n", "BEGIN\n" + MACHINE_RECEIPT, 1)
)
REVERSE = OLD_CHANGE + "\n" + OLD_RECEIPT + "\nDROP INDEX attempt_deadline_audit_unique;"


class Migration(migrations.Migration):
    dependencies = [("foundation", "0016_deadline_finalization")]
    operations = [migrations.RunSQL(FORWARD, REVERSE)]
