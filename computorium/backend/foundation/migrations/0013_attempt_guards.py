"""Database guards for pinned ownership, draft-only writes and submission receipts."""
from django.db import migrations

SCOPES = (
    ("assessmentattempt", "release", "assessmentrelease"),
    ("assessmentattempt", "recipient", "releaserecipient"),
    ("assessmentattempt", "enrollment", "enrollment"),
    ("assessmentattempt", "section", "section"),
    ("attemptresponse", "attempt", "assessmentattempt"),
)

FORWARD = "\n".join(
    f"ALTER TABLE foundation_{table} ADD CONSTRAINT wp06_{field}_offering "
    f"FOREIGN KEY({field}_id,offering_id) REFERENCES foundation_{parent}(id,offering_id) ON DELETE RESTRICT;"
    for table, field, parent in SCOPES
)
FORWARD += r"""
CREATE INDEX attempt_audit_revision_idx ON foundation_auditevent
 (offering_id,target_id,((changes->'result'->>'revision')))
 WHERE target_type='AssessmentAttempt' AND action IN ('attempt.start','attempt.save','attempt.submit');

CREATE FUNCTION computorium_attempt_audit(offering uuid, attempt uuid, version integer) RETURNS text LANGUAGE sql STABLE AS $$
 SELECT action FROM foundation_auditevent
 WHERE offering_id=offering AND target_id=attempt::text AND target_type='AssessmentAttempt'
   AND action IN ('attempt.start','attempt.save','attempt.submit')
   AND changes->'result'->>'revision'=version::text LIMIT 1
$$;

CREATE FUNCTION computorium_attempt_start_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r foundation_assessmentrelease%ROWTYPE; rr foundation_releaserecipient%ROWTYPE;
 cv foundation_coursecontentversion%ROWTYPE; rv foundation_releaserevision%ROWTYPE;
 ac foundation_accommodation%ROWTYPE; last_attempt foundation_assessmentattempt%ROWTYPE;
 duration integer; allowed integer; absolute_close timestamptz; p jsonb;
BEGIN
 SELECT * INTO r FROM foundation_assessmentrelease WHERE id=NEW.release_id FOR UPDATE;
 SELECT * INTO rr FROM foundation_releaserecipient WHERE id=NEW.recipient_id FOR UPDATE;
 SELECT c.* INTO cv FROM foundation_offeringcontentbinding b JOIN foundation_coursecontentversion c
  ON c.id=b.content_version_id WHERE b.id=r.content_binding_id;
 SELECT * INTO rv FROM foundation_releaserevision WHERE release_id=r.id AND number=r.revision;
 SELECT * INTO ac FROM foundation_accommodation WHERE recipient_id=rr.id AND effective_at<=NEW.started_at
  ORDER BY effective_at DESC,created_at DESC,id DESC LIMIT 1;
 SELECT * INTO last_attempt FROM foundation_assessmentattempt WHERE recipient_id=rr.id ORDER BY number DESC LIMIT 1;
 duration := r.duration_seconds + COALESCE(ac.extra_seconds,0);
 allowed := r.attempt_limit + COALESCE(ac.extra_attempts,0);
 absolute_close := r.closes_at + make_interval(secs=>COALESCE(ac.deadline_extension_seconds,0));
 p := NEW.policy_snapshot;

 IF NEW.state<>'draft' OR NEW.revision<>1 OR r.status NOT IN ('scheduled','open')
   OR rr.revoked_at IS NOT NULL OR NEW.release_id IS DISTINCT FROM rr.release_id
   OR NEW.enrollment_id IS DISTINCT FROM rr.enrollment_id
   OR NEW.content_version_id IS DISTINCT FROM cv.id OR NEW.manifest_version IS DISTINCT FROM cv.manifest_version
   OR NEW.assessment_version_id IS DISTINCT FROM r.assessment_version_id
   OR NEW.release_revision_id IS DISTINCT FROM rv.id OR NEW.accommodation_id IS DISTINCT FROM ac.id
   OR NEW.started_at<r.opens_at OR NEW.started_at>=absolute_close OR NEW.started_at>clock_timestamp()
   OR NEW.number<>COALESCE(last_attempt.number,0)+1 OR NEW.number>allowed
   OR (last_attempt.id IS NOT NULL AND
        NEW.started_at<COALESCE(last_attempt.submitted_at,last_attempt.deadline_at)+make_interval(secs=>r.cooldown_seconds))
   OR NEW.deadline_at IS DISTINCT FROM LEAST(absolute_close,NEW.started_at + make_interval(secs=>duration))
   OR (p-'opens_at'-'visible_from'-'effective_closes_at'-'feedback_at') IS DISTINCT FROM jsonb_build_object(
     'schema_version',1,'release_status',r.status,'effective_duration_seconds',duration,'attempt_limit',allowed,
     'cooldown_seconds',r.cooldown_seconds,'grade_policy',r.grade_policy)
   OR NOT (p ?& ARRAY['opens_at','visible_from','effective_closes_at','feedback_at'])
   OR (p->>'opens_at')::timestamptz IS DISTINCT FROM r.opens_at
   OR (p->>'visible_from')::timestamptz IS DISTINCT FROM r.visible_from
   OR (p->>'effective_closes_at')::timestamptz IS DISTINCT FROM absolute_close
   OR (p->>'feedback_at')::timestamptz IS DISTINCT FROM r.feedback_at
 THEN RAISE EXCEPTION 'Attempt must start with a coherent current release policy' USING ERRCODE='23514'; END IF;

 IF NOT EXISTS (
   SELECT 1 FROM foundation_enrollment e JOIN foundation_enrollmentperiod ep ON ep.enrollment_id=e.id
   JOIN foundation_principal u ON u.auth_user_id=e.principal_id
   JOIN foundation_servicemembership m ON m.principal_id=u.auth_user_id
   WHERE e.id=NEW.enrollment_id AND e.offering_id=NEW.offering_id AND e.status='active'
   AND u.local_active AND m.status='active' AND ep.status='active'
   AND ep.valid_from<=NEW.started_at AND (ep.valid_until IS NULL OR ep.valid_until>NEW.started_at)
   AND ep.section_id IS NOT DISTINCT FROM NEW.section_id
 ) OR EXISTS (
   SELECT 1 FROM foundation_taskpart t JOIN foundation_questionversion q ON q.id=t.question_version_id
   WHERE t.assessment_version_id=NEW.assessment_version_id
    AND q.kind NOT IN ('numeric','mcq','multi_select','short_answer','structured')
 ) THEN RAISE EXCEPTION 'Attempt requires eligible enrollment and supported parts' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_attempt_writable(a foundation_assessmentattempt) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT a.state='draft' AND statement_timestamp()<a.deadline_at AND EXISTS (
  SELECT 1 FROM foundation_assessmentrelease r JOIN foundation_releaserecipient rr ON rr.release_id=r.id
  WHERE r.id=a.release_id AND rr.id=a.recipient_id AND rr.revoked_at IS NULL AND r.status IN ('scheduled','open','closed')
 )
$$;

CREATE FUNCTION computorium_attempt_change_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT computorium_attempt_writable(OLD) OR NEW.revision<>OLD.revision+1
  OR (to_jsonb(NEW)-ARRAY['updated_at','revision','state','submitted_at','response_digest','submit_request_id'])
    IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['updated_at','revision','state','submitted_at','response_digest','submit_request_id'])
 THEN RAISE EXCEPTION 'Attempt history or captured policy is immutable' USING ERRCODE='23514'; END IF;

 IF NEW.state='submitted' AND (
  NEW.submitted_at>clock_timestamp() OR EXISTS (
    SELECT 1 FROM foundation_taskpart p WHERE p.assessment_version_id=OLD.assessment_version_id AND p.required
      AND NOT EXISTS (
        SELECT 1 FROM foundation_attemptresponse a WHERE a.attempt_id=OLD.id AND a.task_part_id=p.id
         AND (a.kind<>'short_answer' OR a.text_value ~ '\S')
      )
  )
 ) THEN RAISE EXCEPTION 'Submitted attempt needs its required responses and server timestamp' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_attempt_receipt_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE expected text;
BEGIN
 IF TG_OP='INSERT' THEN expected := 'attempt.start';
 ELSIF NEW.state='submitted' THEN expected := 'attempt.submit';
 ELSE expected := 'attempt.save';
 END IF;
 IF computorium_attempt_audit(NEW.offering_id,NEW.id,NEW.revision) IS DISTINCT FROM expected THEN
  RAISE EXCEPTION 'An attempt change requires a matching audit receipt' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;

CREATE FUNCTION computorium_attempt_response_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE a foundation_assessmentattempt%ROWTYPE; q foundation_questionversion%ROWTYPE; key uuid;
BEGIN
 IF TG_OP='DELETE' THEN key:=OLD.attempt_id; ELSE key:=NEW.attempt_id; END IF;
 SELECT * INTO a FROM foundation_assessmentattempt WHERE id=key FOR UPDATE;
 IF NOT FOUND OR NOT computorium_attempt_writable(a) OR a.revision<=1 OR
  computorium_attempt_audit(a.offering_id,a.id,a.revision) IS NOT NULL THEN
  RAISE EXCEPTION 'Responses require a new writable draft revision' USING ERRCODE='23514';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;

 SELECT v.* INTO q FROM foundation_taskpart p JOIN foundation_questionversion v ON v.id=p.question_version_id
  WHERE p.id=NEW.task_part_id AND p.assessment_version_id=a.assessment_version_id;
 IF NOT FOUND OR NEW.kind IS DISTINCT FROM q.kind OR NEW.revision<>a.revision OR
  (TG_OP='UPDATE' AND NEW.revision<=OLD.revision) OR
  (NEW.kind='short_answer' AND char_length(NEW.text_value)>(q.response_schema->>'max_length')::integer) OR
  (NEW.kind='numeric' AND (NEW.numeric_value !~ '^-?(0|[1-9][0-9]{0,6})(\.[0-9]{1,12})?$'
    OR abs(NEW.numeric_value::numeric)>1000000)) OR
  (NEW.kind IN ('mcq','multi_select') AND jsonb_typeof(NEW.structured_value) IS DISTINCT FROM 'array') OR
  (NEW.kind='structured' AND NEW.structured_value='null'::jsonb)
 THEN RAISE EXCEPTION 'Response does not match the pinned assessment part and revision' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;

CREATE TRIGGER attempt_start_guard BEFORE INSERT ON foundation_assessmentattempt
 FOR EACH ROW EXECUTE FUNCTION computorium_attempt_start_guard();
CREATE TRIGGER attempt_change_guard BEFORE UPDATE ON foundation_assessmentattempt
 FOR EACH ROW EXECUTE FUNCTION computorium_attempt_change_guard();
CREATE TRIGGER attempt_preserve BEFORE DELETE ON foundation_assessmentattempt
 FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();
CREATE CONSTRAINT TRIGGER attempt_receipt_guard AFTER INSERT OR UPDATE ON foundation_assessmentattempt
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_attempt_receipt_guard();
CREATE TRIGGER attempt_response_identity BEFORE UPDATE ON foundation_attemptresponse
 FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id','created_at','offering_id','attempt_id','task_part_id','kind');
CREATE TRIGGER attempt_response_guard BEFORE INSERT OR UPDATE OR DELETE ON foundation_attemptresponse
 FOR EACH ROW EXECUTE FUNCTION computorium_attempt_response_guard();
"""
REVERSE = r"""
DROP TRIGGER attempt_response_guard ON foundation_attemptresponse;
DROP TRIGGER attempt_response_identity ON foundation_attemptresponse;
DROP TRIGGER attempt_receipt_guard ON foundation_assessmentattempt;
DROP TRIGGER attempt_preserve ON foundation_assessmentattempt;
DROP TRIGGER attempt_change_guard ON foundation_assessmentattempt;
DROP TRIGGER attempt_start_guard ON foundation_assessmentattempt;
DROP FUNCTION computorium_attempt_response_guard();
DROP FUNCTION computorium_attempt_receipt_guard();
DROP FUNCTION computorium_attempt_change_guard();
DROP FUNCTION computorium_attempt_writable(foundation_assessmentattempt);
DROP FUNCTION computorium_attempt_start_guard();
DROP FUNCTION computorium_attempt_audit(uuid,uuid,integer);
DROP INDEX attempt_audit_revision_idx;
""" + "\n".join(
    f"ALTER TABLE foundation_{table} DROP CONSTRAINT wp06_{field}_offering;" for table, field, _ in SCOPES
)


class Migration(migrations.Migration):
    dependencies = [("foundation", "0012_assessment_attempts")]
    operations = [migrations.RunSQL(FORWARD, REVERSE)]
