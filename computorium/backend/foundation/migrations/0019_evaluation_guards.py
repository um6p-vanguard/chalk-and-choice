"""Protect native evaluation provenance, academic scopes and review history."""
from django.db import migrations

FORWARD = r"""
ALTER TABLE foundation_evaluation ADD CONSTRAINT evaluation_attempt_scope
 FOREIGN KEY (attempt_id,offering_id) REFERENCES foundation_assessmentattempt(id,offering_id) ON DELETE RESTRICT;
ALTER TABLE foundation_evaluationpart ADD CONSTRAINT evaluationpart_evaluation_scope
 FOREIGN KEY (evaluation_id,offering_id) REFERENCES foundation_evaluation(id,offering_id) ON DELETE RESTRICT;
ALTER TABLE foundation_reviewdecision ADD CONSTRAINT reviewdecision_part_scope
 FOREIGN KEY (part_id,offering_id) REFERENCES foundation_evaluationpart(id,offering_id) ON DELETE RESTRICT;

CREATE FUNCTION computorium_can_review(actor bigint, item uuid, marking boolean) RETURNS boolean
LANGUAGE sql STABLE AS $$
 SELECT EXISTS (
  SELECT 1 FROM foundation_assessmentattempt a
  JOIN foundation_enrollment e ON e.id=a.enrollment_id
  JOIN foundation_courseoffering o ON o.id=a.offering_id
  JOIN foundation_principal p ON p.auth_user_id=actor AND p.local_active
  JOIN foundation_servicemembership sm ON sm.principal_id=actor AND sm.role='educator' AND sm.status='active'
  WHERE a.id=item AND a.state='submitted' AND e.principal_id<>actor
   AND (
    EXISTS (
     SELECT 1 FROM foundation_courseadministration c WHERE c.course_id=o.course_id AND c.principal_id=actor
     AND c.revoked_at IS NULL AND c.valid_from<=statement_timestamp()
     AND (c.valid_until IS NULL OR c.valid_until>statement_timestamp())
    ) OR EXISTS (
     SELECT 1 FROM foundation_teachingassignment t WHERE t.offering_id=o.id AND t.principal_id=actor
     AND t.role IN ('instructor','grader') AND (t.section_id IS NULL OR t.section_id=a.section_id)
     AND t.revoked_at IS NULL AND t.valid_from<=statement_timestamp()
     AND (t.valid_until IS NULL OR t.valid_until>statement_timestamp())
    ) OR (NOT marking AND EXISTS (
     SELECT 1 FROM foundation_mentorassignment m JOIN foundation_studygroup g ON g.id=m.group_id
     JOIN foundation_groupmembership gm ON gm.group_id=g.id AND gm.enrollment_id=a.enrollment_id
     WHERE m.offering_id=o.id AND g.offering_id=o.id AND gm.offering_id=o.id
     AND m.principal_id=actor AND m.can_review AND g.status='active' AND e.status='active'
     AND (g.section_id IS NULL OR g.section_id=a.section_id)
     AND m.revoked_at IS NULL AND m.valid_from<=statement_timestamp()
     AND (m.valid_until IS NULL OR m.valid_until>statement_timestamp())
     AND gm.revoked_at IS NULL AND gm.valid_from<=a.started_at
     AND (gm.valid_until IS NULL OR gm.valid_until>statement_timestamp())
    ))
   )
 )
$$;

CREATE FUNCTION computorium_evaluation_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE a foundation_assessmentattempt%ROWTYPE; prior foundation_evaluation%ROWTYPE;
BEGIN
 IF TG_OP='INSERT' THEN
  SELECT * INTO a FROM foundation_assessmentattempt WHERE id=NEW.attempt_id FOR NO KEY UPDATE;
  SELECT * INTO prior FROM foundation_evaluation WHERE attempt_id=NEW.attempt_id ORDER BY generation DESC LIMIT 1;
  IF NOT FOUND AND NEW.generation<>1 THEN
   RAISE EXCEPTION 'An initial evaluation must be generation one' USING ERRCODE='23514';
  END IF;
  IF a.state IS DISTINCT FROM 'submitted' OR a.offering_id IS DISTINCT FROM NEW.offering_id
    OR a.response_digest IS DISTINCT FROM NEW.response_digest OR NEW.rule_version<>'native.v1'
    OR NEW.state<>'queued' OR NEW.revision<>1 OR NEW.supersedes_id IS DISTINCT FROM prior.id
    OR NEW.generation<>COALESCE(prior.generation,0)+1
    OR (prior.id IS NOT NULL AND (prior.state NOT IN ('complete','needs_review')
                               OR NOT computorium_can_review(NEW.initiator_id,a.id,true)))
  THEN RAISE EXCEPTION 'Evaluation requires a frozen submission and lawful generation' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;

 IF OLD.state NOT IN ('queued','operational_failure') OR NEW.revision<>OLD.revision+1
  OR (to_jsonb(NEW)-ARRAY['state','revision','lease_until','finished_at','failure_code','updated_at'])
     IS DISTINCT FROM
     (to_jsonb(OLD)-ARRAY['state','revision','lease_until','finished_at','failure_code','updated_at'])
 THEN RAISE EXCEPTION 'Evaluation provenance and completed results are immutable' USING ERRCODE='23514'; END IF;

 IF NEW.state IN ('complete','needs_review') THEN
  SELECT * INTO a FROM foundation_assessmentattempt WHERE id=NEW.attempt_id;
  IF NEW.finished_at>clock_timestamp() OR NEW.finished_at<NEW.created_at
   OR (SELECT count(*) FROM foundation_evaluationpart WHERE evaluation_id=NEW.id)
      <> (SELECT count(*) FROM foundation_taskpart WHERE assessment_version_id=a.assessment_version_id)
   OR (NEW.state='needs_review') IS DISTINCT FROM EXISTS (
     SELECT 1 FROM foundation_evaluationpart WHERE evaluation_id=NEW.id AND score IS NULL
   )
  THEN RAISE EXCEPTION 'Completion requires one result for every pinned task part' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_evaluation_part_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE ev foundation_evaluation%ROWTYPE; a foundation_assessmentattempt%ROWTYPE;
 t foundation_taskpart%ROWTYPE; expected uuid; criterion jsonb; result jsonb;
 points numeric; total numeric:=0; incomplete boolean:=false;
BEGIN
 SELECT * INTO ev FROM foundation_evaluation WHERE id=NEW.evaluation_id FOR NO KEY UPDATE;
 SELECT * INTO a FROM foundation_assessmentattempt WHERE id=ev.attempt_id;
 SELECT * INTO t FROM foundation_taskpart WHERE id=NEW.task_part_id;
 SELECT id INTO expected FROM foundation_attemptresponse WHERE attempt_id=a.id AND task_part_id=t.id;
 IF ev.state IS NULL OR ev.state NOT IN ('queued','operational_failure')
  OR ev.offering_id IS DISTINCT FROM NEW.offering_id OR t.assessment_version_id IS DISTINCT FROM a.assessment_version_id
  OR NEW.response_id IS DISTINCT FROM expected OR NEW.max_score IS DISTINCT FROM t.max_score
  OR (expected IS NULL) IS DISTINCT FROM (NEW.outcome='unanswered') OR NEW.revision<>1
  OR jsonb_typeof(NEW.criterion_results) IS DISTINCT FROM 'object'
 THEN RAISE EXCEPTION 'Evaluation part needs the exact published part and submitted response' USING ERRCODE='23514'; END IF;

 IF (SELECT count(*) FROM jsonb_object_keys(NEW.criterion_results))<>jsonb_array_length(t.rubric->'criteria') THEN
  RAISE EXCEPTION 'Evaluation criteria must match the frozen rubric' USING ERRCODE='23514';
 END IF;
 FOR criterion IN SELECT value FROM jsonb_array_elements(t.rubric->'criteria') LOOP
  result:=NEW.criterion_results->(criterion->>'key');
  IF jsonb_typeof(result) IS DISTINCT FROM 'object' OR NOT (result ?& ARRAY['outcome','score'])
   OR (result-'outcome'-'score')<>'{}'::jsonb OR result->>'outcome' IS DISTINCT FROM NEW.outcome
  THEN RAISE EXCEPTION 'Invalid frozen criterion result' USING ERRCODE='23514'; END IF;
  IF result->'score'='null'::jsonb THEN incomplete:=true;
  ELSE
   IF jsonb_typeof(result->'score')<>'string' OR result->>'score' !~ '^[0-9]{1,7}(\.[0-9]{1,4})?$' THEN
    RAISE EXCEPTION 'Invalid finite criterion score' USING ERRCODE='23514';
   END IF;
   points:=(result->>'score')::numeric;
   IF points>(criterion->>'max_points')::numeric THEN
    RAISE EXCEPTION 'Criterion score exceeds its frozen maximum' USING ERRCODE='23514';
   END IF;
   total:=total+points;
  END IF;
 END LOOP;
 IF NEW.score IS DISTINCT FROM (CASE WHEN incomplete THEN NULL ELSE total END) THEN
  RAISE EXCEPTION 'Part score must equal its scored criteria' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_review_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE part foundation_evaluationpart%ROWTYPE; ev foundation_evaluation%ROWTYPE;
 prior uuid; criterion jsonb; maximum numeric; latest integer;
BEGIN
 SELECT v.* INTO ev FROM foundation_evaluation v JOIN foundation_evaluationpart p ON p.evaluation_id=v.id
 WHERE p.id=NEW.part_id AND p.offering_id=NEW.offering_id;
 PERFORM id FROM foundation_assessmentattempt WHERE id=ev.attempt_id FOR NO KEY UPDATE;
 SELECT * INTO part FROM foundation_evaluationpart WHERE id=NEW.part_id AND offering_id=NEW.offering_id FOR NO KEY UPDATE;
 IF part.id IS NULL OR ev.state NOT IN ('complete','needs_review')
  OR EXISTS (SELECT 1 FROM foundation_evaluation WHERE supersedes_id=ev.id)
  OR NEW.reason !~ '\S' OR NOT computorium_can_review(NEW.reviewer_id,ev.attempt_id,false)
 THEN RAISE EXCEPTION 'Review requires current scoped authority and a completed native generation' USING ERRCODE='23514'; END IF;
 IF NEW.criterion_key IS NULL THEN maximum:=part.max_score;
 ELSE
  SELECT value INTO criterion FROM foundation_taskpart t, jsonb_array_elements(t.rubric->'criteria')
   WHERE t.id=part.task_part_id AND value->>'key'=NEW.criterion_key;
  IF criterion IS NULL OR (criterion->>'feedback'='private' AND NOT computorium_can_review(NEW.reviewer_id,ev.attempt_id,true))
  THEN RAISE EXCEPTION 'Review criterion is outside the frozen authorized rubric' USING ERRCODE='23514'; END IF;
  maximum:=(criterion->>'max_points')::numeric;
 END IF;
 SELECT id INTO prior FROM foundation_reviewdecision WHERE part_id=part.id
  AND criterion_key IS NOT DISTINCT FROM NEW.criterion_key ORDER BY revision DESC LIMIT 1;
 SELECT max(revision) INTO latest FROM foundation_reviewdecision WHERE part_id=part.id;
 IF NEW.revision<>COALESCE(latest,1)+1 OR NEW.supersedes_id IS DISTINCT FROM prior
  OR NEW.score>maximum OR (NEW.action='accept' AND NEW.score IS DISTINCT FROM maximum)
  OR (NEW.action='reject' AND NEW.score IS DISTINCT FROM 0::numeric)
 THEN RAISE EXCEPTION 'Review score or supersession does not match its exact scope' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_evaluation_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE action_name text;
BEGIN
 IF TG_OP='INSERT' THEN action_name:='evaluation.requested';
 ELSIF NEW.state IN ('complete','needs_review') THEN action_name:='evaluation.processed';
 ELSE RETURN NULL;
 END IF;
 IF NOT EXISTS (
  SELECT 1 FROM foundation_auditevent a WHERE a.offering_id=NEW.offering_id AND a.target_type='Evaluation'
  AND a.target_id=NEW.id::text AND a.action=action_name
  AND CASE WHEN TG_OP='INSERT' THEN
   a.request_id=NEW.request_id AND a.actor_id IS NOT DISTINCT FROM NEW.initiator_id AND a.machine_actor=NEW.machine_actor
  ELSE a.actor_id IS NULL AND a.machine_actor='native_evaluator' AND a.request_id IS NOT NULL END
 ) THEN RAISE EXCEPTION 'Evaluation changes require a matching audit receipt' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;

CREATE FUNCTION computorium_evaluation_part_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM foundation_evaluation WHERE id=NEW.evaluation_id AND state IN ('complete','needs_review')) THEN
  RAISE EXCEPTION 'Partial evaluation results cannot be committed' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;

CREATE FUNCTION computorium_review_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM foundation_auditevent a WHERE a.offering_id=NEW.offering_id AND a.target_type='ReviewDecision'
    AND a.target_id=NEW.id::text AND a.action='evaluation.review' AND a.actor_id=NEW.reviewer_id
    AND a.request_id=NEW.request_id AND a.reason=NEW.reason
 ) THEN RAISE EXCEPTION 'Review requires a matching audit receipt' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;

CREATE FUNCTION computorium_part_needs_review(item uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT COALESCE(
  (SELECT d.score IS NULL FROM foundation_reviewdecision d WHERE d.part_id=p.id AND d.criterion_key IS NULL
   ORDER BY d.revision DESC LIMIT 1),
  EXISTS (
   SELECT 1 FROM jsonb_each(p.criterion_results) c
   WHERE COALESCE(
    (SELECT d.score IS NULL FROM foundation_reviewdecision d WHERE d.part_id=p.id AND d.criterion_key=c.key
     ORDER BY d.revision DESC LIMIT 1),
    c.value->'score'='null'::jsonb
   )
  )
 ) FROM foundation_evaluationpart p WHERE p.id=item
$$;

CREATE TRIGGER evaluation_guard BEFORE INSERT OR UPDATE ON foundation_evaluation
 FOR EACH ROW EXECUTE FUNCTION computorium_evaluation_guard();
CREATE TRIGGER evaluation_preserve BEFORE DELETE ON foundation_evaluation
 FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();
CREATE CONSTRAINT TRIGGER evaluation_receipt AFTER INSERT OR UPDATE ON foundation_evaluation
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_evaluation_receipt();

CREATE TRIGGER evaluation_part_guard BEFORE INSERT ON foundation_evaluationpart
 FOR EACH ROW EXECUTE FUNCTION computorium_evaluation_part_guard();
CREATE TRIGGER evaluation_part_preserve BEFORE UPDATE OR DELETE ON foundation_evaluationpart
 FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();
CREATE CONSTRAINT TRIGGER evaluation_part_receipt AFTER INSERT ON foundation_evaluationpart
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_evaluation_part_receipt();

CREATE TRIGGER review_guard BEFORE INSERT ON foundation_reviewdecision
 FOR EACH ROW EXECUTE FUNCTION computorium_review_guard();
CREATE TRIGGER review_preserve BEFORE UPDATE OR DELETE ON foundation_reviewdecision
 FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();
CREATE CONSTRAINT TRIGGER review_receipt AFTER INSERT ON foundation_reviewdecision
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_review_receipt();
"""

REVERSE = """
DROP TRIGGER review_receipt ON foundation_reviewdecision;
DROP TRIGGER review_preserve ON foundation_reviewdecision;
DROP TRIGGER review_guard ON foundation_reviewdecision;
DROP TRIGGER evaluation_part_receipt ON foundation_evaluationpart;
DROP TRIGGER evaluation_part_preserve ON foundation_evaluationpart;
DROP TRIGGER evaluation_part_guard ON foundation_evaluationpart;
DROP TRIGGER evaluation_receipt ON foundation_evaluation;
DROP TRIGGER evaluation_preserve ON foundation_evaluation;
DROP TRIGGER evaluation_guard ON foundation_evaluation;
DROP FUNCTION computorium_part_needs_review(uuid);
DROP FUNCTION computorium_review_receipt();
DROP FUNCTION computorium_evaluation_part_receipt();
DROP FUNCTION computorium_evaluation_receipt();
DROP FUNCTION computorium_review_guard();
DROP FUNCTION computorium_evaluation_part_guard();
DROP FUNCTION computorium_evaluation_guard();
DROP FUNCTION computorium_can_review(bigint,uuid,boolean);
ALTER TABLE foundation_reviewdecision DROP CONSTRAINT reviewdecision_part_scope;
ALTER TABLE foundation_evaluationpart DROP CONSTRAINT evaluationpart_evaluation_scope;
ALTER TABLE foundation_evaluation DROP CONSTRAINT evaluation_attempt_scope;
"""


class Migration(migrations.Migration):
    dependencies = [("foundation", "0018_native_evaluation")]
    operations = [migrations.RunSQL(FORWARD, REVERSE)]
