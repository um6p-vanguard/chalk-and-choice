"""Reviewed PostgreSQL scope, population eligibility and lifecycle guards."""
from django.db import migrations


def sql_text():
    statements = []
    pairs = [
        ("studygroup", "section", "section", "id"),
        ("groupmembership", "group", "studygroup", "id"),
        ("groupmembership", "enrollment", "enrollment", "id"),
        ("mentorassignment", "group", "studygroup", "id"),
        ("learnersetmember", "learner_set", "learnerset", "id"),
        ("learnersetmember", "enrollment", "enrollment", "id"),
    ]
    for table, field, parent, _ in pairs:
        statements.append(f"ALTER TABLE foundation_{table} ADD CONSTRAINT {table}_{field}_scope FOREIGN KEY ({field}_id,offering_id) REFERENCES foundation_{parent}(id,offering_id) ON DELETE RESTRICT;")
    identity = {
        "studygroup": "'id','offering_id','section_id'",
        "groupmembership": "'id','offering_id','group_id','enrollment_id'",
        "mentorassignment": "'id','offering_id','group_id','principal_id','can_review'",
        "cohortmembership": "'id','cohort_id','principal_id'",
        "learnerset": "'id','offering_id','source_cohort_id'",
        "learnersetmember": "'id','offering_id','learner_set_id','enrollment_id'",
    }
    for table, fields in identity.items():
        statements.append(f"CREATE TRIGGER {table}_identity BEFORE UPDATE ON foundation_{table} FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity({fields});")
    for table in ("studygroup", "groupmembership", "mentorassignment", "cohort", "cohortmembership", "learnerset", "learnersetmember"):
        statements.append(f"CREATE TRIGGER {table}_preserve BEFORE DELETE ON foundation_{table} FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();")
    for table in ("groupmembership", "mentorassignment"):
        statements.append(f"CREATE TRIGGER {table}_history BEFORE UPDATE ON foundation_{table} FOR EACH ROW EXECUTE FUNCTION computorium_grant_history();")
    return '\n'.join(statements)


FORWARD = sql_text() + r"""
ALTER TABLE foundation_teachingassignment ADD CONSTRAINT teaching_no_overlap EXCLUDE USING gist
 (principal_id WITH =, offering_id WITH =, role WITH =, (COALESCE(section_id,'00000000-0000-0000-0000-000000000000'::uuid)) WITH =,
 tstzrange(valid_from,valid_until,'[)') WITH &&) WHERE (revoked_at IS NULL);
CREATE TRIGGER cohort_history BEFORE UPDATE ON foundation_cohortmembership
 FOR EACH ROW EXECUTE FUNCTION computorium_period_history();

CREATE FUNCTION computorium_population_eligible() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='foundation_groupmembership' THEN
  IF NEW.revoked_at IS NULL AND (NEW.valid_until IS NULL OR NEW.valid_until>clock_timestamp()) AND NOT EXISTS (
   SELECT 1 FROM foundation_studygroup g JOIN foundation_enrollment e ON e.id=NEW.enrollment_id
   JOIN foundation_enrollmentperiod p ON p.enrollment_id=e.id
   JOIN foundation_principal u ON u.auth_user_id=e.principal_id
   JOIN foundation_servicemembership m ON m.principal_id=u.auth_user_id
   WHERE g.id=NEW.group_id AND g.status='active' AND e.status='active' AND p.status='active'
    AND p.valid_from<=clock_timestamp() AND (p.valid_until IS NULL OR p.valid_until>clock_timestamp())
    AND (g.section_id IS NULL OR g.section_id=p.section_id) AND u.local_active AND m.status='active') THEN
   RAISE EXCEPTION 'Group membership requires eligible current enrollment' USING ERRCODE='23514';
  END IF;
 ELSIF TG_TABLE_NAME='foundation_learnersetmember' THEN
  IF NOT EXISTS(SELECT 1 FROM foundation_learnerset s JOIN foundation_enrollment e ON e.id=NEW.enrollment_id
    WHERE s.id=NEW.learner_set_id AND s.frozen_at IS NULL AND e.status='active') THEN
   RAISE EXCEPTION 'Population selection requires active enrollment and editable set' USING ERRCODE='23514';
  END IF;
 ELSE
  IF NEW.revoked_at IS NULL AND NOT EXISTS(SELECT 1 FROM foundation_principal p JOIN foundation_servicemembership m ON m.principal_id=p.auth_user_id
    WHERE p.auth_user_id=NEW.principal_id AND p.local_active AND m.status='active' AND m.role IN ('educator','service_admin')) THEN
   RAISE EXCEPTION 'Staff grants require an eligible provisioned educator' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER group_eligibility BEFORE INSERT OR UPDATE ON foundation_groupmembership FOR EACH ROW EXECUTE FUNCTION computorium_population_eligible();
CREATE TRIGGER set_eligibility BEFORE INSERT ON foundation_learnersetmember FOR EACH ROW EXECUTE FUNCTION computorium_population_eligible();
CREATE TRIGGER mentor_eligibility BEFORE INSERT OR UPDATE ON foundation_mentorassignment FOR EACH ROW EXECUTE FUNCTION computorium_population_eligible();
CREATE TRIGGER teaching_eligibility BEFORE INSERT ON foundation_teachingassignment FOR EACH ROW EXECUTE FUNCTION computorium_population_eligible();
CREATE TRIGGER administration_eligibility BEFORE INSERT ON foundation_courseadministration FOR EACH ROW EXECUTE FUNCTION computorium_population_eligible();

CREATE FUNCTION computorium_group_coherence() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE key uuid;
BEGIN
 IF TG_TABLE_NAME='foundation_enrollment' THEN key := NEW.id; ELSE key := NEW.enrollment_id; END IF;
 IF EXISTS(SELECT 1 FROM foundation_groupmembership gm JOIN foundation_studygroup g ON g.id=gm.group_id
  JOIN foundation_enrollment e ON e.id=gm.enrollment_id
  WHERE e.id=key AND gm.revoked_at IS NULL AND (gm.valid_until IS NULL OR gm.valid_until>clock_timestamp())
   AND (e.status<>'active' OR NOT EXISTS(SELECT 1 FROM foundation_enrollmentperiod p WHERE p.enrollment_id=key AND p.status='active'
    AND p.valid_from<=clock_timestamp() AND (p.valid_until IS NULL OR p.valid_until>clock_timestamp())
    AND (g.section_id IS NULL OR p.section_id=g.section_id)))) THEN
  RAISE EXCEPTION 'Enrollment transition must close incompatible groups' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER enrollment_group_coherent AFTER UPDATE ON foundation_enrollment DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_group_coherence();
CREATE CONSTRAINT TRIGGER period_group_coherent AFTER INSERT OR UPDATE ON foundation_enrollmentperiod DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_group_coherence();

CREATE FUNCTION computorium_staff_loss() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE t timestamptz := clock_timestamp(); r record;
BEGIN
 IF NEW.status='disabled' OR NEW.role NOT IN ('educator','service_admin') THEN
  FOR r IN
   WITH ended AS (UPDATE foundation_teachingassignment SET revoked_at=t, valid_until=CASE WHEN valid_until IS NULL AND valid_from<t THEN t ELSE valid_until END,
     revision=revision+1,updated_at=t WHERE principal_id=NEW.principal_id AND revoked_at IS NULL AND (valid_until IS NULL OR valid_until>t) RETURNING id,offering_id)
   SELECT * FROM ended
  LOOP
   INSERT INTO foundation_auditevent(id,created_at,operator,machine_actor,action,target_type,target_id,reason,changes,offering_id)
    VALUES(gen_random_uuid(),t,'','membership-lifecycle','staff.eligibility_lost','TeachingAssignment',r.id::text,'Staff eligibility removed','{}',r.offering_id);
  END LOOP;
  FOR r IN
   WITH ended AS (UPDATE foundation_mentorassignment SET revoked_at=t, valid_until=CASE WHEN valid_until IS NULL AND valid_from<t THEN t ELSE valid_until END,
     revision=revision+1,updated_at=t WHERE principal_id=NEW.principal_id AND revoked_at IS NULL AND (valid_until IS NULL OR valid_until>t) RETURNING id,offering_id)
   SELECT * FROM ended
  LOOP
   INSERT INTO foundation_auditevent(id,created_at,operator,machine_actor,action,target_type,target_id,reason,changes,offering_id)
    VALUES(gen_random_uuid(),t,'','membership-lifecycle','staff.eligibility_lost','MentorAssignment',r.id::text,'Staff eligibility removed','{}',r.offering_id);
  END LOOP;
  FOR r IN
   WITH ended AS (UPDATE foundation_courseadministration SET revoked_at=t, valid_until=CASE WHEN valid_until IS NULL AND valid_from<t THEN t ELSE valid_until END,
     revision=revision+1,updated_at=t WHERE principal_id=NEW.principal_id AND revoked_at IS NULL AND (valid_until IS NULL OR valid_until>t) RETURNING id,course_id)
   SELECT * FROM ended
  LOOP
   INSERT INTO foundation_auditevent(id,created_at,operator,machine_actor,action,target_type,target_id,reason,changes,course_id)
    VALUES(gen_random_uuid(),t,'','membership-lifecycle','staff.eligibility_lost','CourseAdministration',r.id::text,'Staff eligibility removed','{}',r.course_id);
  END LOOP;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER staff_loss AFTER UPDATE OF role,status ON foundation_servicemembership FOR EACH ROW EXECUTE FUNCTION computorium_staff_loss();
-- Close pre-WP02 ineligible grants too; never delete or resurrect them on upgrade.
UPDATE foundation_servicemembership SET status=status WHERE status='disabled' OR role='participant';
"""

# Explicit inverse DDL retains all academic data. No historical migration edits.
REVERSE = r"""
ALTER TABLE foundation_teachingassignment DROP CONSTRAINT teaching_no_overlap;
DROP TRIGGER staff_loss ON foundation_servicemembership;
DROP FUNCTION computorium_staff_loss();
DROP TRIGGER period_group_coherent ON foundation_enrollmentperiod;
DROP TRIGGER enrollment_group_coherent ON foundation_enrollment;
DROP FUNCTION computorium_group_coherence();
DROP TRIGGER administration_eligibility ON foundation_courseadministration;
DROP TRIGGER teaching_eligibility ON foundation_teachingassignment;
DROP TRIGGER mentor_eligibility ON foundation_mentorassignment;
DROP TRIGGER set_eligibility ON foundation_learnersetmember;
DROP TRIGGER group_eligibility ON foundation_groupmembership;
DROP FUNCTION computorium_population_eligible();
DROP TRIGGER cohort_history ON foundation_cohortmembership;
"""
for table in ("groupmembership", "mentorassignment"):
    REVERSE += f"DROP TRIGGER {table}_history ON foundation_{table};\n"
for table in ("studygroup", "groupmembership", "mentorassignment", "cohort", "cohortmembership", "learnerset", "learnersetmember"):
    REVERSE += f"DROP TRIGGER {table}_preserve ON foundation_{table};\n"
for table in ("studygroup", "groupmembership", "mentorassignment", "cohortmembership", "learnerset", "learnersetmember"):
    REVERSE += f"DROP TRIGGER {table}_identity ON foundation_{table};\n"
for table, field in (("studygroup", "section"), ("groupmembership", "group"), ("groupmembership", "enrollment"), ("mentorassignment", "group"), ("learnersetmember", "learner_set"), ("learnersetmember", "enrollment")):
    REVERSE += f"ALTER TABLE foundation_{table} DROP CONSTRAINT {table}_{field}_scope;\n"


class Migration(migrations.Migration):
    dependencies = [("foundation", "0004_academic_administration")]
    operations = [migrations.RunSQL(FORWARD, REVERSE)]
