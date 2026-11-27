"""PostgreSQL ownership and history rules, including non-ORM writes.

Composite foreign keys intentionally supplement Django's navigational FKs.
Deferred coherence checks allow closing one period and inserting its successor
inside a transaction, while rejecting incomplete history at commit.
"""
from django.db import migrations

FORWARD = r"""
ALTER TABLE foundation_enrollmentperiod ADD CONSTRAINT period_enrollment_same_offering
  FOREIGN KEY (enrollment_id, offering_id) REFERENCES foundation_enrollment(id, offering_id)
  ON DELETE RESTRICT DEFERRABLE INITIALLY IMMEDIATE;
ALTER TABLE foundation_enrollmentperiod ADD CONSTRAINT period_section_same_offering
  FOREIGN KEY (section_id, offering_id) REFERENCES foundation_section(id, offering_id)
  ON DELETE RESTRICT DEFERRABLE INITIALLY IMMEDIATE;
ALTER TABLE foundation_teachingassignment ADD CONSTRAINT teaching_section_same_offering
  FOREIGN KEY (section_id, offering_id) REFERENCES foundation_section(id, offering_id)
  ON DELETE RESTRICT DEFERRABLE INITIALLY IMMEDIATE;

CREATE FUNCTION computorium_immutable_identity() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE k text;
BEGIN
  FOREACH k IN ARRAY TG_ARGV LOOP
    IF to_jsonb(NEW)->k IS DISTINCT FROM to_jsonb(OLD)->k THEN
      RAISE EXCEPTION 'Historical identity cannot be changed' USING ERRCODE='23514';
    END IF;
  END LOOP;
  RETURN NEW;
END $$;
CREATE TRIGGER principal_identity BEFORE UPDATE ON foundation_principal
  FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('auth_user_id');
CREATE TRIGGER membership_identity BEFORE UPDATE ON foundation_servicemembership
  FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id', 'principal_id');
CREATE TRIGGER offering_identity BEFORE UPDATE ON foundation_courseoffering
  FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id', 'course_id');
CREATE TRIGGER section_identity BEFORE UPDATE ON foundation_section
  FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id', 'offering_id');
CREATE TRIGGER enrollment_identity BEFORE UPDATE ON foundation_enrollment
  FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id', 'principal_id', 'offering_id', 'admitted_at');
CREATE TRIGGER teaching_identity BEFORE UPDATE ON foundation_teachingassignment
  FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id', 'principal_id', 'offering_id', 'section_id', 'role');
CREATE TRIGGER administration_identity BEFORE UPDATE ON foundation_courseadministration
  FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id', 'principal_id', 'course_id');

CREATE FUNCTION computorium_period_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'Enrollment history cannot be deleted' USING ERRCODE='23514';
  END IF;
  IF OLD.valid_until IS NOT NULL OR NEW.valid_until IS NULL
     OR (to_jsonb(NEW) - ARRAY['valid_until','updated_at','revision'])
        IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['valid_until','updated_at','revision']) THEN
    RAISE EXCEPTION 'Only closing the current enrollment period is permitted' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER enrollment_history BEFORE UPDATE OR DELETE ON foundation_enrollmentperiod
  FOR EACH ROW EXECUTE FUNCTION computorium_period_history();

CREATE FUNCTION computorium_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Audit history is append-only' USING ERRCODE='23514';
END $$;
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON foundation_auditevent
  FOR EACH ROW EXECUTE FUNCTION computorium_append_only();

CREATE FUNCTION computorium_enrollment_coherence() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE enrollment_key uuid; current_status text; open_count integer; open_status text;
BEGIN
  IF TG_TABLE_NAME='foundation_enrollment' THEN
    enrollment_key := NEW.id;
  ELSE
    enrollment_key := NEW.enrollment_id;
  END IF;
  SELECT status INTO current_status FROM foundation_enrollment WHERE id=enrollment_key;
  IF NOT FOUND THEN RETURN NULL; END IF;
  SELECT count(*), min(status) INTO open_count, open_status FROM foundation_enrollmentperiod
    WHERE enrollment_id=enrollment_key AND valid_until IS NULL;
  IF current_status='invited' THEN
    IF EXISTS (SELECT 1 FROM foundation_enrollmentperiod WHERE enrollment_id=enrollment_key) THEN
      RAISE EXCEPTION 'Invited enrollment cannot have activated history' USING ERRCODE='23514';
    END IF;
  ELSIF open_count<>1 OR open_status IS DISTINCT FROM current_status THEN
    RAISE EXCEPTION 'Enrollment status must match exactly one open history period' USING ERRCODE='23514';
  END IF;
  RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER enrollment_coherent AFTER INSERT OR UPDATE ON foundation_enrollment
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_enrollment_coherence();
CREATE CONSTRAINT TRIGGER enrollment_period_coherent AFTER INSERT OR UPDATE ON foundation_enrollmentperiod
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_enrollment_coherence();

CREATE FUNCTION computorium_validate_context() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_TABLE_NAME='foundation_courseoffering' THEN
    IF NOT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name=NEW.timezone) THEN
      RAISE EXCEPTION 'Offering requires an IANA timezone' USING ERRCODE='23514';
    END IF;
  ELSE
    IF NEW.course_id IS NOT NULL AND NEW.offering_id IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM foundation_courseoffering WHERE id=NEW.offering_id AND course_id=NEW.course_id) THEN
      RAISE EXCEPTION 'Audit course and offering disagree' USING ERRCODE='23514';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER offering_timezone BEFORE INSERT OR UPDATE ON foundation_courseoffering
  FOR EACH ROW EXECUTE FUNCTION computorium_validate_context();
CREATE TRIGGER audit_scope BEFORE INSERT ON foundation_auditevent
  FOR EACH ROW EXECUTE FUNCTION computorium_validate_context();
"""

REVERSE = r"""
DROP TRIGGER audit_scope ON foundation_auditevent;
DROP TRIGGER offering_timezone ON foundation_courseoffering;
DROP FUNCTION computorium_validate_context();
DROP TRIGGER enrollment_period_coherent ON foundation_enrollmentperiod;
DROP TRIGGER enrollment_coherent ON foundation_enrollment;
DROP FUNCTION computorium_enrollment_coherence();
DROP TRIGGER audit_append_only ON foundation_auditevent;
DROP FUNCTION computorium_append_only();
DROP TRIGGER enrollment_history ON foundation_enrollmentperiod;
DROP FUNCTION computorium_period_history();
DROP TRIGGER administration_identity ON foundation_courseadministration;
DROP TRIGGER teaching_identity ON foundation_teachingassignment;
DROP TRIGGER enrollment_identity ON foundation_enrollment;
DROP TRIGGER section_identity ON foundation_section;
DROP TRIGGER offering_identity ON foundation_courseoffering;
DROP TRIGGER membership_identity ON foundation_servicemembership;
DROP TRIGGER principal_identity ON foundation_principal;
DROP FUNCTION computorium_immutable_identity();
ALTER TABLE foundation_teachingassignment DROP CONSTRAINT teaching_section_same_offering;
ALTER TABLE foundation_enrollmentperiod DROP CONSTRAINT period_section_same_offering;
ALTER TABLE foundation_enrollmentperiod DROP CONSTRAINT period_enrollment_same_offering;
"""


class Migration(migrations.Migration):
    dependencies = [("foundation", "0001_initial")]
    operations = [migrations.RunSQL(FORWARD, REVERSE)]
