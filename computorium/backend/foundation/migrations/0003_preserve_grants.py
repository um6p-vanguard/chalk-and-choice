"""Keep grant history and prevent in-place revival of revoked grants."""
from django.db import migrations


FORWARD = r"""
CREATE FUNCTION computorium_preserve_record() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Retire or revoke academic records; do not delete them' USING ERRCODE='23514';
END $$;
CREATE TRIGGER membership_preserve BEFORE DELETE ON foundation_servicemembership
  FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();
CREATE TRIGGER enrollment_preserve BEFORE DELETE ON foundation_enrollment
  FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();
CREATE TRIGGER teaching_preserve BEFORE DELETE ON foundation_teachingassignment
  FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();
CREATE TRIGGER administration_preserve BEFORE DELETE ON foundation_courseadministration
  FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();

CREATE FUNCTION computorium_grant_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.valid_from IS DISTINCT FROM OLD.valid_from
     OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
     OR (OLD.valid_until IS NOT NULL AND NEW.valid_until IS DISTINCT FROM OLD.valid_until) THEN
    RAISE EXCEPTION 'Regrant using a new interval; preserve historical grant boundaries' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER teaching_history BEFORE UPDATE ON foundation_teachingassignment
  FOR EACH ROW EXECUTE FUNCTION computorium_grant_history();
CREATE TRIGGER administration_history BEFORE UPDATE ON foundation_courseadministration
  FOR EACH ROW EXECUTE FUNCTION computorium_grant_history();
"""

REVERSE = r"""
DROP TRIGGER administration_history ON foundation_courseadministration;
DROP TRIGGER teaching_history ON foundation_teachingassignment;
DROP FUNCTION computorium_grant_history();
DROP TRIGGER administration_preserve ON foundation_courseadministration;
DROP TRIGGER teaching_preserve ON foundation_teachingassignment;
DROP TRIGGER enrollment_preserve ON foundation_enrollment;
DROP TRIGGER membership_preserve ON foundation_servicemembership;
DROP FUNCTION computorium_preserve_record();
"""


class Migration(migrations.Migration):
    dependencies = [("foundation", "0002_scope_and_history")]
    operations = [migrations.RunSQL(FORWARD, REVERSE)]
