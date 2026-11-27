"""PostgreSQL ownership, delivery lifecycle and append-only history guards."""
from django.db import migrations


SCOPES = [
    ("audiencetarget", "audience", "audience"),
    ("audiencetarget", "section", "section"),
    ("audiencetarget", "group", "studygroup"),
    ("audiencetarget", "learner_set", "learnerset"),
    ("assessmentrelease", "content_binding", "offeringcontentbinding"),
    ("assessmentrelease", "audience", "audience"),
    ("releaserevision", "release", "assessmentrelease"),
    ("releaserevision", "audience", "audience"),
    ("releaserecipient", "release", "assessmentrelease"),
    ("releaserecipient", "enrollment", "enrollment"),
    ("releaserecipient", "assigned_section", "section"),
    ("accommodation", "recipient", "releaserecipient"),
]
IDENTITIES = {
    "offeringcontentbinding": "offering_id,content_version_id,approved_by_id,effective_at",
    "audience": "offering_id,created_by_id",
    "audiencetarget": "offering_id,audience_id",
    "assessmentrelease": "offering_id,content_binding_id,assessment_version_id,audience_id,created_by_id,release_key",
    "releaserecipient": "offering_id,release_id,enrollment_id,assigned_section_id,assigned_revision",
}
FORWARD = "\n".join(
    f"ALTER TABLE foundation_{table} ADD CONSTRAINT wp05_{index}_scope FOREIGN KEY ({field}_id, offering_id) "
    f"REFERENCES foundation_{parent}(id, offering_id) ON DELETE RESTRICT;"
    for index, (table, field, parent) in enumerate(SCOPES)
)
for table, fields in IDENTITIES.items():
    columns = "', '".join(["id", "created_at", *fields.split(",")])
    FORWARD += f"\nCREATE TRIGGER delivery_identity BEFORE UPDATE ON foundation_{table} FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('{columns}');"

FORWARD += r"""
ALTER TABLE foundation_releaserecipient ADD CONSTRAINT delivery_assignment_revision
 FOREIGN KEY (release_id, assigned_revision) REFERENCES foundation_releaserevision(release_id, number) ON DELETE RESTRICT;
ALTER TABLE foundation_accommodation ADD CONSTRAINT delivery_same_recipient_chain
 FOREIGN KEY (supersedes_id, recipient_id, offering_id) REFERENCES foundation_accommodation(id, recipient_id, offering_id) ON DELETE RESTRICT;

CREATE FUNCTION computorium_delivery_binding() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF OLD.retired_at IS NOT NULL OR NEW.retired_at IS NULL OR NEW.revision<>OLD.revision+1 THEN
   RAISE EXCEPTION 'Binding only supports one retirement' USING ERRCODE='23514';
  END IF;
 ELSIF NEW.retired_at IS NOT NULL OR NOT EXISTS (
  SELECT 1 FROM foundation_coursecontentversion c JOIN foundation_courseoffering o ON o.course_id=c.course_id
  JOIN foundation_coursecurriculum a ON a.course_id=c.course_id AND a.curriculum_id=c.curriculum_id
  WHERE c.id=NEW.content_version_id AND o.id=NEW.offering_id AND c.status='published' AND a.revoked_at IS NULL
  FOR SHARE OF c,a
 ) THEN RAISE EXCEPTION 'Binding needs approved published content for its course' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_delivery_audience() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' AND OLD.frozen_at IS NOT NULL THEN
  RAISE EXCEPTION 'Frozen audiences are immutable' USING ERRCODE='23514';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 IF TG_OP='INSERT' AND NEW.frozen_at IS NOT NULL THEN
  RAISE EXCEPTION 'Audience must be created as a draft' USING ERRCODE='23514';
 END IF;
 IF NEW.frozen_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM foundation_audiencetarget WHERE audience_id=NEW.id) THEN
  RAISE EXCEPTION 'An explicit selector is required' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_delivery_target() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE parent uuid; frozen timestamptz;
BEGIN
 IF TG_OP='DELETE' THEN parent=OLD.audience_id; ELSE parent=NEW.audience_id; END IF;
 SELECT frozen_at INTO frozen FROM foundation_audience WHERE id=parent FOR UPDATE;
 IF frozen IS NOT NULL THEN RAISE EXCEPTION 'Frozen audience selectors are immutable' USING ERRCODE='23514'; END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_delivery_audience_nonempty() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE parent uuid;
BEGIN
 IF TG_TABLE_NAME='foundation_audience' THEN parent=NEW.id; ELSE parent=OLD.audience_id; END IF;
 IF EXISTS (SELECT 1 FROM foundation_audience WHERE id=parent)
  AND NOT EXISTS (SELECT 1 FROM foundation_audiencetarget WHERE audience_id=parent) THEN
  RAISE EXCEPTION 'An explicit selector is required' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;

CREATE FUNCTION computorium_delivery_release() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.status<>'draft' OR NEW.revision<>1 THEN
   RAISE EXCEPTION 'Release must start as draft' USING ERRCODE='23514';
  END IF;
 ELSIF NEW.revision<>OLD.revision+1 OR NOT (
    (OLD.status=NEW.status AND OLD.status IN ('draft','scheduled','open'))
    OR (OLD.status='draft' AND NEW.status IN ('scheduled','open','cancelled'))
    OR (OLD.status='scheduled' AND NEW.status IN ('open','closed','cancelled'))
    OR (OLD.status='open' AND NEW.status IN ('closed','cancelled'))
    OR (OLD.status IN ('closed','cancelled') AND NEW.status='archived')
 ) THEN RAISE EXCEPTION 'Invalid release transition' USING ERRCODE='23514';
 END IF;

 IF TG_OP='INSERT' OR (OLD.status='draft' AND NEW.status IN ('scheduled','open')) THEN
  IF NOT EXISTS (
   SELECT 1 FROM foundation_offeringcontentbinding b
   JOIN foundation_coursecontentversion c ON c.id=b.content_version_id
   JOIN foundation_coursecurriculum a ON a.course_id=c.course_id AND a.curriculum_id=c.curriculum_id
   JOIN foundation_contentassessment m ON m.content_version_id=c.id AND m.assessment_version_id=NEW.assessment_version_id
   JOIN foundation_assessmentversion v ON v.id=m.assessment_version_id
   WHERE b.id=NEW.content_binding_id AND b.offering_id=NEW.offering_id AND b.retired_at IS NULL
    AND b.effective_at<=statement_timestamp() AND c.status='published' AND v.status='published' AND a.revoked_at IS NULL
   FOR SHARE OF b,c,a,v
  ) THEN RAISE EXCEPTION 'Release needs an included published assessment' USING ERRCODE='23514'; END IF;
 END IF;
 IF NEW.status IN ('scheduled','open') AND NOT EXISTS (
    SELECT 1 FROM foundation_audience WHERE id=NEW.audience_id AND frozen_at IS NOT NULL
 ) THEN RAISE EXCEPTION 'Distribution requires a frozen audience' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_delivery_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE linked foundation_assessmentrelease%ROWTYPE;
BEGIN
 SELECT * INTO linked FROM foundation_assessmentrelease WHERE id=NEW.release_id FOR UPDATE;
 IF NEW.number IS DISTINCT FROM linked.revision OR NEW.audience_id IS DISTINCT FROM linked.audience_id
  OR ROW(NEW.status,NEW.visible_from,NEW.opens_at,NEW.closes_at,NEW.duration_seconds,NEW.attempt_limit,NEW.cooldown_seconds,NEW.grade_policy,NEW.feedback_at)
  IS DISTINCT FROM ROW(linked.status,linked.visible_from,linked.opens_at,linked.closes_at,linked.duration_seconds,linked.attempt_limit,linked.cooldown_seconds,linked.grade_policy,linked.feedback_at) THEN
  RAISE EXCEPTION 'Revision must snapshot its current release' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;

CREATE INDEX delivery_audit_revision_idx ON foundation_auditevent
 (offering_id, target_id, ((changes->'result'->>'revision')))
 WHERE target_type='AssessmentRelease' AND action LIKE 'delivery.release.%';

CREATE FUNCTION computorium_delivery_audit(offering uuid, release uuid, number integer) RETURNS text LANGUAGE sql STABLE AS $$
 SELECT action FROM foundation_auditevent WHERE offering_id=offering AND target_id=release::text
  AND target_type='AssessmentRelease' AND action LIKE 'delivery.release.%'
  AND changes->'result'->>'revision'=number::text LIMIT 1
$$;

CREATE FUNCTION computorium_delivery_snapshot_required() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM foundation_releaserevision WHERE release_id=NEW.id AND number=NEW.revision) THEN
  RAISE EXCEPTION 'Release changes require a same-transaction revision' USING ERRCODE='23514';
 END IF;
 IF computorium_delivery_audit(NEW.offering_id,NEW.id,NEW.revision) IS NULL THEN
  RAISE EXCEPTION 'Release revision requires a same-transaction audit receipt' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND OLD.status='draft' AND NEW.status IN ('scheduled','open') AND NOT EXISTS (
  SELECT 1 FROM foundation_releaserecipient WHERE release_id=NEW.id AND assigned_revision=NEW.revision
 ) THEN RAISE EXCEPTION 'Distribution requires a recipient snapshot' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;

CREATE FUNCTION computorium_delivery_recipient() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE linked foundation_assessmentrelease%ROWTYPE;
BEGIN
 SELECT * INTO linked FROM foundation_assessmentrelease WHERE id=NEW.release_id FOR UPDATE;
 IF computorium_delivery_audit(linked.offering_id,linked.id,linked.revision) IS NOT NULL THEN
  RAISE EXCEPTION 'Recipient change requires a new release revision' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.revoked_at<OLD.created_at OR NEW.revision<>OLD.revision+1 THEN
   RAISE EXCEPTION 'Recipient history only permits explicit revocation' USING ERRCODE='23514';
  END IF;
 ELSIF NEW.revoked_at IS NOT NULL OR linked.status NOT IN ('scheduled','open') OR NEW.assigned_revision IS DISTINCT FROM linked.revision
  OR NOT EXISTS (
    SELECT 1 FROM foundation_enrollment e
    JOIN foundation_enrollmentperiod p ON p.enrollment_id=e.id
    JOIN foundation_principal u ON u.auth_user_id=e.principal_id
    JOIN foundation_servicemembership m ON m.principal_id=u.auth_user_id
    JOIN foundation_audiencetarget t ON t.audience_id=linked.audience_id
    WHERE e.id=NEW.enrollment_id AND e.offering_id=NEW.offering_id AND e.status='active'
      AND p.status='active' AND p.valid_from<=statement_timestamp() AND (p.valid_until IS NULL OR p.valid_until>statement_timestamp())
      AND p.section_id IS NOT DISTINCT FROM NEW.assigned_section_id AND m.status='active' AND u.local_active
      AND (t.whole_offering OR t.section_id=p.section_id
       OR EXISTS (SELECT 1 FROM foundation_learnersetmember s WHERE s.learner_set_id=t.learner_set_id AND s.enrollment_id=e.id)
       OR EXISTS (SELECT 1 FROM foundation_groupmembership gm JOIN foundation_studygroup g ON g.id=gm.group_id
         WHERE gm.group_id=t.group_id AND gm.enrollment_id=e.id AND gm.revoked_at IS NULL
         AND gm.valid_from<=statement_timestamp() AND (gm.valid_until IS NULL OR gm.valid_until>statement_timestamp())
         AND g.status='active' AND (g.section_id IS NULL OR g.section_id=p.section_id)))
 ) THEN RAISE EXCEPTION 'Recipient needs current eligibility and an active distribution revision' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_delivery_accommodation() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE previous foundation_accommodation%ROWTYPE; linked foundation_assessmentrelease%ROWTYPE;
BEGIN
 SELECT r.* INTO linked FROM foundation_assessmentrelease r
  JOIN foundation_releaserecipient rr ON rr.release_id=r.id WHERE rr.id=NEW.recipient_id FOR UPDATE OF r;
 PERFORM 1 FROM foundation_releaserecipient WHERE id=NEW.recipient_id AND revoked_at IS NULL FOR UPDATE;
 IF NOT FOUND OR linked.status NOT IN ('scheduled','open') OR (linked.duration_seconds IS NULL AND NEW.extra_seconds>0) THEN
  RAISE EXCEPTION 'Accommodation requires an eligible live recipient and compatible policy' USING ERRCODE='23514';
 END IF;
 IF NEW.supersedes_id IS NOT NULL THEN
  SELECT * INTO previous FROM foundation_accommodation WHERE id=NEW.supersedes_id;
  IF NOT FOUND OR previous.recipient_id<>NEW.recipient_id OR NEW.effective_at<previous.effective_at
   OR NEW.extra_seconds<previous.extra_seconds OR NEW.deadline_extension_seconds<previous.deadline_extension_seconds
   OR NEW.extra_attempts<previous.extra_attempts THEN
   RAISE EXCEPTION 'Supersession cannot shorten a policy or cross recipient history' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $$;

CREATE TRIGGER delivery_binding BEFORE INSERT OR UPDATE ON foundation_offeringcontentbinding FOR EACH ROW EXECUTE FUNCTION computorium_delivery_binding();
CREATE TRIGGER delivery_audience BEFORE INSERT OR UPDATE OR DELETE ON foundation_audience FOR EACH ROW EXECUTE FUNCTION computorium_delivery_audience();
CREATE TRIGGER delivery_target BEFORE INSERT OR UPDATE OR DELETE ON foundation_audiencetarget FOR EACH ROW EXECUTE FUNCTION computorium_delivery_target();
CREATE CONSTRAINT TRIGGER delivery_nonempty AFTER INSERT ON foundation_audience DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_delivery_audience_nonempty();
CREATE CONSTRAINT TRIGGER delivery_nonempty AFTER DELETE ON foundation_audiencetarget DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_delivery_audience_nonempty();
CREATE TRIGGER delivery_release BEFORE INSERT OR UPDATE ON foundation_assessmentrelease FOR EACH ROW EXECUTE FUNCTION computorium_delivery_release();
CREATE TRIGGER delivery_snapshot BEFORE INSERT ON foundation_releaserevision FOR EACH ROW EXECUTE FUNCTION computorium_delivery_snapshot();
CREATE CONSTRAINT TRIGGER delivery_snapshot_required AFTER INSERT OR UPDATE ON foundation_assessmentrelease DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_delivery_snapshot_required();
CREATE TRIGGER delivery_recipient BEFORE INSERT OR UPDATE ON foundation_releaserecipient FOR EACH ROW EXECUTE FUNCTION computorium_delivery_recipient();
CREATE TRIGGER delivery_accommodation BEFORE INSERT ON foundation_accommodation FOR EACH ROW EXECUTE FUNCTION computorium_delivery_accommodation();
"""

HISTORY = ("offeringcontentbinding", "assessmentrelease", "releaserecipient", "releaserevision", "accommodation")
for table in HISTORY:
    events = "UPDATE OR DELETE" if table in ("releaserevision", "accommodation") else "DELETE"
    FORWARD += f"\nCREATE TRIGGER delivery_preserve BEFORE {events} ON foundation_{table} FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();"

TRIGGERS = {
    "offeringcontentbinding": ("binding",),
    "audience": ("audience", "nonempty"),
    "audiencetarget": ("target", "nonempty"),
    "assessmentrelease": ("release", "snapshot_required"),
    "releaserevision": ("snapshot",),
    "releaserecipient": ("recipient",),
    "accommodation": ("accommodation",),
}
REVERSE = "\n".join(
    f"DROP TRIGGER delivery_{name} ON foundation_{table};"
    for table, names in TRIGGERS.items() for name in names
)
REVERSE += "\n".join(
    [f"\nDROP TRIGGER delivery_identity ON foundation_{table};" for table in IDENTITIES]
    + [f"DROP TRIGGER delivery_preserve ON foundation_{table};" for table in HISTORY]
    + [f"DROP FUNCTION computorium_delivery_{name}();" for name in (
        "binding", "audience", "target", "audience_nonempty", "release", "snapshot", "snapshot_required", "recipient", "accommodation"
    )]
    + ["DROP FUNCTION computorium_delivery_audit(uuid,uuid,integer);", "DROP INDEX delivery_audit_revision_idx;"]
    + [f"ALTER TABLE foundation_{table} DROP CONSTRAINT wp05_{index}_scope;" for index, (table, _, _) in enumerate(SCOPES)]
    + [
        "ALTER TABLE foundation_releaserecipient DROP CONSTRAINT delivery_assignment_revision;",
        "ALTER TABLE foundation_accommodation DROP CONSTRAINT delivery_same_recipient_chain;",
    ]
)


class Migration(migrations.Migration):
    dependencies = [("foundation", "0010_assessment_delivery")]
    operations = [migrations.RunSQL(FORWARD, REVERSE)]
