"""Reviewed composition ownership, criterion membership and frozen-tag SQL."""
from django.db import migrations

FORWARD=r"""
ALTER TABLE foundation_outcomemapping ADD CONSTRAINT mapping_same_content
 FOREIGN KEY(outcome_id,content_version_id) REFERENCES foundation_learningoutcome(id,content_version_id) ON DELETE RESTRICT;

CREATE FUNCTION computorium_outcome_draft() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE parent uuid; state text;
BEGIN
 IF TG_OP='DELETE' THEN parent=OLD.content_version_id; ELSE parent=NEW.content_version_id; END IF;
 SELECT status INTO state FROM foundation_coursecontentversion WHERE id=parent FOR UPDATE;
 IF state IS DISTINCT FROM 'draft' THEN
  RAISE EXCEPTION 'Outcomes and mappings are editable only on a draft composition' USING ERRCODE='23514';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END $$;

CREATE FUNCTION computorium_valid_outcome_mapping(content uuid,part uuid,criterion text) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT EXISTS(SELECT 1 FROM foundation_taskpart p
  JOIN foundation_assessmentversion a ON a.id=p.assessment_version_id
  JOIN foundation_contentassessment c ON c.assessment_version_id=a.id AND c.content_version_id=content
  WHERE p.id=part AND a.status='published' AND
   (criterion='__part__' OR EXISTS(SELECT 1 FROM jsonb_array_elements(p.rubric->'criteria') x WHERE x->>'key'=criterion)))
$$;

CREATE FUNCTION computorium_mapping_context() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT computorium_valid_outcome_mapping(NEW.content_version_id,NEW.task_part_id,NEW.criterion_key) THEN
  RAISE EXCEPTION 'Mapping must select an included published part and an exact criterion or __part__' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_mapping_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM foundation_outcomemapping m JOIN foundation_taskpart p ON p.id=m.task_part_id
   WHERE m.content_version_id=OLD.content_version_id AND p.assessment_version_id=OLD.assessment_version_id
    AND NOT EXISTS(SELECT 1 FROM foundation_contentassessment c WHERE c.content_version_id=m.content_version_id AND c.assessment_version_id=p.assessment_version_id)) THEN
  RAISE EXCEPTION 'Composition membership cannot strand outcome mappings' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;

CREATE FUNCTION computorium_outcome_publication() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.status='published' THEN
  IF EXISTS(SELECT 1 FROM foundation_learningoutcome WHERE content_version_id=NEW.id) AND NEW.manifest_version<>2 THEN
   RAISE EXCEPTION 'Tagged publication requires manifest representation 2' USING ERRCODE='23514';
  END IF;
  IF EXISTS(SELECT 1 FROM foundation_outcomemapping m WHERE m.content_version_id=NEW.id
    AND NOT computorium_valid_outcome_mapping(m.content_version_id,m.task_part_id,m.criterion_key)) THEN
   RAISE EXCEPTION 'Publication contains an invalid outcome mapping' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NULL;
END $$;

CREATE TRIGGER outcome_draft BEFORE INSERT OR UPDATE OR DELETE ON foundation_learningoutcome FOR EACH ROW EXECUTE FUNCTION computorium_outcome_draft();
CREATE TRIGGER mapping_draft BEFORE INSERT OR UPDATE OR DELETE ON foundation_outcomemapping FOR EACH ROW EXECUTE FUNCTION computorium_outcome_draft();
CREATE TRIGGER outcome_identity BEFORE UPDATE ON foundation_learningoutcome FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id','content_version_id','authored_by_id','created_at');
CREATE TRIGGER mapping_identity BEFORE UPDATE ON foundation_outcomemapping FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id','content_version_id','authored_by_id','created_at');
CREATE TRIGGER mapping_context BEFORE INSERT OR UPDATE ON foundation_outcomemapping FOR EACH ROW EXECUTE FUNCTION computorium_mapping_context();
CREATE CONSTRAINT TRIGGER mapping_membership AFTER DELETE OR UPDATE ON foundation_contentassessment DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_mapping_membership();
CREATE CONSTRAINT TRIGGER outcome_publication AFTER INSERT OR UPDATE ON foundation_coursecontentversion DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_outcome_publication();
"""

REVERSE=r"""
DROP TRIGGER outcome_publication ON foundation_coursecontentversion;
DROP TRIGGER mapping_membership ON foundation_contentassessment;
DROP TRIGGER mapping_context ON foundation_outcomemapping;
DROP TRIGGER mapping_identity ON foundation_outcomemapping;
DROP TRIGGER outcome_identity ON foundation_learningoutcome;
DROP TRIGGER mapping_draft ON foundation_outcomemapping;
DROP TRIGGER outcome_draft ON foundation_learningoutcome;
DROP FUNCTION computorium_outcome_publication();
DROP FUNCTION computorium_mapping_membership();
DROP FUNCTION computorium_mapping_context();
DROP FUNCTION computorium_valid_outcome_mapping(uuid,uuid,text);
DROP FUNCTION computorium_outcome_draft();
ALTER TABLE foundation_outcomemapping DROP CONSTRAINT mapping_same_content;
"""


class Migration(migrations.Migration):
    dependencies=[("foundation","0008_native_outcomes")]
    operations=[migrations.RunSQL(FORWARD,REVERSE)]
