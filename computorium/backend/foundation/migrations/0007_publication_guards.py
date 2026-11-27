"""Reviewed ownership, nested immutability and audited publication SQL."""
from django.db import migrations

PAIRS=[("assessmentversion","definition","assessmentdefinition"),("taskpart","assessment_version","assessmentversion"),
    ("taskpart","question_version","questionversion"),("contentassessment","content_version","coursecontentversion"),
    ("contentassessment","assessment_version","assessmentversion"),("contentresource","content_version","coursecontentversion"),
    ("contentresource","resource","instructionalresource")]
ROOTS=("questionversion","assessmentversion","instructionalresource","coursecontentversion")
CHILDREN=("taskpart","contentassessment","contentresource")
FORWARD="\n".join(f"ALTER TABLE foundation_{t} ADD CONSTRAINT {t}_{f}_curriculum_fk FOREIGN KEY ({f}_id,curriculum_id) REFERENCES foundation_{p}(id,curriculum_id) ON DELETE RESTRICT;" for t,f,p in PAIRS)
FORWARD+=r"""
CREATE FUNCTION computorium_frozen_content() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Content history is retained' USING ERRCODE='23514'; END IF;
 IF OLD.status IN ('published','retired') THEN
  IF NOT (OLD.status='published' AND NEW.status='retired' AND NEW.revision=OLD.revision+1)
    OR (to_jsonb(NEW)-ARRAY['status','revision','updated_at']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['status','revision','updated_at']) THEN
   RAISE EXCEPTION 'Published content is immutable; clone a new draft' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_content_child() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE v jsonb; parent uuid; parent_status text; source_status text;
BEGIN
 IF TG_OP='DELETE' THEN v=to_jsonb(OLD); ELSE v=to_jsonb(NEW); END IF;
 parent=(v->>TG_ARGV[0])::uuid;
 EXECUTE format('SELECT status FROM %I WHERE id=$1 FOR UPDATE', TG_ARGV[1]) INTO parent_status USING parent;
 IF parent_status IS DISTINCT FROM 'draft' THEN
  RAISE EXCEPTION 'Published child graphs are immutable' USING ERRCODE='23514';
 END IF;
 IF TG_OP<>'DELETE' THEN
  EXECUTE format('SELECT status FROM %I WHERE id=$1',TG_ARGV[3]) INTO source_status USING (v->>TG_ARGV[2])::uuid;
  IF source_status IS DISTINCT FROM 'published' THEN RAISE EXCEPTION 'Reference an exact published source version' USING ERRCODE='23514'; END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END $$;

CREATE FUNCTION computorium_content_parentage() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE v jsonb := to_jsonb(NEW); p jsonb;
BEGIN
 IF v->>'parent_id' IS NOT NULL THEN
  EXECUTE format('SELECT to_jsonb(t) FROM %I t WHERE id=$1',TG_TABLE_NAME) INTO p USING (v->>'parent_id')::uuid;
  IF p IS NULL OR p->>'status' NOT IN ('published','retired') OR p->>'curriculum_id' IS DISTINCT FROM v->>'curriculum_id'
    OR (v ? 'stable_key' AND p->>'stable_key' IS DISTINCT FROM v->>'stable_key')
    OR (v ? 'definition_id' AND p->>'definition_id' IS DISTINCT FROM v->>'definition_id') THEN
   RAISE EXCEPTION 'Version parent does not belong to the source family' USING ERRCODE='23514';
  END IF;
 END IF;
 IF TG_TABLE_NAME='foundation_coursecontentversion' THEN
  IF NEW.status='draft' AND NOT EXISTS(SELECT 1 FROM foundation_coursecurriculum WHERE course_id=NEW.course_id AND curriculum_id=NEW.curriculum_id AND revoked_at IS NULL) THEN
   RAISE EXCEPTION 'An active course reuse approval is required' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION computorium_publication_audit() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE action_name text;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF NEW.status=OLD.status THEN RETURN NULL; END IF;
 END IF;
 IF NEW.status='draft' THEN RETURN NULL; END IF;
 action_name=CASE WHEN NEW.status='published' THEN 'content.publish' ELSE 'content.retire' END;
 IF NOT EXISTS(SELECT 1 FROM foundation_auditevent a WHERE a.target_id=NEW.id::text AND a.action=action_name
   AND a.request_id IS NOT NULL AND a.reason<>'' AND pg_xact_status(a.xmin::text::xid8)='in progress') THEN
  RAISE EXCEPTION 'Publication/retirement requires an audit in the same transaction' USING ERRCODE='23514';
 END IF;
 IF NEW.status='published' THEN
  IF TG_TABLE_NAME='foundation_questionversion' THEN
   IF NEW.kind LIKE 'code_%' AND NEW.marking_contract->>'evaluation' IS DISTINCT FROM 'manual' THEN
    RAISE EXCEPTION 'Automatic code publication is unavailable' USING ERRCODE='23514';
   END IF;
  ELSIF TG_TABLE_NAME='foundation_assessmentversion' THEN
   IF NOT EXISTS(SELECT 1 FROM foundation_taskpart WHERE assessment_version_id=NEW.id)
     OR NEW.max_score<>(SELECT coalesce(sum(max_score),0) FROM foundation_taskpart WHERE assessment_version_id=NEW.id)
     OR EXISTS(SELECT 1 FROM foundation_taskpart p JOIN foundation_questionversion q ON p.question_version_id=q.id WHERE p.assessment_version_id=NEW.id AND q.status<>'published') THEN
    RAISE EXCEPTION 'Assessment graph or maximum is invalid' USING ERRCODE='23514';
   END IF;
  ELSIF TG_TABLE_NAME='foundation_coursecontentversion' THEN
   IF NOT EXISTS(SELECT 1 FROM foundation_coursecurriculum WHERE course_id=NEW.course_id AND curriculum_id=NEW.curriculum_id AND revoked_at IS NULL)
    OR (NOT EXISTS(SELECT 1 FROM foundation_contentassessment WHERE content_version_id=NEW.id) AND NOT EXISTS(SELECT 1 FROM foundation_contentresource WHERE content_version_id=NEW.id)) THEN
    RAISE EXCEPTION 'Composition requires approval and published members' USING ERRCODE='23514';
   END IF;
  END IF;
 END IF;
 RETURN NULL;
END $$;

CREATE FUNCTION computorium_rubric_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE c jsonb; total numeric:=0; seen text[]:=ARRAY[]::text[]; k text;
BEGIN
 IF jsonb_typeof(NEW.rubric) IS DISTINCT FROM 'object' OR NEW.rubric->'schema_version' IS DISTINCT FROM '1'::jsonb
   OR jsonb_typeof(NEW.rubric->'criteria') IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION 'Invalid rubric structure' USING ERRCODE='23514';
 END IF;
 IF jsonb_array_length(NEW.rubric->'criteria') NOT BETWEEN 1 AND 30 OR octet_length(NEW.rubric::text)>32768 THEN
  RAISE EXCEPTION 'Invalid rubric bounds' USING ERRCODE='23514';
 END IF;
 FOR c IN SELECT value FROM jsonb_array_elements(NEW.rubric->'criteria') LOOP
  k=c->>'key';
  IF jsonb_typeof(c) IS DISTINCT FROM 'object' OR k IS NULL OR k!~'^[a-z][a-z0-9_-]{0,63}$' OR k=ANY(seen)
    OR jsonb_typeof(c->'max_points') IS DISTINCT FROM 'string' OR c->>'max_points'!~'^(0|[1-9][0-9]*)(\.[0-9]{1,4})?$'
    OR coalesce(c->>'evaluation','') NOT IN ('manual','automatic') OR coalesce(c->>'feedback','') NOT IN ('public','after_review','private') THEN
   RAISE EXCEPTION 'Invalid rubric criterion' USING ERRCODE='23514';
  END IF;
  seen=array_append(seen,k);total=total+(c->>'max_points')::numeric;
 END LOOP;
 IF total IS DISTINCT FROM NEW.max_score THEN RAISE EXCEPTION 'Rubric points must equal the part maximum' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER part_rubric BEFORE INSERT OR UPDATE ON foundation_taskpart FOR EACH ROW EXECUTE FUNCTION computorium_rubric_guard();

CREATE FUNCTION computorium_author_grant_loss() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r record; t timestamptz := clock_timestamp();
BEGIN
 IF NEW.status='disabled' OR NEW.role NOT IN ('educator','service_admin') THEN
  FOR r IN WITH ended AS(UPDATE foundation_curriculumauthorgrant SET revoked_at=t,revision=revision+1,updated_at=t
   WHERE principal_id=NEW.principal_id AND revoked_at IS NULL RETURNING id,curriculum_id) SELECT * FROM ended LOOP
   INSERT INTO foundation_auditevent(id,created_at,operator,machine_actor,action,target_type,target_id,reason,changes)
    VALUES(gen_random_uuid(),t,'','membership-lifecycle','author.eligibility_lost','CurriculumAuthorGrant',r.id::text,'Staff eligibility removed',jsonb_build_object('curriculum_id',r.curriculum_id));
  END LOOP;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER author_grant_loss AFTER UPDATE OF role,status ON foundation_servicemembership FOR EACH ROW EXECUTE FUNCTION computorium_author_grant_loss();

CREATE FUNCTION computorium_author_eligibility() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM foundation_principal p JOIN foundation_servicemembership m ON m.principal_id=p.auth_user_id
   WHERE p.auth_user_id=NEW.principal_id AND p.local_active AND m.status='active' AND m.role IN ('educator','service_admin')) THEN
  RAISE EXCEPTION 'Author grant requires active staff eligibility' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER author_eligibility BEFORE INSERT ON foundation_curriculumauthorgrant FOR EACH ROW EXECUTE FUNCTION computorium_author_eligibility();
CREATE TRIGGER definition_identity BEFORE UPDATE ON foundation_assessmentdefinition FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id','curriculum_id','stable_key');
CREATE TRIGGER curriculum_identity BEFORE UPDATE ON foundation_curriculum FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id','key');

CREATE FUNCTION computorium_grant_revocation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR
  (to_jsonb(NEW)-ARRAY['revoked_at','updated_at','revision']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['revoked_at','updated_at','revision']) THEN
  RAISE EXCEPTION 'Reauthorization requires a new grant; preserve the old row' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
"""
for t in ROOTS:
    FORWARD+=f"\nCREATE TRIGGER {t}_frozen BEFORE UPDATE OR DELETE ON foundation_{t} FOR EACH ROW EXECUTE FUNCTION computorium_frozen_content();"
    FORWARD+=f"\nCREATE TRIGGER {t}_parentage BEFORE INSERT ON foundation_{t} FOR EACH ROW EXECUTE FUNCTION computorium_content_parentage();"
    FORWARD+=f"\nCREATE CONSTRAINT TRIGGER {t}_published AFTER INSERT OR UPDATE ON foundation_{t} DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION computorium_publication_audit();"
    args={"questionversion":"'id','curriculum_id','stable_key','number','parent_id'","assessmentversion":"'id','curriculum_id','definition_id','number','parent_id'","instructionalresource":"'id','curriculum_id','stable_key','number','parent_id'","coursecontentversion":"'id','course_id','curriculum_id','number','parent_id'"}[t]
    FORWARD+=f"\nCREATE TRIGGER {t}_identity BEFORE UPDATE ON foundation_{t} FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity({args});"
for t,pf,pt,sf,st in [("taskpart","assessment_version_id","assessmentversion","question_version_id","questionversion"),("contentassessment","content_version_id","coursecontentversion","assessment_version_id","assessmentversion"),("contentresource","content_version_id","coursecontentversion","resource_id","instructionalresource")]:
    FORWARD+=f"\nCREATE TRIGGER {t}_frozen BEFORE INSERT OR UPDATE OR DELETE ON foundation_{t} FOR EACH ROW EXECUTE FUNCTION computorium_content_child('{pf}','foundation_{pt}','{sf}','foundation_{st}');"
    FORWARD+=f"\nCREATE TRIGGER {t}_identity BEFORE UPDATE ON foundation_{t} FOR EACH ROW EXECUTE FUNCTION computorium_immutable_identity('id','curriculum_id','{pf}');"
for t in ("curriculumauthorgrant","coursecurriculum"):
    FORWARD+=f"\nCREATE TRIGGER {t}_revoke BEFORE UPDATE ON foundation_{t} FOR EACH ROW EXECUTE FUNCTION computorium_grant_revocation();"
for t in ("curriculum","curriculumauthorgrant","coursecurriculum","assessmentdefinition"):
    FORWARD+=f"\nCREATE TRIGGER {t}_preserve BEFORE DELETE ON foundation_{t} FOR EACH ROW EXECUTE FUNCTION computorium_preserve_record();"

REVERSE=""
REVERSE+="DROP TRIGGER part_rubric ON foundation_taskpart; DROP FUNCTION computorium_rubric_guard();\n"
REVERSE+="DROP TRIGGER curriculum_identity ON foundation_curriculum; DROP TRIGGER definition_identity ON foundation_assessmentdefinition;\n"
for t in ("curriculum","curriculumauthorgrant","coursecurriculum","assessmentdefinition"):
    REVERSE+=f"DROP TRIGGER {t}_preserve ON foundation_{t};\n"
for t in ("curriculumauthorgrant","coursecurriculum"):
    REVERSE+=f"DROP TRIGGER {t}_revoke ON foundation_{t};\n"
for t in CHILDREN:
    REVERSE+=f"DROP TRIGGER {t}_frozen ON foundation_{t}; DROP TRIGGER {t}_identity ON foundation_{t};\n"
for t in ROOTS:
    REVERSE+=f"DROP TRIGGER {t}_identity ON foundation_{t}; DROP TRIGGER {t}_published ON foundation_{t}; DROP TRIGGER {t}_parentage ON foundation_{t}; DROP TRIGGER {t}_frozen ON foundation_{t};\n"
REVERSE+="DROP TRIGGER author_eligibility ON foundation_curriculumauthorgrant; DROP TRIGGER author_grant_loss ON foundation_servicemembership;\n"
for fn in ("computorium_grant_revocation","computorium_author_eligibility","computorium_author_grant_loss","computorium_publication_audit","computorium_content_parentage","computorium_content_child","computorium_frozen_content"):
    REVERSE+=f"DROP FUNCTION {fn}();\n"
for t,f,p in PAIRS:
    REVERSE+=f"ALTER TABLE foundation_{t} DROP CONSTRAINT {t}_{f}_curriculum_fk;\n"


class Migration(migrations.Migration):
    dependencies=[("foundation","0006_immutable_authoring")]
    operations=[migrations.RunSQL(FORWARD,REVERSE)]
