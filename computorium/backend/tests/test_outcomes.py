import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path
from queue import Queue

import pytest
from django.core.management import call_command
from django.db import IntegrityError, close_old_connections, connection, connections, transaction
from django.utils import timezone
from rest_framework.exceptions import NotFound

from foundation.authoring import MODELS, author_command, digest, manifest, public_version
from foundation.errors import ServiceError
from foundation.models import (AuditEvent, ContentAssessment, CourseAdministration, CourseContentVersion, CourseCurriculum,
    CurriculumAuthorGrant, LearningOutcome, OutcomeMapping, Principal, TaskPart)
from foundation.outcomes import coverage
from foundation.services import provision_member
from .conftest import identity, uid
from .test_authoring import library, published, assessment, cmd, sign, body, ROOT, criterion, rub
from .test_constraints import rejected


@pytest.fixture
def draft(library):
    q=published(library);a=assessment(library,q)
    result=cmd(library,"create","compositions",course=uid("course:COMP101"),assessment_ids=[uuid.UUID(a["id"])],resource_ids=[])
    return CourseContentVersion.objects.get(pk=result["id"])


def mutate(parent,operation,**data):
    parent.refresh_from_db()
    return author_command(actor=Principal.objects.get(pk=1005),curriculum_id=parent.curriculum_id,operation=operation,kind="compositions",resource_id=parent.pk,course_id=parent.course_id,
        data={"request_id":uuid.uuid4(),"reason":"Approved local outcome authoring","expected_revision":parent.revision,**data})


def outcome(parent,code="LO-SEARCH",position=1):return mutate(parent,"outcome.create",code=code,statement="Explain the search invariant.",position=position)


def mapping(parent,outcome_id,criterion="implementation"):
    part=TaskPart.objects.get(assessment_version_id=parent.assessments.get().assessment_version_id)
    return mutate(parent,"mapping.create",outcome_id=uuid.UUID(outcome_id),task_part_id=part.pk,criterion_key=criterion)


def base(parent):return ROOT+f"courses/{parent.course_id}/curricula/{parent.curriculum_id}/compositions/{parent.pk}/"


def test_original_wp03_goldens_stay_exact_and_untagged_publish_uses_v1(academics,settings):
    settings.DEBUG=True;settings.ALLOW_SYNTHETIC_DATA=True
    call_command("loaddata","administration_demo",verbosity=0);call_command("seed_authoring")
    rows=json.loads(Path(__file__).with_name("wp03_golden.json").read_text())
    for expected in rows:
        row=MODELS[expected["kind"]].objects.get(pk=expected["id"])
        assert row.digest==expected["digest"]==digest(manifest(row,expected["kind"]))
        assert public_version(row,expected["kind"])["public_digest"]==expected["public_digest"]
        if expected["kind"]=="compositions":
            assert row.manifest_version==1 and "outcomes" not in public_version(row,"compositions")
            assert "outcomes" not in manifest(row,"compositions")
    assert not LearningOutcome.objects.exists()


def test_new_manifest_orders_tags_once_and_retirement_preserves_hash(draft):
    d=draft;one=outcome(d,"SECOND",2);two=outcome(d,"FIRST",1)
    mapping(d,one["outcome_id"]);mapping(d,two["outcome_id"],"__part__")
    mutate(d,"publish");d.refresh_from_db()
    value=manifest(d,"compositions")
    assert value["schema_version"]==2 and [o["code"] for o in value["outcomes"]]==["FIRST","SECOND"]
    assert len(value["outcome_mappings"])==2 and d.digest==digest(value)
    before=d.digest;mutate(d,"retire");d.refresh_from_db()
    assert before==d.digest==digest(manifest(d,"compositions"))


@pytest.mark.parametrize("state",["published","retired"])
def test_sql_and_orm_tag_writes_under_frozen_parent_are_rejected(draft,state):
    d=draft;o=outcome(d);m=mapping(d,o["outcome_id"]);mutate(d,"publish")
    if state=="retired":mutate(d,"retire")
    d.refresh_from_db();old=d.digest
    rejected(lambda:LearningOutcome.objects.create(content_version=d,code="BACKFILL",statement="No backfill",position=2,authored_by_id=1005))
    rejected(lambda:LearningOutcome.objects.filter(pk=o["outcome_id"]).update(statement="tampered"))
    rejected(lambda:LearningOutcome.objects.filter(pk=o["outcome_id"]).delete())
    rejected(lambda:OutcomeMapping.objects.filter(pk=m["mapping_id"]).update(criterion_key="__part__"))
    rejected(lambda:OutcomeMapping.objects.create(content_version=d,outcome_id=o["outcome_id"],task_part_id=OutcomeMapping.objects.get(pk=m["mapping_id"]).task_part_id,criterion_key="__part__",authored_by_id=1005))
    def raw_delete():
        with connection.cursor() as c:c.execute("DELETE FROM foundation_outcomemapping WHERE id=%s",[m["mapping_id"]])
    rejected(raw_delete)
    d.refresh_from_db();assert d.digest==old and OutcomeMapping.objects.filter(pk=m["mapping_id"]).exists()


def test_mapping_fk_criterion_and_membership_integrity_are_real_database_rules(draft):
    d=draft;o=outcome(d);part=TaskPart.objects.get(assessment_version_id=d.assessments.get().assessment_version_id)
    other=CourseContentVersion.objects.create(course_id=uid("course:COMP201"),curriculum=d.curriculum,number=1)
    other_outcome=LearningOutcome.objects.create(content_version=other,code="OTHER",statement="Other course",position=1,authored_by_id=1005)
    for key,outcome_id,parent in [("implementation",other_outcome.pk,d),("missing",uuid.UUID(o["outcome_id"]),d),("__part__wrong",uuid.UUID(o["outcome_id"]),d),("__part__",other_outcome.pk,other)]:
        rejected(lambda:OutcomeMapping.objects.create(content_version=parent,outcome_id=outcome_id,task_part=part,criterion_key=key,authored_by_id=1005))
    mapping(d,o["outcome_id"])
    rejected(lambda:ContentAssessment.objects.filter(content_version=d).delete())
    rejected(lambda:LearningOutcome.objects.filter(pk=o["outcome_id"]).update(content_version=other))


def test_replacing_membership_cannot_strand_mapping_or_partial_audit(draft):
    d=draft;o=outcome(d);mapping(d,o["outcome_id"])
    from foundation.models import InstructionalResource
    result=cmd(d.curriculum,"create","resources",stable_key="replacement",title="Replacement reading",kind="reading",body="Safe reading",safe_uri="")
    cmd(d.curriculum,"publish","resources",uuid.UUID(result["id"]),expected_revision=1)
    d.refresh_from_db();before=(d.revision,AuditEvent.objects.count())
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            mutate(d,"update",assessment_ids=[],resource_ids=[uuid.UUID(result["id"])])
    d.refresh_from_db()
    assert (d.revision,AuditEvent.objects.count())==before and d.assessments.count()==1


def test_explicit_same_course_clone_and_cross_course_clone_have_separate_tags(draft):
    d=draft;o=outcome(d);mapping(d,o["outcome_id"]);mutate(d,"publish")
    clone=mutate(d,"clone",copy_outcomes=True)
    c=CourseContentVersion.objects.get(pk=clone["id"])
    assert c.status=="draft" and c.outcomes.count()==1 and c.outcome_mappings.count()==1
    assert c.outcomes.get().pk!=uuid.UUID(o["outcome_id"])
    mutate(c,"outcome.update",outcome_id=c.outcomes.get().pk,code="LOCAL-NEW",statement="Independent goal",position=1)
    assert d.outcomes.get().code=="LO-SEARCH"
    with pytest.raises(ServiceError):mutate(d,"clone",destination_course_id=uid("course:COMP201"),copy_outcomes=True)
    copied=mutate(d,"clone",destination_course_id=uid("course:COMP201"),copy_outcomes=False)
    dest=CourseContentVersion.objects.get(pk=copied["id"])
    assert dest.course_id!=d.course_id and not dest.outcomes.exists() and not dest.outcome_mappings.exists()
    assert list(dest.assessments.values_list("assessment_version_id",flat=True))==list(d.assessments.values_list("assessment_version_id",flat=True))
    assert dest.manifest_version==1 and dest.parent_id is None


def test_reorder_remove_and_retry_use_parent_revision_with_one_audit(draft):
    d=draft;one=outcome(d,"ONE",1);two=outcome(d,"TWO",2);mapping(d,one["outcome_id"])
    d.refresh_from_db();data={"request_id":uuid.uuid4(),"reason":"Explicit reorder","expected_revision":d.revision,"outcome_ids":[uuid.UUID(two["outcome_id"]),uuid.UUID(one["outcome_id"])]}
    kwargs=dict(actor=Principal.objects.get(pk=1005),curriculum_id=d.curriculum_id,course_id=d.course_id,kind="compositions",resource_id=d.pk,operation="outcome.reorder")
    first=author_command(**kwargs,data=data);count=AuditEvent.objects.count()
    assert author_command(**kwargs,data=data)==first and AuditEvent.objects.count()==count
    with pytest.raises(ServiceError) as error:author_command(**kwargs,data={**data,"reason":"different"})
    assert error.value.status_code==409
    with pytest.raises(ServiceError):author_command(**kwargs,data={**data,"request_id":uuid.uuid4()})
    assert list(d.outcomes.order_by("position").values_list("code",flat=True))==["TWO","ONE"]
    mutate(d,"outcome.delete",outcome_id=uuid.UUID(one["outcome_id"]))
    assert d.outcome_mappings.count()==0 and d.outcomes.count()==1


def test_api_scope_counts_privacy_and_editor_projection(draft,api):
    d=draft;client,read=sign(api);o=outcome(d);mapping(d,o["outcome_id"])
    url=base(d)
    assert client.get(url+"outcomes/?q=SEARCH").json()["count"]==1
    assert client.get(url+"coverage/").json()["can_edit"] is True
    assert "marking_contract" not in client.get(url+"coverage/").content.decode()
    read.return_value=json.dumps(identity(1002))
    assert client.get(url+"coverage/").status_code==200
    assert client.get(url+"coverage/?projection=editor").status_code==403
    response=client.post(url+"outcomes/",body(expected_revision=d.revision,code="NO",statement="Not a course admin",position=2),format="json")
    assert response.status_code==404
    read.return_value=json.dumps(identity(1003,role="SuperUser"))
    assert client.get(url+"outcomes/").status_code==404
    read.return_value=json.dumps(identity(1005))
    wrong=url.replace(str(d.course_id),str(uid("course:COMP201")))
    assert client.get(wrong+"outcomes/").status_code==404


def test_typed_outcome_api_replay_conflict_url_binding_and_frozen_actions(draft,api):
    d=draft;client,_=sign(api);url=base(d)
    payload=body(expected_revision=d.revision,code="API-LOCAL",statement="Explain a local criterion.",position=1)
    first=client.post(url+"outcomes/",payload,format="json")
    assert first.status_code==200
    assert client.post(url+"outcomes/",payload,format="json").json()==first.json()
    assert client.post(url+"outcomes/",{**payload,"statement":"Changed body"},format="json").status_code==409
    oid=first.json()["outcome_id"];d.refresh_from_db()
    assert client.patch(url+f"outcomes/{oid}/",body(expected_revision=d.revision,outcome_id=str(uuid.uuid4()),code="NO",statement="Wrong URL binding",position=1),format="json").status_code==422
    for malformed in ({"position":True},{"code":" "},{"statement":" "},{"unknown":"rejected"}):
        assert client.post(url+"outcomes/",{**payload,"request_id":str(uuid.uuid4()),"expected_revision":d.revision,"position":2,**malformed},format="json").status_code==422
    part=TaskPart.objects.get(assessment_version_id=d.assessments.get().assessment_version_id)
    assert client.post(url+"mappings/",body(expected_revision=d.revision,outcome_id=oid,task_part_id=str(part.pk),criterion_key="__part__bad"),format="json").status_code==422
    mapping(d,oid);mutate(d,"publish");d.refresh_from_db();before=(d.digest,AuditEvent.objects.count())
    for suffix,fields in [("outcomes/",{"code":"BACKFILL","statement":"Forbidden backfill","position":2}),
                          ("outcome-remove/",{"outcome_id":oid}),
                          ("mappings/",{"outcome_id":oid,"task_part_id":str(part.pk),"criterion_key":"__part__"}),
                          ("mapping-remove/",{"mapping_id":str(d.outcome_mappings.get().pk)})]:
        assert client.post(url+suffix,body(expected_revision=d.revision,**fields),format="json").status_code==409
    d.refresh_from_db();assert before==(d.digest,AuditEvent.objects.count()) and d.outcomes.count()==1


@pytest.mark.parametrize("loss",["author","course","downgrade","approval"])
def test_current_combined_permission_is_required_after_revocation(draft,loss):
    d=draft
    if loss=="author":CurriculumAuthorGrant.objects.filter(curriculum=d.curriculum,principal_id=1005).update(revoked_at=timezone.now())
    elif loss=="course":CourseAdministration.objects.filter(course=d.course,principal_id=1005).update(revoked_at=timezone.now())
    elif loss=="approval":CourseCurriculum.objects.filter(course=d.course,curriculum=d.curriculum).update(revoked_at=timezone.now())
    else:provision_member(1005,"course-admin@computorium.example","Course Admin","participant",True)
    with pytest.raises(NotFound):outcome(d)
    assert not d.outcomes.exists()


def test_failed_sql_transaction_rolls_back_outcome_mapping_and_audit(draft):
    d=draft;before=(AuditEvent.objects.count(),d.revision)
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            o=outcome(d);mapping(d,o["outcome_id"])
            LearningOutcome.objects.create(content_version=d,code="BAD",statement=" ",position=2,authored_by_id=1005)
    d.refresh_from_db()
    assert not d.outcomes.exists() and not d.outcome_mappings.exists() and (AuditEvent.objects.count(),d.revision)==before


@pytest.mark.parametrize("loss",["author","course"])
def test_pending_writer_rechecks_revoked_grants_under_database_locks(draft,loss):
    import time
    d=draft;backend=Queue()
    def writer():
        close_old_connections()
        try:
            with connection.cursor() as c:c.execute("SELECT pg_backend_pid()");backend.put(c.fetchone()[0])
            try:return outcome(d)
            except NotFound:return 404
        finally:connections.close_all()
    with ThreadPoolExecutor(max_workers=1) as pool:
        with transaction.atomic():
            from foundation.models import Curriculum
            Curriculum.objects.select_for_update().get(pk=d.curriculum_id)
            result=pool.submit(writer);pid=backend.get(timeout=2);deadline=time.monotonic()+2
            while True:
                with connection.cursor() as c:
                    c.execute("SELECT cardinality(pg_blocking_pids(%s))>0",[pid])
                    if c.fetchone()[0]:break
                assert time.monotonic()<deadline;time.sleep(0.02)
            if loss=="author":CurriculumAuthorGrant.objects.filter(curriculum=d.curriculum,principal_id=1005).update(revoked_at=timezone.now())
            else:CourseAdministration.objects.filter(course=d.course,principal_id=1005).update(revoked_at=timezone.now())
        assert result.result(timeout=5)==404
    assert not d.outcomes.exists()


def test_atomic_many_outcomes_mapping_and_bad_target_roll_back(draft):
    d=draft;one=outcome(d,"ONE",1);two=outcome(d,"TWO",2)
    part=TaskPart.objects.get(assessment_version_id=d.assessments.get().assessment_version_id)
    result=mutate(d,"mapping.create",outcome_ids=[uuid.UUID(one["outcome_id"]),uuid.UUID(two["outcome_id"])],task_part_id=part.pk,criterion_key="implementation")
    assert len(result["mapping_ids"])==2 and d.outcome_mappings.count()==2
    d.refresh_from_db()
    before=(d.revision,AuditEvent.objects.count())
    with pytest.raises(NotFound):mutate(d,"mapping.create",outcome_ids=[uuid.UUID(one["outcome_id"]),uuid.uuid4()],task_part_id=part.pk,criterion_key="__part__")
    d.refresh_from_db();assert (d.revision,AuditEvent.objects.count())==before and d.outcome_mappings.count()==2


def test_private_criterion_metadata_requires_explicit_draft_editor_and_never_changes_public_hash(library,api):
    from foundation.models import AssessmentDefinition, AssessmentVersion
    q=published(library)
    c=library
    a=cmd(c,"create","assessments",stable_key="private-criteria",title="Private policy",instructions="Public instructions",max_score=Decimal(5),parts=[{"question_version_id":uuid.UUID(q["id"]),"part_key":"private-part","max_score":Decimal(5),"required":True,"rubric":rub({**criterion("implementation","5.0000"),"feedback":"private","description":"PRIVATE-RUBRIC-SENTINEL"})}])
    a=cmd(c,"publish","assessments",uuid.UUID(a["id"]),expected_revision=1)
    created=cmd(c,"create","compositions",course=uid("course:COMP101"),assessment_ids=[uuid.UUID(a["id"])],resource_ids=[])
    d=CourseContentVersion.objects.get(pk=created["id"]);o=outcome(d)
    d.refresh_from_db()
    before=public_version(d,"compositions")["public_digest"]
    mapping(d,o["outcome_id"]);d.refresh_from_db()
    assert public_version(d,"compositions")["public_digest"]==before
    client,read=sign(api);url=base(d)
    assert client.get(url+"mappings/").json()["count"]==0
    assert client.get(url+"mappings/?projection=editor").json()["count"]==1
    preview=client.get(url+"coverage/")
    assert "PRIVATE-RUBRIC-SENTINEL" not in preview.content.decode() and "implementation" not in preview.content.decode()
    assert "PRIVATE-RUBRIC-SENTINEL" not in client.get(url+"coverage/?projection=editor").content.decode()
    mutate(d,"publish")
    assert client.get(url+"coverage/?projection=editor").status_code==403


def test_seed_examples_preserve_v1_and_tag_all_six_frozen_criteria(academics,settings):
    settings.DEBUG=True;settings.ALLOW_SYNTHETIC_DATA=True
    call_command("loaddata","administration_demo",verbosity=0);call_command("seed_authoring")
    snapshots={str(row.pk):(row.digest,manifest(row,"compositions"),public_version(row,"compositions")["public_digest"]) for row in CourseContentVersion.objects.all()}
    from foundation.models import QuestionVersion,AssessmentVersion
    numeric=QuestionVersion.objects.get(stable_key="newton-root");contract=json.loads(json.dumps(numeric.marking_contract))
    call_command("seed_outcomes")
    keys=set(OutcomeMapping.objects.values_list("criterion_key",flat=True))
    assert {"loop_invariant","implementation","boundaries","convergence_criterion","numerical_tolerance","failure_handling","__part__"}<=keys
    assert CourseContentVersion.objects.filter(manifest_version=2,status="published").count()==2
    assert LearningOutcome.objects.count()==4 and OutcomeMapping.objects.count()==8
    for pk,old in snapshots.items():
        row=CourseContentVersion.objects.get(pk=pk)
        assert old==(row.digest,manifest(row,"compositions"),public_version(row,"compositions")["public_digest"])
    numeric.refresh_from_db();assert numeric.marking_contract==contract
    assert set(AssessmentVersion.objects.values_list("max_score",flat=True))=={Decimal(10)}
    for expected in json.loads(Path(__file__).with_name("wp04_golden.json").read_text()):
        row=CourseContentVersion.objects.get(pk=expected["id"])
        assert row.digest==expected["digest"]==digest(manifest(row,"compositions"))
        assert public_version(row,"compositions")["public_digest"]==expected["public_digest"]


def test_populated_wp03_upgrade_preserves_original_hashes_and_academics(transactional_db,settings):
    from django.db.migrations.executor import MigrationExecutor
    executor=MigrationExecutor(connection);latest=executor.loader.graph.leaf_nodes();old=[("foundation","0007_publication_guards")]
    try:
        executor.migrate(old)
        # Load the pre-WP04 publication snapshot with the historical model state.
        call_command("loaddata","academic_demo","administration_demo",verbosity=0)
        apps=executor.loader.project_state(old).apps
        C=apps.get_model("foundation","Curriculum");G=apps.get_model("foundation","CurriculumAuthorGrant")
        CC=apps.get_model("foundation","CourseCurriculum");CV=apps.get_model("foundation","CourseContentVersion");R=apps.get_model("foundation","InstructionalResource");CR=apps.get_model("foundation","ContentResource");A=apps.get_model("foundation","AuditEvent")
        c=C.objects.create(key="upgrade-outcomes",title="Upgrade library");G.objects.create(curriculum=c,principal_id=1005,role="publisher")
        CC.objects.create(course_id=uid("course:COMP101"),curriculum=c,approved_by_id=1005)
        with transaction.atomic():
            r=R.objects.create(curriculum=c,stable_key="reading",number=1,title="Preserved",body="Original")
            resource_manifest={"schema_version":1,"kind":"resources","id":str(r.pk),"curriculum_id":str(c.pk),"number":1,"parent_id":None,"stable_key":"reading","title":"Preserved","resource_kind":"reading","body":"Original","safe_uri":""}
            r.status="published";r.digest=digest(resource_manifest);r.published_by_id=1005;r.published_at=timezone.now();r.save()
            A.objects.create(actor_id=1005,action="content.publish",target_type="InstructionalResource",target_id=str(r.pk),reason="Synthetic old publication",request_id=uuid.uuid4())
        with transaction.atomic():
            cv=CV.objects.create(course_id=uid("course:COMP101"),curriculum=c,number=1)
            CR.objects.create(content_version=cv,curriculum=c,resource=r,position=1)
            old_manifest={"schema_version":1,"kind":"compositions","id":str(cv.pk),"curriculum_id":str(c.pk),"number":1,"parent_id":None,"course_id":str(cv.course_id),"assessments":[],"resources":[{"id":str(r.pk),"digest":r.digest,"position":1,"purpose":"instruction"}]}
            original_digest=digest(old_manifest)
            cv.status="published";cv.digest=original_digest;cv.published_by_id=1005;cv.published_at=timezone.now();cv.save()
            A.objects.create(actor_id=1005,action="content.publish",target_type="CourseContentVersion",target_id=str(cv.pk),reason="Synthetic old composition",request_id=uuid.uuid4())
        MigrationExecutor(connection).migrate(latest)
        upgraded=CourseContentVersion.objects.get(pk=cv.pk)
        assert upgraded.digest==original_digest==digest(manifest(upgraded,"compositions")) and upgraded.manifest_version==1 and not upgraded.outcomes.exists()
        assert manifest(upgraded,"compositions")==old_manifest
        from foundation.models import Enrollment
        assert Enrollment.objects.count()==5
    finally:MigrationExecutor(connection).migrate(latest)
