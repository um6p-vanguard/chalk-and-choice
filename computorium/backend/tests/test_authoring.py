import copy
import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from threading import Barrier

import pytest
from django.core.management import call_command
from django.db import IntegrityError, close_old_connections, connection, connections, transaction

from foundation.authoring import author_command, digest, manifest
from foundation.content_contracts import question, rubric
from foundation.errors import ServiceError
from foundation.models import (AssessmentVersion, AuditEvent, ContentAssessment, ContentResource, CourseContentVersion, CourseCurriculum,
    Curriculum, CurriculumAuthorGrant, Enrollment, InstructionalResource, Principal, QuestionVersion, TaskPart)
from foundation.services import provision_member
from .conftest import identity, uid
from .test_constraints import rejected

ROOT="/computorium-api/api/v1/authoring/"


def criterion(key="implementation",points="1.0000",evaluation="manual"):
    return {"key":key,"name":key.title(),"description":"Explicit criterion","max_points":points,"feedback":"public","evaluation":evaluation}


def rub(*criteria):return {"schema_version":1,"criteria":list(criteria or [criterion()])}


def qdata(kind="code_script",**changes):
    value={"stable_key":"binary-search","kind":kind,"prompt":"Implement **binary search**.\n```python\n# no execution\n```",
        "response_schema":{"schema_version":1,"language":"python","runtime_capability":"standard","io":{"entry":"stdin","output":"text","max_output_bytes":4096}},
        "public_content":{"schema_version":1,"examples":["Search [1, 3, 5] for 3."]},
        "marking_contract":{"schema_version":1,"evaluation":"manual","feedback":"after_review","harness_ref":"manual-review","manual_rubric":rub()}}
    if kind=="numeric":value.update(stable_key="newton",response_schema={"schema_version":1,"format":"decimal","units":"","nonfinite":"reject"},marking_contract={"schema_version":1,"evaluation":"automatic","feedback":"after_review","answer":"1.41421356237","comparison":"tolerance","atol":"0.0001","rtol":"0"})
    if kind in ("mcq","multi_select"):
        value.update(stable_key="complexity",response_schema={"schema_version":1,"min_choices":1,"max_choices":1 if kind=="mcq" else 2},public_content={"schema_version":1,"examples":[],"choices":[{"id":"opaque-one","text":"Logarithmic"},{"id":"opaque-two","text":"Linear"}]},marking_contract={"schema_version":1,"evaluation":"automatic","feedback":"after_review","correct_ids":["opaque-one"],"partial_credit":"all_or_nothing"})
    value.update(changes);return value


def body(**fields):return {"request_id":str(uuid.uuid4()),"reason":"Approved synthetic authoring",**fields}


@pytest.fixture
def library(academics):
    call_command("loaddata","administration_demo",verbosity=0)
    c=Curriculum.objects.create(key="computing",title="Computing library")
    CurriculumAuthorGrant.objects.create(curriculum=c,principal_id=1005,role="publisher")
    CurriculumAuthorGrant.objects.create(curriculum=c,principal_id=1002,role="author")
    for code in ("COMP101","COMP201"):
        CourseCurriculum.objects.create(curriculum=c,course_id=uid("course:"+code),approved_by_id=1005)
    return c


def cmd(c,op,collection=None,pk=None,actor=1005,course=None,**data):
    fields={"request_id":uuid.uuid4(),"reason":"Approved synthetic authoring",**data}
    return author_command(actor=Principal.objects.get(pk=actor),curriculum_id=c.pk,operation=op,data=fields,kind=collection,resource_id=pk,course_id=course)


def published(c,kind="code_script"):
    row=cmd(c,"create","questions",**qdata(kind))
    return cmd(c,"publish","questions",uuid.UUID(row["id"]),expected_revision=1)


def assessment(c,q):
    result=cmd(c,"create","assessments",stable_key="algorithms",title="Algorithms",instructions="Explain reasoning",max_score=Decimal(5),parts=[{"question_version_id":uuid.UUID(q["id"]),"part_key":"binary","max_score":Decimal(5),"required":True,"rubric":rub(criterion(points="5.0000"))}])
    return cmd(c,"publish","assessments",uuid.UUID(result["id"]),expected_revision=1)


def sign(api,pk=1005):
    client,read=api;read.return_value=json.dumps(identity(pk))
    csrf=client.get("/computorium-api/api/v1/context/").json()["csrf_token"]
    client.credentials(HTTP_ORIGIN="http://testserver",HTTP_X_CSRFTOKEN=csrf)
    return client,read


def test_full_draft_edit_publish_clone_retire_and_idempotence(library):
    c=library
    initial=cmd(c,"create","questions",**qdata())
    pk=uuid.UUID(initial["id"])
    update=qdata(prompt="Revised binary search");update.pop("stable_key")
    edited=cmd(c,"update","questions",pk,expected_revision=1,**update)
    data={"request_id":uuid.uuid4(),"reason":"Publish immutable source","expected_revision":edited["revision"]}
    first=author_command(actor=Principal.objects.get(pk=1005),curriculum_id=c.pk,operation="publish",data=data,kind="questions",resource_id=pk)
    assert author_command(actor=Principal.objects.get(pk=1005),curriculum_id=c.pk,operation="publish",data=data,kind="questions",resource_id=pk)==first
    row=QuestionVersion.objects.get(pk=pk);old=copy.deepcopy(manifest(row,"questions"));original=row.digest
    clone=cmd(c,"clone","questions",pk,expected_revision=row.revision)
    assert clone["number"]==2 and clone["status"]=="draft"
    cmd(c,"retire","questions",pk,expected_revision=row.revision)
    row.refresh_from_db()
    assert row.digest==original==digest(old) and manifest(row,"questions")==old
    assert AuditEvent.objects.filter(action="content.publish",target_id=str(pk)).count()==1


def test_real_database_freezes_all_published_nodes_and_requires_audited_retirement(library):
    c=library;q=published(c);a=assessment(c,q)
    cv=cmd(c,"create","compositions",course=uid("course:COMP101"),assessment_ids=[uuid.UUID(a["id"])],resource_ids=[])
    cmd(c,"publish","compositions",uuid.UUID(cv["id"]),course=uid("course:COMP101"),expected_revision=1)
    rows=[(QuestionVersion,q["id"],{"prompt":"tampered"}),(AssessmentVersion,a["id"],{"title":"tampered"}),(CourseContentVersion,cv["id"],{"digest":"0"*64})]
    for model,pk,changes in rows:
        rejected(lambda:model.objects.filter(pk=pk).update(**changes))
        def delete():
            with connection.cursor() as cursor:cursor.execute(f'DELETE FROM "{model._meta.db_table}" WHERE id=%s',[pk])
        rejected(delete)
    part=TaskPart.objects.get(assessment_version_id=a["id"])
    member=ContentAssessment.objects.get(content_version_id=cv["id"])
    for model,row,changes in ((TaskPart,part,{"max_score":Decimal(8)}),(ContentAssessment,member,{"position":2})):
        rejected(lambda:model.objects.filter(pk=row.pk).update(**changes))
        rejected(lambda:model.objects.filter(pk=row.pk).delete())
    rejected(lambda:QuestionVersion.objects.filter(pk=q["id"]).update(status="retired",revision=3))


def test_reuse_two_courses_and_both_offerings_do_not_create_delivery_rows(library):
    c=library;q=published(c);a=assessment(c,q);before=Enrollment.objects.count()
    compositions=[]
    for code in ("COMP101","COMP201"):
        course=uid("course:"+code)
        cv=cmd(c,"create","compositions",course=course,assessment_ids=[uuid.UUID(a["id"])],resource_ids=[])
        compositions.append(cmd(c,"publish","compositions",uuid.UUID(cv["id"]),course=course,expected_revision=1))
    assert compositions[0]["id"]!=compositions[1]["id"]
    assert ContentAssessment.objects.filter(assessment_version_id=a["id"]).count()==2
    assert Enrollment.objects.count()==before
    from foundation.attempt_models import AssessmentAttempt, AttemptResponse
    assert not AssessmentAttempt.objects.exists() and not AttemptResponse.objects.exists()
    from foundation.delivery_models import AssessmentRelease, Audience, OfferingContentBinding
    assert not any(model.objects.exists() for model in (OfferingContentBinding, AssessmentRelease, Audience))
    from foundation.models import LearningOutcome, OutcomeMapping
    assert not LearningOutcome.objects.exists() and not OutcomeMapping.objects.exists()
    # Course-owned identity is shared deliberately by Fall/Spring without pretending to bind/release it.
    assert CourseContentVersion.objects.get(pk=compositions[0]["id"]).course.offerings.count()==2


def test_author_grant_and_course_authority_are_independent(library,api):
    c=library;client,read=sign(api,1003)
    root=ROOT+f"curricula/{c.pk}/questions/"
    assert client.get(ROOT+"curricula/").json()["count"]==0
    assert client.post(root,body(**qdata()),format="json").status_code==404
    read.return_value=json.dumps(identity(1003,role="SuperUser"))
    assert client.get(root).status_code==404
    read.return_value=json.dumps(identity(1002))
    created=client.post(root,body(**qdata()),format="json");assert created.status_code==200
    assert client.post(root+created.json()["id"]+"/publish/",body(expected_revision=1),format="json").status_code==404
    assert client.post(ROOT+f"courses/{uid('course:COMP101')}/curricula/{c.pk}/approvals/",body(),format="json").status_code==404


def test_public_projection_never_contains_marking_and_private_read_checks_course(library,api):
    c=library;q=published(c,"mcq");client,read=sign(api)
    url=ROOT+f"curricula/{c.pk}/questions/{q['id']}/"
    preview=client.get(url)
    assert preview.status_code==200
    assert all(name not in preview.json() for name in ("digest","marking_contract","correct_ids"))
    assert "correct_ids" not in preview.content.decode() and "partial_credit" not in preview.content.decode()
    marking=ROOT+f"courses/{uid('course:COMP101')}/curricula/{c.pk}/questions/{q['id']}/marking/"
    assert client.get(marking).json()["marking_contract"]["correct_ids"]==["opaque-one"]
    assert client.get(marking.replace(str(uid("course:COMP101")),str(uuid.uuid4()))).status_code==404
    read.return_value=json.dumps(identity(1001))
    assert client.get(url).status_code==404 and client.get(marking).status_code==404


@pytest.mark.parametrize("loss",["downgrade","disable","grant"])
def test_revocation_never_revives_authority_or_mutates_source(library,loss):
    c=library;q=published(c)
    old=QuestionVersion.objects.get(pk=q["id"]).digest
    if loss=="grant":
        grant=CurriculumAuthorGrant.objects.get(curriculum=c,principal_id=1002)
        cmd(c,"grant.revoke",pk=grant.pk,expected_revision=1)
    else:
        provision_member(1002,"educator@computorium.example","Educator","participant" if loss=="downgrade" else "educator",loss!="disable")
        provision_member(1002,"educator@computorium.example","Educator","educator",True)
    assert not CurriculumAuthorGrant.objects.filter(curriculum=c,principal_id=1002,revoked_at__isnull=True).exists()
    assert QuestionVersion.objects.get(pk=q["id"]).digest==old


@pytest.mark.parametrize("same",[False,True])
def test_competing_publication_is_serialized_without_duplicate_digest(library,same):
    c=library;row=cmd(c,"create","questions",**qdata());request=uuid.uuid4();barrier=Barrier(2)
    def worker(i):
        close_old_connections()
        try:
            actor=Principal.objects.get(pk=1005);barrier.wait(timeout=5)
            try:return author_command(actor=actor,curriculum_id=c.pk,operation="publish",data={"request_id":request if same else uuid.uuid4(),"reason":"Concurrent publish","expected_revision":1},kind="questions",resource_id=uuid.UUID(row["id"]))
            except ServiceError as error:return error.status_code
        finally:connections.close_all()
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(worker,[0,1]))
    assert sum(isinstance(r,dict) for r in results)==(2 if same else 1)
    assert AuditEvent.objects.filter(action="content.publish").count()==1


@pytest.mark.parametrize("change",["negative","nan","mixed","duplicate-choice","oversize","automatic-code"])
def test_invalid_authoring_contracts_rejected(library,change):
    d=qdata("numeric" if change in ("negative","nan","mixed") else "mcq" if change=="duplicate-choice" else "code_script")
    if change=="negative":d["marking_contract"]["atol"]="-0.1"
    if change=="nan":d["marking_contract"]["answer"]="NaN"
    if change=="mixed":d["marking_contract"]["atol"]=0.1
    if change=="duplicate-choice":d["public_content"]["choices"][1]["id"]="opaque-one"
    if change=="oversize":d["prompt"]="x"*16001
    if change=="automatic-code":d["marking_contract"]={"schema_version":1,"evaluation":"automatic","feedback":"private"}
    with pytest.raises(ServiceError):
        question(d["kind"],d["prompt"],d["response_schema"],d["public_content"],d["marking_contract"],publishing=True)


@pytest.mark.parametrize("change",["duplicate","total","nan","reserved"])
def test_invalid_criterion_weights_and_keys(change):
    r=rub(criterion(points="2.0000"),criterion("boundaries","3.0000"))
    if change=="duplicate":r["criteria"][1]["key"]="implementation"
    if change=="total":r["criteria"][0]["max_points"]="1.0000"
    if change=="nan":r["criteria"][0]["max_points"]="Infinity"
    if change=="reserved":r["criteria"][0]["key"]="__part__"
    with pytest.raises(ServiceError):rubric(r,Decimal(5))


def test_resource_and_composition_members_are_frozen_and_scoped(library):
    c=library
    r=cmd(c,"create","resources",stable_key="notes",title="Safe notes",kind="reading",body="Safe **Markdown**",safe_uri="https://docs.python.org/3/library/decimal.html")
    cmd(c,"publish","resources",uuid.UUID(r["id"]),expected_revision=1)
    cv=cmd(c,"create","compositions",course=uid("course:COMP101"),assessment_ids=[],resource_ids=[uuid.UUID(r["id"])])
    cmd(c,"publish","compositions",uuid.UUID(cv["id"]),course=uid("course:COMP101"),expected_revision=1)
    rejected(lambda:InstructionalResource.objects.filter(pk=r["id"]).update(body="tamper"))
    rejected(lambda:ContentResource.objects.filter(content_version_id=cv["id"]).update(purpose="practice"))
    rejected(lambda:ContentResource.objects.filter(content_version_id=cv["id"]).delete())
    from foundation.content_contracts import resource
    for uri in ("javascript:alert(1)","https://internal-api/private","https://docs.python.org:bad/path","https://user:password@docs.python.org/"):
        with pytest.raises(ServiceError):resource("",uri)


def test_course_approval_revocation_blocks_new_work_preserves_old_composition(library):
    from rest_framework.exceptions import NotFound
    c=library;q=published(c);a=assessment(c,q);course=uid("course:COMP101")
    cv=cmd(c,"create","compositions",course=course,assessment_ids=[uuid.UUID(a["id"])],resource_ids=[])
    cmd(c,"publish","compositions",uuid.UUID(cv["id"]),course=course,expected_revision=1)
    approval=CourseCurriculum.objects.get(curriculum=c,course_id=course)
    cmd(c,"approval.revoke",pk=approval.pk,course=course,expected_revision=1)
    with pytest.raises(NotFound):cmd(c,"create","compositions",course=course,assessment_ids=[uuid.UUID(a["id"])],resource_ids=[])
    assert CourseContentVersion.objects.get(pk=cv["id"]).status=="published"
    cmd(c,"retire","compositions",uuid.UUID(cv["id"]),course=course,expected_revision=2)


def test_wrong_curriculum_composites_and_raw_rubric_totals_fail(library):
    c=library;q=published(c);a=assessment(c,q)
    from foundation.models import AssessmentDefinition
    other=Curriculum.objects.create(key="other",title="Other library")
    d=AssessmentDefinition.objects.create(curriculum=other,stable_key="other",title="Other")
    av=AssessmentVersion.objects.create(curriculum=other,definition=d,number=1,title="Other",max_score=Decimal(5))
    rejected(lambda:TaskPart.objects.create(curriculum=other,assessment_version=av,question_version_id=q["id"],part_key="bad",position=1,max_score=Decimal(5),rubric=rub(criterion(points="5.0000"))))
    d2=AssessmentDefinition.objects.create(curriculum=c,stable_key="draft",title="Draft")
    av2=AssessmentVersion.objects.create(curriculum=c,definition=d2,number=1,title="Draft",max_score=Decimal(5))
    rejected(lambda:TaskPart.objects.create(curriculum=c,assessment_version=av2,question_version_id=q["id"],part_key="bad",position=1,max_score=Decimal(5),rubric=rub(criterion(points="4.0000"))))
    def nonfinite_sql():
        with connection.cursor() as cursor:cursor.execute("UPDATE foundation_assessmentversion SET max_score='NaN'::numeric WHERE id=%s",[av2.pk])
    rejected(nonfinite_sql)


@pytest.mark.parametrize("field,value",[("shape",[-1,2]),("rank",1),("dtype","complex128"),("atol","-0.1"),("max_elements",2)])
def test_structured_bounds_and_comparator_are_strict(field,value):
    response={"schema_version":1,"shape":[2,2],"rank":2,"dtype":"float64","comparator":"tolerance","atol":"0.0001","rtol":"0","max_elements":4,"max_bytes":4096,"nonfinite":"reject"}
    response[field]=value
    with pytest.raises(ServiceError):question("structured","Matrix task",response,{"schema_version":1,"examples":[]},{"schema_version":1,"evaluation":"manual","feedback":"public"},publishing=True)


def test_seed_authoring_is_atomic_deterministic_and_side_effect_free(academics,settings):
    from django.core.management.base import CommandError
    call_command("loaddata","administration_demo",verbosity=0)
    settings.DEBUG=True;settings.ALLOW_SYNTHETIC_DATA=True
    assert settings.DEBUG and settings.ALLOW_SYNTHETIC_DATA
    assert settings.DATABASES["default"]["NAME"].startswith(("computorium","test_computorium")),settings.DATABASES["default"]["NAME"]
    before=Enrollment.objects.count()
    call_command("seed_authoring")
    assert QuestionVersion.objects.filter(status="published").count()==2
    assert CourseContentVersion.objects.filter(status="published").count()==2
    assert Enrollment.objects.count()==before
    with pytest.raises(CommandError):call_command("seed_authoring")


def test_concurrent_edit_and_publish_do_not_mix_payloads(library):
    c=library;row=cmd(c,"create","questions",**qdata());barrier=Barrier(2)
    def worker(operation):
        close_old_connections()
        try:
            actor=Principal.objects.get(pk=1005);data={"request_id":uuid.uuid4(),"reason":"Competing edit and publish","expected_revision":1}
            if operation=="update":
                d=qdata(prompt="Competing new prompt");d.pop("stable_key");data.update(d)
            barrier.wait(timeout=5)
            try:return author_command(actor=actor,curriculum_id=c.pk,operation=operation,data=data,kind="questions",resource_id=uuid.UUID(row["id"]))
            except ServiceError as error:return error.status_code
        finally:connections.close_all()
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(worker,["update","publish"]))
    assert sum(isinstance(r,dict) for r in results)==1 and 409 in results
    q=QuestionVersion.objects.get(pk=row["id"])
    assert q.revision==2 and (q.digest==digest(manifest(q,"questions")) if q.status=="published" else q.prompt=="Competing new prompt")


def test_same_request_with_changed_content_conflicts_without_mutation(library):
    c=library;actor=Principal.objects.get(pk=1005);data={"request_id":uuid.uuid4(),"reason":"Same request check",**qdata()}
    first=author_command(actor=actor,curriculum_id=c.pk,operation="create",data=data,kind="questions")
    with pytest.raises(ServiceError) as error:
        author_command(actor=actor,curriculum_id=c.pk,operation="create",data={**data,"prompt":"different"},kind="questions")
    assert error.value.status_code==409 and QuestionVersion.objects.get(pk=first["id"]).prompt==qdata()["prompt"]


def test_wp02_populated_upgrade_preserves_rosters_groups_and_audits(transactional_db):
    from django.db.migrations.executor import MigrationExecutor
    executor=MigrationExecutor(connection);latest=executor.loader.graph.leaf_nodes();old=[("foundation","0005_administration_guards")]
    try:
        executor.migrate(old)
        # Existing WP02 fixture has no authoring fields and loads at this state.
        call_command("loaddata","academic_demo","administration_demo",verbosity=0)
        from foundation.models import GroupMembership,StudyGroup
        snapshot=(list(Enrollment.objects.values_list("id","principal_id","offering_id")),list(StudyGroup.objects.values_list("id","section_id")),list(GroupMembership.objects.values_list("id","enrollment_id")),AuditEvent.objects.count())
        MigrationExecutor(connection).migrate(latest)
        assert snapshot==(list(Enrollment.objects.values_list("id","principal_id","offering_id")),list(StudyGroup.objects.values_list("id","section_id")),list(GroupMembership.objects.values_list("id","enrollment_id")),AuditEvent.objects.count())
    finally:MigrationExecutor(connection).migrate(latest)


def test_explicit_bootstrap_and_publisher_grants_never_self_escalate(library):
    from django.core.management.base import CommandError
    args={"key":"bootstrapped","title":"Explicit library","auth_user_id":1005,"operator":"synthetic-operator","reason":"Explicit first publisher","confirm_service":"computorium"}
    call_command("bootstrap_curriculum",**args);call_command("bootstrap_curriculum",**args)
    assert CurriculumAuthorGrant.objects.filter(curriculum__key="bootstrapped").count()==1
    with pytest.raises(CommandError):call_command("bootstrap_curriculum",**{**args,"auth_user_id":1003})
    with pytest.raises(ServiceError) as error:cmd(library,"grant.create",principal_id=1005,role="publisher")
    assert error.value.status_code==403
    with pytest.raises(ServiceError):cmd(library,"grant.create",principal_id=1001,role="author")
    result=cmd(library,"grant.create",principal_id=1003,role="publisher")
    cmd(library,"grant.revoke",pk=uuid.UUID(result["id"]),expected_revision=1)
    assert CurriculumAuthorGrant.objects.get(pk=result["id"]).revoked_at is not None


def test_automatic_code_is_draft_only_and_safe_publication_error(library,api):
    c=library;client,_=sign(api)
    data=qdata(marking_contract={"schema_version":1,"evaluation":"automatic","feedback":"private"})
    root=ROOT+f"curricula/{c.pk}/questions/"
    result=client.post(root,body(**data),format="json")
    assert result.status_code==200
    response=client.post(root+result.json()["id"]+"/publish/",body(expected_revision=1),format="json")
    assert response.status_code==422 and "trusted frozen private test/runtime contract" in response.json()["error"]["message"]
    assert QuestionVersion.objects.get(pk=result.json()["id"]).status=="draft"


def test_private_answer_changes_do_not_change_public_projection_hash(library,api):
    c=library;row=cmd(c,"create","questions",**qdata("numeric"));client,_=sign(api)
    url=ROOT+f"curricula/{c.pk}/questions/{row['id']}/"
    before=client.get(url).json()
    data=qdata("numeric");data.pop("stable_key");data["marking_contract"]["answer"]="2.718281828"
    cmd(c,"update","questions",uuid.UUID(row["id"]),expected_revision=1,**data)
    response=client.get(url)
    assert response.json()["public_digest"]==before["public_digest"] and "2.718281828" not in response.content.decode()


def test_unpublished_references_and_course_parent_swaps_are_denied(library,api):
    c=library;q=cmd(c,"create","questions",**qdata())
    from foundation.models import AssessmentDefinition
    definition=AssessmentDefinition.objects.create(curriculum=c,stable_key="unpublished",title="Unpublished")
    a=AssessmentVersion.objects.create(curriculum=c,definition=definition,number=1,title="Draft",max_score=Decimal(5))
    rejected(lambda:TaskPart.objects.create(curriculum=c,assessment_version=a,question_version_id=q["id"],part_key="unpublished",position=1,max_score=Decimal(5),rubric=rub(criterion(points="5.0000"))))
    course=uid("course:COMP101")
    cv=CourseContentVersion.objects.create(course_id=course,curriculum=c,number=1)
    rejected(lambda:ContentAssessment.objects.create(curriculum=c,content_version=cv,assessment_version=a,position=1))
    client,_=sign(api)
    wrong=ROOT+f"courses/{uid('course:COMP201')}/curricula/{c.pk}/compositions/{cv.pk}/"
    assert client.get(wrong).status_code==404


def test_service_admin_and_course_admin_without_author_grant_have_no_library_scope(library,api):
    from foundation.models import CourseAdministration,ServiceMembership
    c=library;client,read=sign(api,1003)
    ServiceMembership.objects.filter(principal_id=1003).update(role="service_admin")
    CourseAdministration.objects.create(course_id=uid("course:COMP101"),principal_id=1003)
    read.return_value=json.dumps(identity(1003,role="SuperUser"))
    assert client.get(ROOT+"curricula/?q=computing&page_size=1").json()["count"]==0
    assert client.post(ROOT+f"curricula/{c.pk}/questions/",body(**qdata()),format="json").status_code==404


@pytest.mark.parametrize("raw",['{"prompt":"first","prompt":"second"}', '{"value":NaN}', '['*1500+']'*1500, '{"value":"'+'x'*65536+'"}'])
def test_authoring_json_is_bounded_strict_and_fails_without_writes(library,api,raw):
    client,_=sign(api);before=QuestionVersion.objects.count()
    response=client.post(ROOT+f"curricula/{library.pk}/questions/",raw,content_type="application/json")
    assert response.status_code==422 and QuestionVersion.objects.count()==before


def test_revocation_during_a_curriculum_lock_wait_cannot_authorize_a_write(library):
    import time
    from queue import Queue
    from rest_framework.exceptions import NotFound
    c=library
    grant=CurriculumAuthorGrant.objects.get(curriculum=c,principal_id=1002)
    backend=Queue()
    def waiting_author():
        close_old_connections()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_backend_pid()")
                backend.put(cursor.fetchone()[0])
            try:return cmd(c,"create","questions",actor=1002,**qdata())
            except NotFound:return 404
        finally:connections.close_all()
    with ThreadPoolExecutor(max_workers=1) as pool:
        with transaction.atomic():
            Curriculum.objects.select_for_update().get(pk=c.pk)
            future=pool.submit(waiting_author)
            pid=backend.get(timeout=2)
            deadline=time.monotonic()+2
            while True:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT cardinality(pg_blocking_pids(%s))>0",[pid])
                    if cursor.fetchone()[0]:break
                assert time.monotonic()<deadline,"Author did not reach the expected database lock"
                time.sleep(0.02)
            cmd(c,"grant.revoke",pk=grant.pk,expected_revision=1)
        assert future.result(timeout=5)==404
    assert not QuestionVersion.objects.filter(curriculum=c).exists()
