import json
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from queue import Queue
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from django.core.management import call_command
from django.db import close_old_connections, connection, connections, transaction
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone
from rest_framework.exceptions import NotFound

from foundation.attempt_answers import answer_value, response_digest
from foundation.attempts import attempt_command, attempt_state, clock_values, gate
from foundation.errors import ServiceError
from foundation.models import (
    AssessmentAttempt, AssessmentRelease, AttemptResponse, AuditEvent, CourseOffering, Enrollment, Principal,
)
from foundation.services import change_enrollment, provision_member
from .conftest import identity
from .test_authoring import sign
from .test_constraints import rejected
from .test_delivery import act, delivered, schedule, source, verify_goldens

ROOT = "/computorium-api/api/v1/assigned-releases/"


@pytest.fixture
def practice(delivered):
    call_command("seed_attempts")
    return AssessmentRelease.objects.get(release_key="attempt-practice-comp101")


def own_url(release):
    return f"{ROOT}{release.pk}/"


def start_http(client, release, request_id=None):
    return client.post(own_url(release)+"attempts/start/", {"request_id": str(request_id or uuid.uuid4())}, format="json")


def attempt_url(release, attempt):
    return own_url(release)+f"attempts/{attempt}/"


def answer(release, key, value):
    return {"task_part_id": str(release.assessment_version.parts.get(part_key=key).pk), "value": value}


def complete(release):
    return [answer(release,"numeric","-0.000"),answer(release,"concept",["k-beta"]),answer(release,"method","  My method.  ")]


def save_http(client, url, revision, answers, request_id=None):
    data = {"request_id":str(request_id or uuid.uuid4()),"expected_revision":revision,"schema_version":1,"answers":answers}
    return client.patch(url+"responses/",data,format="json")


def submit_http(client, url, revision, request_id=None):
    return client.post(url+"submit/",{"request_id":str(request_id or uuid.uuid4()),"expected_revision":revision},format="json")


def owner(release, operation="start", attempt_id=None, **fields):
    return attempt_command(
        Principal.objects.get(pk=1001), release.pk, operation,
        {"request_id":uuid.uuid4(), **fields}, attempt_id,
    )


def test_end_to_end_owned_numbering_and_manifest_isolation(practice, api):
    client, read = sign(api,1001)
    other = AssessmentRelease.objects.get(release_key="attempt-practice-comp201")
    assert practice.assessment_version_id == other.assessment_version_id
    assert [client.get(own_url(r)+"take/").json()["eligibility"] for r in (practice,other)] == ["start","start"]
    assert not AssessmentAttempt.objects.exists()
    created = start_http(client,practice)
    assert created.status_code == 200, created.content
    first = created.json()
    url = attempt_url(practice, first["id"])
    assert client.get(url).json()["section_at_start"] == "A"
    assert submit_http(client,url,1).status_code == 422
    assert save_http(client,url,1,complete(practice)).status_code == 200
    key = uuid.uuid4()
    submitted = submit_http(client,url,2,key)
    assert submitted.status_code == 200, submitted.content
    assert submitted.json()["evaluation_status"] == "not_started"
    assert submit_http(client,url,2,key).json() == submitted.json()
    assert submit_http(client,url,3,key).status_code == 409
    assert submit_http(client,url,3).status_code == 409
    frozen = client.get(url).json()
    assert frozen["can_write"] is False and frozen["effective_state"] == "submitted"
    assert frozen["manifest_version"] == 1
    assert {row["task_part_id"]:row["value"] for row in frozen["answers"]} == {
        item["task_part_id"]: "0" if item["value"]=="-0.000" else item["value"] for item in complete(practice)
    }
    assert client.get(own_url(practice)+"attempts/").json()["count"] == 1
    second = start_http(client,practice).json()
    assert second["number"] == 2
    second_url = attempt_url(practice, second["id"])
    assert save_http(client,second_url,1,complete(practice)).status_code == 200
    assert submit_http(client,second_url,2).status_code == 200
    limit = start_http(client,practice)
    assert limit.status_code == 409 and limit.json()["error"]["code"] == "attempt_limit"
    oid=start_http(client,other).json()["id"]
    foreign=client.get(attempt_url(other,oid)).json()
    assert foreign["number"] == 1 and foreign["answers"] == []
    assert frozen["content_version_id"] != foreign["content_version_id"]
    assert foreign["manifest_version"] == 2
    assert foreign["policy_snapshot"]["effective_duration_seconds"] == 2700
    assert foreign["policy_snapshot"]["attempt_limit"] == 2
    assert client.get(attempt_url(practice,oid)).status_code == 404
    assert save_http(client,attempt_url(practice,oid),1,complete(practice)).status_code == 404
    read.return_value=json.dumps(identity(1004))
    assert client.get(own_url(practice)+"take/").status_code == 404
    assert client.get(url).status_code == 404
    verify_goldens()


@pytest.mark.parametrize("same_key",[True,False])
def test_concurrent_starts_serialize_resume_and_changed_key(practice, same_key):
    barrier = Barrier(2)
    keys = [uuid.uuid4(),uuid.uuid4()]
    if same_key:
        keys[1] = keys[0]

    def start(key):
        close_old_connections()
        try:
            barrier.wait(timeout=5)
            return owner(practice,request_id=key)
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        receipts = list(pool.map(start, keys))
    assert receipts[0] == receipts[1]
    assert AssessmentAttempt.objects.count() == 1
    assert AuditEvent.objects.filter(action="attempt.start").count() == 1
    assert AuditEvent.objects.filter(action="attempt.resume").count() == (0 if same_key else 1)
    other = AssessmentRelease.objects.get(release_key="attempt-practice-comp201")
    with pytest.raises(ServiceError) as error:
        owner(other,request_id=keys[0])
    assert error.value.status_code == 409


def test_save_replay_two_tabs_and_submitted_digest(practice, api):
    client, _ = sign(api,1001)
    start = start_http(client,practice).json()
    url = attempt_url(practice,start["id"])
    key = uuid.uuid4()
    entries = complete(practice)
    saved = save_http(client,url,1,entries,key)
    assert saved.status_code == 200, saved.content
    assert save_http(client,url,1,entries,key).json() == saved.json()
    assert save_http(client,url,1,[answer(practice,"numeric","8")],key).status_code == 409
    assert save_http(client,url,1,[answer(practice,"numeric","8")]).status_code == 409
    assert save_http(client,url,2,[answer(practice,"numeric","-8.250")]).status_code == 200
    result = submit_http(client,url,3)
    assert result.status_code == 200
    stored = AssessmentAttempt.objects.get(pk=start["id"])
    assert stored.response_digest == response_digest(stored,list(stored.responses.all()))
    assert stored.responses.get(kind="numeric").value == "-8.25"
    assert AuditEvent.objects.filter(action="attempt.save").count() == 2
    assert "My method." not in str(list(AuditEvent.objects.filter(action__startswith="attempt.").values_list("changes",flat=True)))


def test_concurrent_save_and_submit_can_only_commit_one_revision(practice):
    item = owner(practice)
    ident = uuid.UUID(item["id"])
    rows = [{**row,"task_part_id":uuid.UUID(row["task_part_id"])} for row in complete(practice)]
    owner(practice,"save",ident,expected_revision=1,answers=rows,schema_version=1)
    barrier = Barrier(2)

    def perform(operation):
        close_old_connections()
        try:
            barrier.wait(timeout=5)
            changes = dict(expected_revision=2)
            if operation=="save":
                changes.update(answers=[{"task_part_id":rows[0]["task_part_id"],"value":"17"}],schema_version=1)
            try:
                return owner(practice,operation,ident,**changes)
            except ServiceError as exc:
                return exc.status_code
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(perform,("save","submit")))
    assert sum(isinstance(result,dict) for result in results) == 1 and 409 in results
    row = AssessmentAttempt.objects.get(pk=ident)
    if row.state=="submitted":
        assert row.responses.get(kind="numeric").value == "0"
    else:
        assert row.responses.get(kind="numeric").value == "17"
        owner(practice,"submit",ident,expected_revision=3)
    assert AssessmentAttempt.objects.get(pk=ident).state=="submitted"


def test_postgres_frozen_history_and_foreign_part(practice, api):
    client, _ = sign(api,1001)
    result = start_http(client,practice).json()
    attempt = AssessmentAttempt.objects.get(pk=result["id"])
    url = attempt_url(practice,attempt.pk)
    foreign = AssessmentRelease.objects.get(release_key="binary-newton-201").assessment_version.parts.get(part_key="newton-root")
    assert save_http(client,url,1,[{"task_part_id":str(foreign.pk),"value":"1"}]).status_code == 404

    def foreign_response():
        AssessmentAttempt.objects.filter(pk=attempt.pk).update(revision=2)
        AttemptResponse.objects.create(attempt=attempt,offering=attempt.offering,task_part=foreign,kind="numeric",numeric_value="1",revision=2)
    rejected(foreign_response)
    rejected(lambda: AssessmentAttempt.objects.filter(pk=attempt.pk).update(
        revision=2,offering=AssessmentRelease.objects.get(release_key="attempt-practice-comp201").offering,
    ))
    assert save_http(client,url,1,complete(practice)).status_code == 200
    assert submit_http(client,url,2).status_code == 200

    def raw(sql):
        with connection.cursor() as cursor:
            cursor.execute(sql, (attempt.pk,))
    for sql in (
        "UPDATE foundation_assessmentattempt SET revision=revision+1 WHERE id=%s",
        "DELETE FROM foundation_assessmentattempt WHERE id=%s",
        "UPDATE foundation_attemptresponse SET numeric_value='99' WHERE attempt_id=%s AND kind='numeric'",
        "DELETE FROM foundation_attemptresponse WHERE attempt_id=%s",
    ):
        rejected(lambda: raw(sql))
    rejected(lambda: AttemptResponse.objects.create(
        attempt=attempt,offering=attempt.offering,task_part=practice.assessment_version.parts.get(part_key="shape"),
        kind="structured",structured_value=[[1,2],[3,4]],revision=3,
    ))
    assert attempt.responses.count() == 3


@pytest.mark.parametrize("final_state",["closed","cancelled","archived"])
def test_release_state_policy_pin_and_accommodation_supersession(practice, api, final_state):
    client, _ = sign(api,1001)
    item=start_http(client,practice).json()
    attempt=AssessmentAttempt.objects.get(pk=item["id"])
    recipient=attempt.recipient
    url=attempt_url(practice,attempt.pk)
    deadline, snapshot = attempt.deadline_at,attempt.policy_snapshot
    act(practice.offering,"release.update",practice.pk,expected_revision=2,
        **schedule(practice,opens_at=timezone.now()+timedelta(hours=1),duration_seconds=900,attempt_limit=1))
    act(practice.offering,"release.accommodate",practice.pk,recipient=recipient.pk,expected_revision=3,
        extra_seconds=300,deadline_extension_seconds=300,extra_attempts=1,reason_code="accessibility")
    assert client.get(own_url(practice)+"take/").json()["eligibility"]=="resume"
    if final_state=="archived":
        act(practice.offering,"release.close",practice.pk,expected_revision=4)
        act(practice.offering,"release.archive",practice.pk,expected_revision=5)
    else:
        act(practice.offering,"release."+({"closed":"close","cancelled":"cancel"}[final_state]),practice.pk,expected_revision=4)
    read = client.get(url).json()
    assert read["deadline_at"] == deadline.isoformat() and read["policy_snapshot"] == snapshot
    if final_state=="closed":
        assert read["can_write"]
        assert save_http(client,url,1,complete(practice)).status_code == 200
        assert submit_http(client,url,2).status_code == 200
        assert start_http(client,practice).status_code == 409
    else:
        assert read["effective_state"] == final_state and not read["can_write"]
        assert save_http(client,url,1,complete(practice)).status_code == 409
        assert submit_http(client,url,1).status_code == 409


@pytest.mark.parametrize("loss",["revocation","withdrawal","disabled","auth"])
def test_current_entitlement_is_required_for_read_and_replay(practice, api, loss):
    client, session = sign(api,1001)
    key=uuid.uuid4()
    attempt=AssessmentAttempt.objects.get(pk=start_http(client,practice,key).json()["id"])
    if loss=="revocation":
        act(practice.offering,"release.revoke",practice.pk,recipient=attempt.recipient_id,expected_revision=2)
    elif loss=="withdrawal":
        change_enrollment(attempt.enrollment_id,actor=Principal.objects.get(pk=1005),status="withdrawn",reason="Fixture withdrawal")
    elif loss=="disabled":
        provision_member(1001,"learner@computorium.example","Learner","participant",False)
    else:
        session.side_effect=ServiceError("auth_unavailable","Authentication is temporarily unavailable.",503)
    expected={"revocation":404,"withdrawal":404,"disabled":403,"auth":503}[loss]
    for url in (own_url(practice)+"take/",attempt_url(practice,attempt.pk),own_url(practice)+"attempts/"):
        assert client.get(url).status_code == expected
    assert start_http(client,practice,key).status_code == expected
    assert save_http(client,attempt_url(practice,attempt.pk),1,complete(practice)).status_code == expected
    assert AssessmentAttempt.objects.filter(pk=attempt.pk,state="draft",revision=1).exists()


def test_section_transfer_keeps_recorded_section_and_staff_cannot_read(practice, api):
    client, session = sign(api,1001)
    first=AssessmentAttempt.objects.get(pk=start_http(client,practice).json()["id"])
    change_enrollment(first.enrollment_id,actor=Principal.objects.get(pk=1005),
                      section=practice.offering.sections.get(code="B"),reason="Fixture transfer")
    url=attempt_url(practice,first.pk)
    assert client.get(url).json()["section_at_start"] == "A"
    session.return_value=json.dumps(identity(1006,email="section-b@computorium.example"))
    assert client.get(url).status_code == 404
    provision_member(1006,"section-b@computorium.example","Section B","participant",True)
    assert start_http(client,practice).status_code == 404


@pytest.mark.parametrize("kind,key,invalid",[
    ("numeric","numeric","NaN"), ("numeric","numeric","-1000000.1"), ("numeric","numeric",0),
    ("numeric","numeric","0.0000000000001"), ("mcq","concept",["k-unpublished"]),
    ("mcq","concept",["k-alpha","k-alpha"]), ("multi_select","checks",["k-alpha"]),
    ("multi_select","checks",["k-alpha","k-alpha"]), ("structured","shape",[[1],[2,3]]),
    ("structured","shape",[[1,2],["3",4]]), ("short_answer","method","x"*401),
])
def test_typed_api_rejects_bad_answer_without_effect(practice, api, kind, key, invalid):
    client, _=sign(api,1001)
    result=start_http(client,practice).json()
    url=attempt_url(practice,result["id"])
    response=save_http(client,url,1,[answer(practice,key,invalid)])
    assert response.status_code==422, response.content
    assert AttemptResponse.objects.count()==0 and AssessmentAttempt.objects.get(pk=result["id"]).revision==1


def test_empty_whitespace_clear_and_invalid_json(practice, api):
    client,_=sign(api,1001)
    result=start_http(client,practice).json()
    url=attempt_url(practice,result["id"])
    values=[answer(practice,"numeric","-0.000"),answer(practice,"method","")]
    assert save_http(client,url,1,values).status_code==200
    assert submit_http(client,url,2).status_code==422
    got=client.get(url).json()["answers"]
    assert len(got)==2 and {row["value"] for row in got}=={"0",""}
    cleared={"task_part_id":values[1]["task_part_id"],"clear":True}
    assert save_http(client,url,2,[cleared]).status_code==200
    assert len(client.get(url).json()["answers"])==1
    for bad in (
        '{"x":"\\ud800"}','{"x":"\\u0000"}','{"x":NaN}','{"x":1e10000}','{"x":1,"x":2}',
        '{"x":'+'['*15+'0'+']'*15+'}', '{"x":"'+'x'*525000+'"}',
    ):
        assert client.patch(url+"responses/",bad,content_type="application/json").status_code==422
    assert client.patch(url+"responses/",{"schema_version":1,"expected_revision":3,"request_id":str(uuid.uuid4()),"answers":[
        {**values[0],"score":10}]},format="json").status_code==422


def test_unsupported_and_private_projections(practice, api):
    client,_=sign(api,1001)
    blocked = AssessmentRelease.objects.get(release_key="binary-newton-101")
    view=client.get(own_url(blocked)+"take/").json()
    assert view["eligibility"]=="unsupported" and any(not row["supported"] for row in view["parts"])
    assert start_http(client,blocked).status_code==409
    assert not AssessmentAttempt.objects.exists()
    outline=client.get(own_url(practice)+"take/").content.decode()
    for marker in ("marking_contract","correct_ids","1.41421356237","private","digest","hidden_test","token","http:"):
        assert marker not in outline
    assert client.get("/api/v1/assigned-releases/"+str(practice.pk)+"/take/").status_code==404


def test_utc_clock_boundaries_duration_cooldown_and_abandonment(practice, api):
    client,_=sign(api,1001)
    now=timezone.now()
    act(practice.offering,"release.update",practice.pk,expected_revision=2,
        **schedule(practice,opens_at=now-timedelta(minutes=10),closes_at=now+timedelta(minutes=5),
                   duration_seconds=20,cooldown_seconds=60))
    practice.refresh_from_db()
    recipient=practice.recipients.get(enrollment__principal_id=1001)
    from foundation.attempts import part_rows
    parts=part_rows(practice)
    assert gate(practice,recipient,None,parts,practice.opens_at-timedelta(microseconds=1))[0]=="upcoming"
    assert gate(practice,recipient,None,parts,practice.opens_at)[0]=="start"
    assert gate(practice,recipient,None,parts,practice.closes_at)[0]=="closed"
    old_now=now-timedelta(seconds=90)
    with patch("foundation.attempts.timezone.now",return_value=old_now):
        started=owner(practice)
    old=AssessmentAttempt.objects.get(pk=started["id"])
    assert old.deadline_at-old.started_at==timedelta(seconds=20)
    assert attempt_state(old,practice,old.deadline_at)=="expired"
    assert gate(practice,recipient,old,parts,old.deadline_at+timedelta(seconds=59))[0]=="cooldown"
    assert gate(practice,recipient,old,parts,old.deadline_at+timedelta(seconds=60))[0]=="start"
    assert save_http(client,attempt_url(practice,old.pk),1,complete(practice)).status_code==409
    assert submit_http(client,attempt_url(practice,old.pk),1).status_code==409
    assert start_http(client,practice).json()["number"]==2
    assert client.get(attempt_url(practice,old.pk)).json()["effective_state"]=="expired"
    assert AssessmentAttempt.objects.filter(state="draft").count()==2
    assert clock_values(practice,{"closes_at":now+timedelta(seconds=2),"duration_seconds":10,"attempt_limit":2},now)[0]==now+timedelta(seconds=2)


def test_documented_record_and_int64_format():
    scalar = SimpleNamespace(kind="structured",response_schema={"dtype":"int64","shape":[],"max_bytes":64,"max_elements":1})
    assert answer_value(scalar,"9223372036854775807")=="9223372036854775807"
    with pytest.raises(ServiceError):
        answer_value(scalar,"9223372036854775808")
    record=SimpleNamespace(kind="structured",response_schema={"dtype":"record","fields":{"ready":"boolean","delta":"decimal"},"max_bytes":100})
    assert answer_value(record,{"ready":True,"delta":"-0.200"}) == {"ready":True,"delta":"-0.2"}
    with pytest.raises(ServiceError):
        answer_value(record,{"ready":1,"delta":"0"})


def test_populated_wp05_upgrade_preserves_release_receipts_and_goldens(practice):
    latest=[("foundation","0013_attempt_guards")]
    previous=[("foundation","0011_delivery_guards")]
    models=(AssessmentRelease,Enrollment,AuditEvent)
    before=[list(model.objects.order_by("pk").values()) for model in models]
    try:
        MigrationExecutor(connection).migrate(previous)
        verify_goldens()
        MigrationExecutor(connection).migrate(latest)
        assert before==[list(model.objects.order_by("pk").values()) for model in models]
        assert not AssessmentAttempt.objects.exists()
        assert not MigrationExecutor(connection).migration_plan(latest)
        verify_goldens()
    finally:
        cleanup = MigrationExecutor(connection)
        cleanup.migrate(cleanup.loader.graph.leaf_nodes())


def test_pending_save_rechecks_recipient_after_delivery_revocation(practice):
    start = owner(practice)
    attempt = AssessmentAttempt.objects.get(pk=start["id"])
    pid = Queue()

    def writer():
        close_old_connections()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_backend_pid()")
                pid.put(cursor.fetchone()[0])
            try:
                return owner(practice, "save", attempt.pk, expected_revision=1, schema_version=1,
                             answers=[{"task_part_id":practice.assessment_version.parts.get(part_key="numeric").pk,"value":"0"}])
            except NotFound:
                return 404
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=1) as pool:
        with transaction.atomic():
            CourseOffering.objects.select_for_update().get(pk=practice.offering_id)
            result = pool.submit(writer)
            blocked_pid = pid.get(timeout=5)
            until = time.monotonic()+5
            while time.monotonic() < until:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT cardinality(pg_blocking_pids(%s))>0",[blocked_pid])
                    if cursor.fetchone()[0]:
                        break
                time.sleep(.02)
            else:
                pytest.fail("Attempt writer did not wait on the offering lock")
            act(practice.offering,"release.revoke",practice.pk,recipient=attempt.recipient_id,expected_revision=2)
        assert result.result(timeout=8)==404
    assert not attempt.responses.exists() and not AuditEvent.objects.filter(action="attempt.save").exists()


def test_assigned_visible_outline_does_not_expose_questions_before_opening(practice, api):
    client, _ = sign(api,1001)
    now = timezone.now()
    act(practice.offering, "release.update", practice.pk, expected_revision=2,
        **schedule(practice,visible_from=now-timedelta(minutes=1),opens_at=now+timedelta(hours=1)))
    outline=client.get(own_url(practice)+"take/").json()
    assert outline["eligibility"]=="upcoming" and len(outline["parts"])==5
    assert all("prompt" not in part and "choices" not in part for part in outline["parts"])
    response=start_http(client,practice)
    assert response.status_code==409 and response.json()["error"]["code"]=="upcoming"
    assert not AssessmentAttempt.objects.exists()
