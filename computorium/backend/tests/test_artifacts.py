import hashlib
import io
import json
import struct
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlencode

import pytest
from django.core.management import call_command
from django.db import IntegrityError, close_old_connections, connection, connections
from django.db.migrations.executor import MigrationExecutor

from foundation.artifact_policy import accepts
from foundation.artifact_storage import FilesystemStorage, S3Storage, unavailable
from foundation.artifacts import upload
from foundation.attempt_answers import response_digest, response_manifest
from foundation.content_contracts import digest
from foundation.errors import ServiceError
from foundation.management.commands.seed_artifacts import png
from foundation.models import Artifact, AssessmentAttempt, AssessmentRelease, AttemptResponse, AuditEvent, Principal
from foundation.services import change_enrollment, provision_member
from .conftest import identity
from .test_attempts import attempt_url, own_url, owner, practice, save_http, start_http, submit_http
from .test_authoring import sign
from .test_constraints import rejected
from .test_delivery import act, delivered, source, verify_goldens


@pytest.fixture
def private(practice, settings, tmp_path):
    root = tmp_path / "private-objects"
    root.mkdir(mode=0o700)
    settings.ARTIFACT_BACKEND = "filesystem"
    settings.ARTIFACT_FS_ROOT = str(root)
    call_command("seed_artifacts")
    return root, AssessmentRelease.objects.get(release_key="artifact-practice-comp101")


def part(release, key):
    return release.assessment_version.parts.get(part_key=key).pk


def upload_http(client, path, task, value, name, purpose, request_id=None, *, source_id=None, hint=""):
    data = {"task_part_id":task,"request_id":request_id or uuid.uuid4(),"purpose":purpose}
    if source_id:
        data["source_artifact_id"] = source_id
    return client.generic("POST",path+"artifacts/?"+urlencode(data),value,
                          content_type="application/octet-stream",HTTP_X_ARTIFACT_NAME=name,
                          HTTP_X_ARTIFACT_MEDIA_TYPE=hint)


def ready(client, path, release, key, data, name, purpose, **kwargs):
    result = upload_http(client,path,part(release,key),data,name,purpose,**kwargs)
    assert result.status_code == 200, result.content
    assert result.json()["state"] == "ready"
    return result.json()


def fixture_uploads(client, path, release):
    code = ready(client,path,release,"code",b"# example\n","source.py","source")
    file = ready(client,path,release,"file",b"value,units\n-1,meters\n","observations.csv","file_response")
    source = ready(client,path,release,"plot",b"# figure source\n","source.txt","source")
    plot = ready(client,path,release,"plot",png(),"figure.png","plot",source_id=source["id"])
    answers = [
        {"task_part_id":str(part(release,"code")),"value":{"source_artifact_id":code["id"]}},
        {"task_part_id":str(part(release,"file")),"value":{"artifact_id":file["id"]}},
        {"task_part_id":str(part(release,"plot")),"value":{"source_artifact_id":source["id"],"artifact_id":plot["id"]}},
        {"task_part_id":str(part(release,"numeric")),"value":"-2.500"},
    ]
    return answers, (code,file,source,plot)


def test_mixed_submission_private_bytes_retention_and_hashes(private, api):
    root, release = private
    client, read = sign(api,1001)
    opened = start_http(client,release)
    assert opened.status_code==200, opened.content
    attempt = AssessmentAttempt.objects.get(pk=opened.json()["id"])
    path = attempt_url(release,attempt.pk)
    answers, objects = fixture_uploads(client,path,release)
    assert client.get(path).json()["revision"] == 1
    assert submit_http(client,path,1).status_code == 422
    assert save_http(client,path,1,answers).status_code == 200
    key = uuid.uuid4()
    finished = submit_http(client,path,2,key)
    assert finished.status_code == 200, finished.content
    assert finished.json()["digest_version"] == 2 and finished.json()["evaluation_status"] == "not_started"
    assert submit_http(client,path,2,key).json() == finished.json()
    attempt.refresh_from_db()
    assert attempt.response_digest == response_digest(attempt,list(attempt.responses.all()))
    manifest = response_manifest(attempt,list(attempt.responses.all()))
    assert manifest["schema_version"] == 2
    assert Artifact.objects.filter(attempt=attempt,state="retained").count() == 4
    for obj in objects:
        stored = Artifact.objects.get(pk=obj["id"])
        assert hashlib.sha256((root/stored.storage_key).read_bytes()).hexdigest() == obj["sha256"]
        url = path+"artifacts/"+obj["id"]+"/download/"
        download = client.get(url)
        assert download.status_code == 200
        assert download["Content-Disposition"].startswith("attachment")
        assert download["Cache-Control"] == "no-store" and download["X-Content-Type-Options"] == "nosniff"
        assert hashlib.sha256(b"".join(download.streaming_content)).hexdigest() == obj["sha256"]
        inline = client.get(url+"?preview=1")
        assert inline["Content-Type"] == ("image/png" if obj["purpose"]=="plot" else "application/octet-stream")
        inline.close()
        assert stored.storage_key not in client.get(path).content.decode()
    assert b"# example" not in client.get(path).content
    assert b"marking_contract" not in client.get(path).content
    assert b"1.41421356237" not in client.get(path).content
    rejected(lambda: Artifact.objects.filter(pk=objects[0]["id"]).update(sha256="0"*64))
    rejected(lambda: Artifact.objects.filter(pk=objects[0]["id"]).delete())

    def raw_change():
        with connection.cursor() as cursor:
            cursor.execute("UPDATE foundation_attemptresponse SET source_artifact_id=NULL WHERE attempt_id=%s AND kind='code_function'",[attempt.pk])
    rejected(raw_change)
    read.return_value = json.dumps(identity(1004))
    assert client.get(path+"artifacts/"+objects[0]["id"]+"/download/").status_code == 404
    verify_goldens()


def test_cross_course_code_and_foreign_slots_rejected(private, api):
    _, first = private
    second = AssessmentRelease.objects.get(release_key="artifact-practice-comp201")
    client, _ = sign(api,1001)
    a = start_http(client,first).json()["id"]
    b = start_http(client,second).json()["id"]
    uri_a, uri_b = attempt_url(first,a),attempt_url(second,b)
    obj_a = ready(client,uri_a,first,"code",b"# same question, A\n","answer.py","source")
    obj_b = ready(client,uri_b,second,"code",b"# same question, B\n","answer.py","source")
    assert obj_a["id"] != obj_b["id"]
    assert save_http(client,uri_a,1,[{"task_part_id":str(part(first,"code")),"value":{"source_artifact_id":obj_b["id"]}}]).status_code == 404
    assert client.get(uri_a+"artifacts/"+obj_b["id"]+"/").status_code == 404
    assert client.get(attempt_url(first,b)+"artifacts/"+obj_b["id"]+"/download/").status_code == 404
    assert client.get(uri_b+"artifacts/"+obj_b["id"]+"/download/").status_code == 200
    for rel, uri, obj in ((first,uri_a,obj_a),(second,uri_b,obj_b)):
        assert save_http(client,uri,1,[{"task_part_id":str(part(rel,"code")),"value":{"source_artifact_id":obj["id"]}}]).status_code == 200
    pin_a=AssessmentAttempt.objects.get(pk=a)
    pin_b=AssessmentAttempt.objects.get(pk=b)
    assert pin_a.section.code == "A" and pin_b.section.code == "N"

    def foreign_raw():
        AssessmentAttempt.objects.filter(pk=a).update(revision=3)
        AttemptResponse.objects.filter(attempt_id=a).update(source_artifact_id=obj_b["id"], revision=3)
    rejected(foreign_raw)
    rejected(lambda: Artifact.objects.filter(pk=obj_a["id"]).update(offering=pin_b.offering))


def test_stale_plot_and_partial_batch_roll_back(private, api):
    _, release = private
    client, _ = sign(api,1001)
    attempt = start_http(client,release).json()["id"]
    path = attempt_url(release,attempt)
    a = ready(client,path,release,"plot",b"# source A\n","plot.txt","source")
    image = ready(client,path,release,"plot",png(),"plot.png","plot",source_id=a["id"])
    b = ready(client,path,release,"plot",b"# source B\n","plot.txt","source")
    other_plot = {"task_part_id":str(part(release,"plot")),"value":{"source_artifact_id":b["id"],"artifact_id":image["id"]}}
    typed = {"task_part_id":str(part(release,"numeric")),"value":"0"}
    rejected_batch = save_http(client,path,1,[typed,other_plot])
    assert rejected_batch.status_code == 409 and rejected_batch.json()["error"]["code"] == "stale_plot"
    assert not AttemptResponse.objects.filter(attempt_id=attempt).exists()
    assert client.get(path).json()["revision"] == 1
    other_plot["value"]["source_artifact_id"]=a["id"]
    assert save_http(client,path,1,[typed,other_plot]).status_code == 200
    assert save_http(client,path,1,[typed]).status_code == 409


@pytest.mark.parametrize("name,data,hint,status",[
    ("../observations.txt",b"literal","text/plain",422),
    ("..%2fobservations.txt",b"literal","",422),
    ("data.txt",b"\xff\xff","text/plain",422),
    ("data.txt",b"<svg></svg>","text/plain",422),
    ("data.txt",b"%PDF-1.7 printable header","text/plain",422),
    ("data.txt",b"<html><script>test</script></html>","text/plain",422),
    ("data.txt",b"text","image/png",422),
    ("data.zip",b"PK\x03\x04","application/zip",422),
    ("data.txt",b"PK\x03\x04\x00","text/plain",422),
    ("data.csv",b"data,=SUM(A1)","text/csv",422),
    pytest.param("data.txt",b"x"*131073,"text/plain",413,id="body-over-cap"),
])
def test_upload_limits_and_disallowed_types(private, api, name, data, hint, status):
    root, release = private
    client, _ = sign(api,1001)
    attempt = start_http(client,release).json()["id"]
    result = upload_http(client,attempt_url(release,attempt),part(release,"file"),data,name,"file_response",hint=hint)
    assert result.status_code == status, result.content
    assert not Artifact.objects.exists() and not list(root.iterdir())


def bad_dimensions():
    data = bytearray(png())
    struct.pack_into(">I",data,16,2049)
    import binascii
    struct.pack_into(">I",data,29,binascii.crc32(data[12:29]))
    return bytes(data)


@pytest.mark.parametrize("body,status",[(b"<svg/>",422),(png()+b"<html>",422),(png()[:38],422),(bad_dimensions(),413)])
def test_png_signature_dimensions_and_completion(private, api, body, status):
    root, release = private
    client,_ = sign(api,1001)
    ident = start_http(client,release).json()["id"]
    path = attempt_url(release,ident)
    source = ready(client,path,release,"plot",b"# plot\n","source.txt","source")
    out = upload_http(client,path,part(release,"plot"),body,"image.png","plot",source_id=source["id"])
    assert out.status_code == status
    assert Artifact.objects.count() == len(list(root.iterdir())) == 1


def test_identical_concurrent_upload_and_changed_replay(private):
    _, release = private
    who = Principal.objects.get(pk=1001)
    ident = uuid.UUID(owner(release)["id"])
    task = part(release,"code")
    data = {"task_part_id":task,"purpose":"source","request_id":uuid.uuid4()}
    barrier = Barrier(2)

    def writer():
        close_old_connections()
        try:
            barrier.wait(timeout=5)
            return upload(who,release.pk,ident,data,"shared.py","",lambda:io.BytesIO(b"# shared"),8)
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(writer) for _ in range(2)]
        a,b = [future.result(timeout=10) for future in futures]
    assert a == b and a["state"] == "ready"
    assert Artifact.objects.count() == 1
    assert AuditEvent.objects.filter(target_type="Artifact").count() == 2
    with pytest.raises(ServiceError) as error:
        upload(who,release.pk,ident,data,"shared.py","",lambda:io.BytesIO(b"# change"),8)
    assert error.value.status_code == 409


@pytest.mark.parametrize("failed",["storage","commit"])
def test_recovery_after_storage_or_commit_failure(private, api, failed):
    root, release = private
    client,_ = sign(api,1001)
    ident = start_http(client,release).json()["id"]
    path = attempt_url(release,ident)
    request = uuid.uuid4()
    filename = "private-original.py"
    if failed=="storage":
        effect = patch.object(FilesystemStorage,"create",side_effect=unavailable())
    else:
        effect = patch("foundation.artifacts.finish",side_effect=IntegrityError("private"))
    with effect:
        result = upload_http(client,path,part(release,"code"),b"# private value",filename,"source",request)
    assert result.status_code == (503 if failed=="storage" else 409)
    row = Artifact.objects.get()
    assert row.state == "pending" and (root/row.storage_key).exists()==(failed=="commit")
    meta = client.get(path+"artifacts/"+str(row.pk)+"/").json()
    assert meta == {"id":str(row.pk),"purpose":"source","state":"pending"}
    assert client.get(path+"artifacts/"+str(row.pk)+"/download/").status_code == 404
    assert save_http(client,path,1,[{"task_part_id":str(part(release,"code")),"value":{"source_artifact_id":str(row.pk)}}]).status_code==409
    output = io.StringIO()
    call_command("reconcile_artifacts",stdout=output)
    assert "private" not in output.getvalue()
    inventory = json.loads(output.getvalue())
    assert inventory["dry_run"] and inventory["counts"]["pending"]==1
    assert inventory["counts"]["missing" if failed=="storage" else "stored_pending"]==1
    assert ready(client,path,release,"code",b"# private value",filename,"source",request_id=request)["id"] == str(row.pk)


def test_corruption_quarantine_and_review(private, api):
    root, release = private
    client, _ = sign(api,1001)
    ident = start_http(client,release).json()["id"]
    path = attempt_url(release,ident)
    raw = b"# original exact"
    original_create=FilesystemStorage.create

    def corrupt(self, key, stream, size):
        original_create(self,key,stream,size)
        (root/key).write_bytes(b"# changed")
    with patch.object(FilesystemStorage,"create",corrupt):
        result=upload_http(client,path,part(release,"code"),raw,"artifact.py","source")
    assert result.status_code == 200 and result.json()["state"]=="quarantined"
    row = Artifact.objects.get()
    assert client.get(path+"artifacts/"+str(row.pk)+"/download/").status_code==404
    (root/row.storage_key).write_bytes(raw)
    out = io.StringIO()
    call_command("reconcile_artifacts","--review-id",str(row.pk),stdout=out)
    assert json.loads(out.getvalue())["applied"] is False
    call_command("reconcile_artifacts","--review-id",str(row.pk),"--apply","--reason","Synthetic restored bytes",stdout=io.StringIO())
    row.refresh_from_db()
    assert row.state=="ready" and AuditEvent.objects.filter(action="artifact.reviewed").exists()


@pytest.mark.parametrize("change",["revoked","withdrawn","disabled"])
def test_current_scope_blocks_private_download_and_bind(private, api, change):
    _, release = private
    client,_ = sign(api,1001)
    ident = start_http(client,release).json()["id"]
    path = attempt_url(release,ident)
    uploaded=ready(client,path,release,"code",b"# own","own.py","source")
    attempt=AssessmentAttempt.objects.get(pk=ident)
    if change=="revoked":
        act(release.offering,"release.revoke",release.pk,recipient=attempt.recipient_id,expected_revision=2)
    elif change=="withdrawn":
        change_enrollment(attempt.enrollment_id,actor=Principal.objects.get(pk=1005),status="withdrawn",reason="Synthetic scope test")
    else:
        provision_member(1001,"learner@computorium.example","Learner","participant",False)
    expected=403 if change=="disabled" else 404
    assert client.get(path+"artifacts/"+uploaded["id"]+"/download/").status_code==expected
    assert upload_http(client,path,part(release,"code"),b"# next","own.py","source").status_code==expected
    assert save_http(client,path,1,[{"task_part_id":str(part(release,"code")),"value":{"source_artifact_id":uploaded["id"]}}]).status_code==expected


@pytest.mark.parametrize("final_action",["revoked","submitted"])
def test_scope_rechecked_when_upload_finishes(private, api, final_action):
    _, release = private
    client,_=sign(api,1001)
    ident = start_http(client,release).json()["id"]
    path = attempt_url(release,ident)
    if final_action=="submitted":
        answers,_ = fixture_uploads(client,path,release)
        assert save_http(client,path,1,answers).status_code == 200
    original = FilesystemStorage.create

    def finishes_after_change(self,key,stream,size):
        original(self,key,stream,size)
        if final_action=="revoked":
            act(release.offering,"release.revoke",release.pk,recipient=AssessmentAttempt.objects.get(pk=ident).recipient_id,expected_revision=2)
        else:
            assert submit_http(client,path,2).status_code==200
    with patch.object(FilesystemStorage,"create",finishes_after_change):
        result=upload_http(client,path,part(release,"code"),b"# new stage","another.py","source")
    assert result.status_code == (404 if final_action=="revoked" else 409)
    assert Artifact.objects.get(display_name="another.py").state == "pending"


@pytest.mark.parametrize("damage",["delete","corrupt","symlink"])
def test_submit_and_download_fail_closed_if_bytes_differ(private, api, damage):
    root, release = private
    client,_=sign(api,1001)
    ident = start_http(client,release).json()["id"]
    path = attempt_url(release,ident)
    answers,objects = fixture_uploads(client,path,release)
    assert save_http(client,path,1,answers).status_code==200
    row=Artifact.objects.get(pk=objects[0]["id"])
    target=root/row.storage_key
    if damage=="corrupt":
        target.write_bytes(b"not the saved bytes")
    else:
        target.unlink()
        if damage=="symlink":
            target.symlink_to(root / Artifact.objects.exclude(pk=row.pk).first().storage_key)
    assert client.get(path+"artifacts/"+str(row.pk)+"/download/").status_code==404
    result=submit_http(client,path,2)
    assert result.status_code==(503 if damage=="delete" else 409)
    assert AssessmentAttempt.objects.get(pk=ident).state=="draft"


def test_s3_adapter_requests_conditional_create_without_credentials_in_metadata():
    class Client:
        def put_object(self,**kwargs):
            assert kwargs["IfNoneMatch"]=="*" and kwargs["ContentLength"]==3
            assert kwargs["Bucket"]=="private-synthetic" and "ACL" not in kwargs
            assert kwargs["Body"].read()==b"abc"
    S3Storage(Client(),"private-synthetic").create(uuid.uuid4().hex,io.BytesIO(b"abc"),3)


def test_scanner_dependent_profiles_are_unavailable():
    jpg=SimpleNamespace(kind="file_artifact",marking_contract={"evaluation":"manual"},
                        response_schema={"allowed_types":["image/jpeg","application/pdf"]})
    assert not accepts(jpg)
    for kind in ("code_script","code_function","code_class"):
        item=SimpleNamespace(kind=kind,marking_contract={"evaluation":"manual"},response_schema={"language":"javascript"})
        assert accepts(item)
        item.marking_contract["evaluation"]="automatic"
        assert not accepts(item)


def test_populated_wp06_upgrade_and_exact_schema_one_vector(practice):
    vector=json.loads(Path(__file__).with_name("wp06_artifact_compat.json").read_text())
    assert digest(vector["manifest"]) == vector["digest"]
    synthetic=vector["manifest"]
    unbound = SimpleNamespace(pk=synthetic["attempt_id"],assessment_version_id=synthetic["assessment_version_id"],content_version_id=synthetic["content_version_id"])
    assert response_manifest(unbound,[SimpleNamespace(**a) for a in synthetic["answers"]])==synthetic

    # A real populated upgrade uses the historical schema and inserts a retained typed submission.
    latest=[("foundation","0015_artifact_guards")]
    old=[("foundation","0013_attempt_guards")]
    executor=MigrationExecutor(connection)
    heads=executor.loader.graph.leaf_nodes()
    claimed = owner(practice)
    attempt=AssessmentAttempt.objects.get(pk=claimed["id"])
    url=attempt_url(practice,attempt.pk)
    answers=[
        {"task_part_id":part(practice,"numeric"),"value":"0"},
        {"task_part_id":part(practice,"concept"),"value":["k-alpha"]},
        {"task_part_id":part(practice,"method"),"value":"Fixture reason"},
    ]
    owner(practice,"save",attempt.pk,expected_revision=1,schema_version=1,answers=answers)
    receipt=owner(practice,"submit",attempt.pk,expected_revision=2)
    try:
        executor.migrate(old)
        prior_apps=executor.loader.project_state(old).apps
        old_attempt=prior_apps.get_model("foundation","AssessmentAttempt").objects.get(pk=attempt.pk)
        assert old_attempt.response_digest == receipt["response_digest"]
        MigrationExecutor(connection).migrate(latest)
        wp07_apps=MigrationExecutor(connection).loader.project_state(latest).apps
        wp07_attempt=wp07_apps.get_model("foundation","AssessmentAttempt").objects.get(pk=attempt.pk)
        assert wp07_attempt.digest_version==1 and wp07_attempt.response_digest==old_attempt.response_digest
        assert not MigrationExecutor(connection).migration_plan(latest)
        verify_goldens()
        MigrationExecutor(connection).migrate(heads)
        attempt.refresh_from_db()
        assert attempt.response_digest==response_digest(attempt,list(attempt.responses.all()))
    finally:
        MigrationExecutor(connection).migrate(heads)


def test_upload_enforces_csrf_and_scope_before_reading_a_body(private, api):
    _, release = private
    client, read = sign(api,1001)
    ident = start_http(client,release).json()["id"]
    path = attempt_url(release,ident)
    credentials = dict(client._credentials)
    with patch("foundation.artifacts.prepare") as read_body:
        client.credentials(HTTP_ORIGIN="http://testserver")
        denied = upload_http(client,path,part(release,"code"),b"# test","source.py","source")
        assert denied.status_code == 403
        client.credentials(**credentials)
        read.return_value = json.dumps(identity(1005))
        foreign = upload_http(client,path,part(release,"code"),b"# test","source.py","source")
        assert foreign.status_code == 404
        read_body.assert_not_called()
    assert not Artifact.objects.exists()


def test_quota_and_unregistered_inventory_hide_the_object_key(private, api):
    root, release = private
    client,_ = sign(api,1001)
    ident = start_http(client,release).json()["id"]
    path = attempt_url(release,ident)
    with patch("foundation.artifacts.PART_COUNT",1):
        first = ready(client,path,release,"code",b"# quota","source.py","source")
        result = upload_http(client,path,part(release,"code"),b"# new","source.py","source")
        assert result.status_code == 429
    row = Artifact.objects.get(pk=first["id"])
    assert row.storage_key != row.pk.hex
    orphan = uuid.uuid4().hex
    (root/orphan).write_bytes(b"# abandoned")
    output = io.StringIO()
    call_command("reconcile_artifacts",stdout=output)
    raw = output.getvalue()
    assert orphan not in raw and row.storage_key not in raw and "source.py" not in raw
    assert json.loads(raw)["counts"] == {"object_without_record":1,"ready":1,"unreferenced_ready":1}
    assert (root/orphan).exists()


def test_save_racing_integrity_proof_rejects_changed_submitted_snapshot(private, api):
    _, release = private
    client,_ = sign(api,1001)
    ident = start_http(client,release).json()["id"]
    path = attempt_url(release,ident)
    answers,_ = fixture_uploads(client,path,release)
    assert save_http(client,path,1,answers).status_code == 200
    newer=ready(client,path,release,"code",b"# edit racing proof","source.py","source")
    from foundation.artifacts import prepare_submission

    def write_after_proof(*args):
        proof = prepare_submission(*args)
        change = {"task_part_id":str(part(release,"code")),"value":{"source_artifact_id":newer["id"]}}
        assert save_http(client,path,2,[change]).status_code == 200
        return proof
    with patch("foundation.attempts.prepare_submission",write_after_proof):
        assert submit_http(client,path,2).status_code == 409
    attempt = AssessmentAttempt.objects.get(pk=ident)
    assert attempt.state == "draft" and attempt.revision == 3
    assert attempt.responses.get(task_part_id=part(release,"code")).value=={"source_artifact_id":newer["id"]}


def test_schema_two_vector_has_stable_canonical_pins():
    vector = json.loads(Path(__file__).with_name("wp07_artifact_golden.json").read_text())
    manifest = vector["manifest"]
    attempt = SimpleNamespace(
        pk=manifest["attempt_id"], assessment_version_id=manifest["assessment_version_id"],
        content_version_id=manifest["content_version_id"],
    )
    rows = []
    for item in reversed(manifest["answers"]):
        row = SimpleNamespace(task_part_id=item["task_part_id"], kind=item["kind"], value=item["value"])
        if type(item["value"]) is dict:
            for slot in ("source_artifact", "artifact"):
                pinned = item["value"].get(slot+"_id")
                metadata = SimpleNamespace(
                    **pinned, pk=pinned["id"], bound_source_id=pinned.get("source_artifact_id"),
                ) if pinned else None
                setattr(row, slot, metadata)
        rows.append(row)
    assert response_manifest(attempt, rows) == manifest
    assert response_digest(attempt, rows) == vector["digest"]
