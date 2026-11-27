"""Shared adapter contracts with real PostgreSQL receipts, runs with Worker opt-in."""
from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

import pytest
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from foundation.models import AssessmentAttempt, AssessmentRelease, AuditEvent

from .test_artifacts import private
from .test_attempts import attempt_url, owner, practice
from .test_authoring import sign
from .test_deadline_finalization import start_at_deadline, typed_answers
from .test_delivery import delivered, source

pytestmark = pytest.mark.skipif(not settings.HOLON_WORKER_ENABLED, reason="Requires the reviewed Holon Django adapter.")
ROOT = "/computorium-api/internal/async/"
SWEEP = "holon.computorium.sweep_expired_attempts.v1"


def post(client, name, args=(), job_id=None, token=None):
    message = {"schema_version": 1, "task_name": name, "job_id": str(job_id or uuid4()), "args": list(args)}
    return client.post(ROOT + "execute/", message, format="json", HTTP_AUTHORIZATION=f"Bearer {token or ''}")


def test_rollback_outbox_replay_and_identity(practice, api):
    from holon_tasks.django_app.models import JobExecution, TaskOutbox
    from foundation.worker_tasks import sweep_expired_attempts

    client, _ = sign(api, 1001)
    attempt = start_at_deadline(practice, timezone.now() - timedelta(seconds=1))
    with pytest.raises(RuntimeError, match="rollback"):
        with transaction.atomic():
            assert sweep_expired_attempts.run() == {"reserved": 1}
            raise RuntimeError("rollback")
    assert not TaskOutbox.objects.exists()
    attempt.refresh_from_db()
    assert attempt.deadline_check_after is None

    token = settings.HOLON_WORKER_TOKEN
    assert client.get(attempt_url(practice, attempt.pk)).json()["deadline_status"] == "pending"
    sweep_id = uuid4()
    assert post(client, SWEEP, job_id=sweep_id, token=token).json()["result"] == {"reserved": 1}
    assert post(client, SWEEP, job_id=sweep_id, token=token).json()["cached"]
    assert post(client, SWEEP, token=token).json()["result"] == {"reserved": 0}
    job = TaskOutbox.objects.get()
    assert job.published_at is None and "publish_on_commit" not in job.options
    denied = post(client, job.task_name, job.args, token=token)
    assert denied.json()["result"] == {"status": "invalid_identity"}
    first = post(client, job.task_name, job.args, job.task_id, token)
    assert first.json() == {"result": {"status": "deadline_finalized"}, "notifications": [], "cached": False}
    duplicate = post(client, job.task_name, job.args, job.task_id, token)
    assert duplicate.json() == {**first.json(), "cached": True}
    changed = post(client, job.task_name, [str(uuid4()), *job.args[1:]], job.task_id, token)
    assert changed.status_code == 409 and changed.json()["error"] == "job_id_conflict"
    assert JobExecution.objects.get(pk=job.task_id).status == "completed"
    assert AuditEvent.objects.filter(action="attempt.deadline_finalize", request_id=job.task_id).count() == 1
    assert client.get(attempt_url(practice, attempt.pk)).json()["evaluation_status"] == "not_started"


def test_fixed_schedule_and_credential_isolation(practice, api):
    from holon_tasks.registry import BY_NAME, QUEUES

    client, _ = sign(api, 1001)
    token = settings.HOLON_WORKER_TOKEN
    auth = {"HTTP_AUTHORIZATION": f"Bearer {token}"}
    assert post(client, SWEEP).status_code == 403
    assert post(client, SWEEP, token=settings.HOLON_PROVISIONING_TOKEN).status_code == 403
    assert post(client, SWEEP, token="another-owner").status_code == 403
    assert post(client, "holon.asterion.assign_validators.v1", token=token).status_code == 404
    assert post(client, "foundation.worker_tasks.sweep_expired_attempts", token=token).status_code == 404
    assert client.get(ROOT + "submissions/", **auth).status_code == 403
    schedule = client.get(ROOT + "schedules/", **auth).json()["schedules"]
    assert len(schedule) == 1 and schedule[0]["task"] == SWEEP
    assert schedule[0]["schedule"] == {"kind": "interval", "seconds": 20}
    assert schedule[0]["options"]["queue"] == BY_NAME[SWEEP].queue in QUEUES
    client.cookies.clear()
    assert client.get("/computorium-api/api/v1/context/", **auth).status_code in (401, 403)
    assert client.get("/computorium-api/internal/holon/roles/", **auth).status_code == 403


def test_handoff_is_bounded_ordered_and_repeatable(practice, api):
    client, _ = sign(api, 1001)
    learner_attempt = owner(practice)["id"]
    owner(practice, "save", learner_attempt, expected_revision=1, schema_version=1, answers=typed_answers(practice))
    owner(practice, "submit", learner_attempt, expected_revision=2)
    other_release = AssessmentRelease.objects.get(release_key="attempt-practice-comp201")
    other = start_at_deadline(other_release, timezone.now() - timedelta(seconds=1))
    # Reserve and finalize via the worker API on the second offering in this fixture.
    token = settings.HOLON_WORKER_TOKEN
    assert post(client, SWEEP, token=token).status_code == 200
    from holon_tasks.django_app.models import TaskOutbox
    job = TaskOutbox.objects.get()
    assert post(client, job.task_name, job.args, job.task_id, token).status_code == 200
    assert AssessmentAttempt.objects.get(pk=other.pk).state == "submitted"

    ops = {"HTTP_AUTHORIZATION": f"Bearer {settings.COMPUTORIUM_OPERATIONS_TOKEN}"}
    url = ROOT + "submissions/"
    with patch("foundation.deadline_operations.PAGE_SIZE", 1):
        first = client.get(url, **ops).json()
        assert first == client.get(url, **ops).json()
        second = client.get(url, {"after": first["next_after"]}, **ops).json()
        assert second["next_after"] is None
    results = first["results"] + second["results"]
    assert [item["attempt_id"] for item in results] == sorted([str(learner_attempt), str(other.pk)])
    assert len({item["evaluation_identity"] for item in results}) == 2
    assert {item["state"] for item in results} == {"awaiting_evaluation"}
    assert all(item["response_digest"] for item in results)
    assert client.get(url, {"after": "bad"}, **ops).status_code == 400


def test_preparation_has_no_database_locks_and_recovers(private, api):
    from holon_tasks.django_app.models import JobExecution, TaskOutbox
    from django.db import connection
    from foundation.artifacts import stream_for
    from .test_artifacts import part, ready
    from .test_attempts import save_http
    from .test_deadline_finalization import wait_until

    _, release = private
    client, _ = sign(api, 1001)
    attempt = start_at_deadline(release, timezone.now() + timedelta(seconds=2))
    path = attempt_url(release, attempt.pk)
    source = ready(client, path, release, "code", b"# synthetic\n", "source.py", "source")
    assert save_http(client, path, 1, [
        {"task_part_id": str(part(release, "code")), "value": {"source_artifact_id": source["id"]}},
    ]).status_code == 200
    wait_until(attempt.deadline_at)

    token = settings.HOLON_WORKER_TOKEN
    assert post(client, SWEEP, token=token).json()["result"] == {"reserved": 1}
    job = TaskOutbox.objects.get()

    def verify_unlocked(*args):
        assert not connection.in_atomic_block
        with connection.cursor() as cursor:
            cursor.execute("SELECT count(*) FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory'")
            assert cursor.fetchone() == (0,)
        return stream_for(*args)

    with patch("foundation.deadlines.stream_for", side_effect=RuntimeError("Interrupted preparation")):
        assert post(client, job.task_name, job.args, job.task_id, token).status_code == 500
    assert not JobExecution.objects.filter(pk=job.task_id).exists()
    assert AssessmentAttempt.objects.get(pk=attempt.pk).state == "draft"
    with patch("foundation.deadlines.stream_for", side_effect=verify_unlocked) as verify:
        assert post(client, job.task_name, job.args, job.task_id, token).json()["result"] == {"status": "deadline_finalized"}
        assert post(client, job.task_name, job.args, job.task_id, token).json()["cached"]
        verify.assert_called_once()


def test_sweep_caps_pages_and_keeps_backlog_discoverable(practice, api):
    from holon_tasks.django_app.models import TaskOutbox
    from foundation.deadlines import SWEEP_LIMIT
    from .test_delivery import act, schedule

    for index in range(SWEEP_LIMIT + 1):
        created = act(practice.offering, "release.create", release_key=f"synthetic-deadline-{index}",
                      content_binding_id=practice.content_binding_id, assessment_version_id=practice.assessment_version_id,
                      audience_id=practice.audience_id, **schedule(practice))
        release = AssessmentRelease.objects.get(pk=created["id"])
        act(practice.offering, "release.distribute", release.pk, expected_revision=release.revision,
            expected_audience_revision=release.audience.revision)
        start_at_deadline(release, timezone.now() - timedelta(seconds=1))

    client, _ = sign(api, 1001)
    token = settings.HOLON_WORKER_TOKEN
    assert post(client, SWEEP, token=token).json()["result"] == {"reserved": SWEEP_LIMIT}
    assert post(client, SWEEP, token=token).json()["result"] == {"reserved": 1}
    assert post(client, SWEEP, token=token).json()["result"] == {"reserved": 0}
    assert TaskOutbox.objects.count() == SWEEP_LIMIT + 1
