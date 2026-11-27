"""Opt-in tests using the patched Holon outbox and execution receipts."""
from datetime import timedelta
from uuid import uuid4

import pytest
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from foundation.evaluations import JOB, reserve_batch
from foundation.models import AuditEvent, Evaluation

from .test_attempts import practice
from .test_authoring import sign
from .test_delivery import delivered, source
from .test_evaluations import native, submitted
from .test_holon_deadline import SWEEP, post

pytestmark = pytest.mark.skipif(not settings.COMPUTORIUM_EVALUATION_WORKER_ENABLED,
                                 reason="Requires the paired WP09 shared Worker registry.")


def test_atomic_intent_and_adapter_replay(native, api):
    from holon_tasks.django_app.models import JobExecution, TaskOutbox
    from holon_tasks.registry import BY_NAME, QUEUES

    attempt = submitted(native)
    with pytest.raises(RuntimeError):
        with transaction.atomic():
            assert reserve_batch(timezone.now()) == 1
            assert Evaluation.objects.exists() and TaskOutbox.objects.exists()
            raise RuntimeError("rollback synthetic evaluation intent")
    assert not Evaluation.objects.exists() and not TaskOutbox.objects.exists()

    client, _ = sign(api, 1001)
    auth = settings.HOLON_WORKER_TOKEN
    assert BY_NAME[JOB].queue == "computorium" and "computorium" in QUEUES
    sweep = post(client, SWEEP, token=auth)
    assert sweep.json()["result"] == {"reserved": 0, "evaluation_reserved": 1}
    pending = TaskOutbox.objects.get(task_name=JOB)
    assert pending.published_at is None and pending.options["ignore_result"]
    assert post(client, JOB, pending.args, pending.task_id).status_code == 403
    assert post(client, JOB, pending.args, pending.task_id, auth).json()["result"] == {"status": "needs_review"}
    assert post(client, JOB, pending.args, pending.task_id, auth).json()["cached"]
    changed = [*pending.args]
    changed[3] = "0" * 64
    conflict = post(client, JOB, changed, pending.task_id, auth)
    assert conflict.status_code == 409 and conflict.json()["error"] == "job_id_conflict"
    assert JobExecution.objects.get(pk=pending.task_id).status == "completed"
    evaluation = attempt.evaluations.get()
    assert evaluation.parts.count() == 3
    assert AuditEvent.objects.filter(target_id=str(evaluation.pk), action="evaluation.processed").count() == 1


def test_superseded_queue_reservation_retains_one_generation(native, api):
    from holon_tasks.django_app.models import TaskOutbox

    attempt = submitted(native)
    assert reserve_batch(timezone.now()) == 1
    original = TaskOutbox.objects.get()
    assert reserve_batch(timezone.now() + timedelta(minutes=3)) == 1
    current = TaskOutbox.objects.exclude(pk=original.pk).get()
    client, _ = sign(api, 1001)
    auth = settings.HOLON_WORKER_TOKEN
    assert post(client, JOB, original.args, original.task_id, auth).json()["result"] == {"status": "stale_reservation"}
    assert post(client, JOB, current.args, current.task_id, auth).json()["result"] == {"status": "needs_review"}
    assert attempt.evaluations.count() == 1
    signed = list(current.args)
    signed[0] = str(uuid4())
    assert post(client, JOB, signed, current.task_id, auth).status_code == 409
