"""Fixed Computorium operations exported by the shared Holon registry."""
from uuid import NAMESPACE_URL, UUID, uuid5

from django.conf import settings
from django.db import connection
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from holon_tasks.django_app.producer import HolonTask

from config.celery import app

from .deadlines import LEASE, SWEEP_LIMIT, due_drafts, finalize, prepare_finalization
from .deadline_schedule import SWEEP
from .evaluations import JOB, execute_job, job_identity, reserve_batch

FINALIZE = "holon.computorium.finalize_attempt.v1"


def attempt_job_id(offering_id, attempt_id, lease):
    return uuid5(NAMESPACE_URL, f"{FINALIZE}:{offering_id}:{attempt_id}:{lease.isoformat()}")


def prepare_deadline_job(job):
    if len(job.args) != 4 or job.kwargs:
        return None
    offering_id, attempt_id, deadline_at, lease_until = job.args
    try:
        offering, attempt = UUID(offering_id), UUID(attempt_id)
        deadline, lease = parse_datetime(deadline_at), parse_datetime(lease_until)
    except (AttributeError, TypeError, ValueError):
        return None
    if not deadline or not lease or timezone.is_naive(deadline) or timezone.is_naive(lease):
        return None
    job_id = attempt_job_id(offering, attempt, lease)
    if str(job_id) != job.job_id:
        return None
    return (offering, attempt, deadline, lease, job_id), prepare_finalization(offering, attempt, deadline, lease)


@app.task(name=FINALIZE, base=HolonTask, bind=True, typing=False)
def finalize_attempt(self, *args, **kwargs):
    prepared = self.request.holon_prepared
    if prepared is None:
        return {"status": "invalid_identity"}
    identity, proof = prepared
    return finalize(*identity, prepared=proof)


@app.task(name=SWEEP, base=HolonTask)
def sweep_expired_attempts():
    if not connection.in_atomic_block:
        raise RuntimeError("Deadline sweeps require the atomic owner adapter.")
    now = timezone.now()
    lease = now + LEASE
    drafts = list(due_drafts(now).select_for_update(skip_locked=True)[:SWEEP_LIMIT])
    for attempt in drafts:
        due_drafts(now).filter(pk=attempt.pk, offering_id=attempt.offering_id).update(deadline_check_after=lease)
        finalize_attempt.apply_async(
            args=(str(attempt.offering_id), str(attempt.pk), attempt.deadline_at.isoformat(), lease.isoformat()),
            task_id=str(attempt_job_id(attempt.offering_id, attempt.pk, lease)),
            publish_on_commit=False, ignore_result=True, time_limit=55, soft_time_limit=50,
        )
    result = {"reserved": len(drafts)}
    if settings.COMPUTORIUM_EVALUATION_WORKER_ENABLED:
        result["evaluation_reserved"] = reserve_batch(now)
    return result


@app.task(name=JOB, base=HolonTask, bind=True, typing=False)
def evaluate_submission(self, *args, **kwargs):
    if not settings.COMPUTORIUM_EVALUATION_WORKER_ENABLED:
        return {"status": "disabled"}
    if len(args) != 6 or kwargs or not all(isinstance(value, str) for value in args):
        return {"status": "invalid_identity"}
    offering, attempt, evaluation, response, checksum, lease = args
    try:
        offering_id, attempt_id, evaluation_id = UUID(offering), UUID(attempt), UUID(evaluation)
        lease_until = parse_datetime(lease)
    except ValueError:
        return {"status": "invalid_identity"}
    if not lease_until or timezone.is_naive(lease_until):
        return {"status": "invalid_identity"}
    job_id = job_identity(evaluation_id, lease_until)
    if self.request.id != str(job_id):
        return {"status": "invalid_identity"}
    return {"status": execute_job(offering_id, attempt_id, evaluation_id, response, checksum, lease_until, job_id)}
