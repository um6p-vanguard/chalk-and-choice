"""Owner-side native evaluation and bounded reconciliation of frozen submissions."""
from datetime import timedelta
from uuid import NAMESPACE_URL, uuid5

from django.db import transaction
from django.db.models import Exists, OuterRef, Q
from django.utils import timezone

from .artifact_policy import ARTIFACT_KINDS
from .artifacts import SLOTS, referenced
from .attempt_answers import response_digest
from .content_contracts import digest, question
from .errors import ServiceError
from .evaluation_models import Evaluation, EvaluationPart, FINISHED_STATES, PENDING_STATES
from .evaluation_rules import AUTO_KINDS, RULE_VERSION, FrozenInputError, grade
from .models import AuditEvent
from .submission_handoff import evaluation_identity, submitted_attempts

MACHINE = "native_evaluator"
JOB = "holon.computorium.evaluate_submission.v1"
LEASE = timedelta(minutes=2)
BATCH_SIZE = 8
MAX_PAGE_SIZE = 50


def frozen_digest(attempt):
    return digest({
        "schema_version": 1, "rule": RULE_VERSION,
        "attempt_id": str(attempt.pk), "offering_id": str(attempt.offering_id),
        "release_id": str(attempt.release_id), "release_revision_id": str(attempt.release_revision_id),
        "manifest_version": attempt.manifest_version, "digest_version": attempt.digest_version,
        "content_version_id": str(attempt.content_version_id), "content_digest": attempt.content_version.digest,
        "assessment_version_id": str(attempt.assessment_version_id), "assessment_digest": attempt.assessment_version.digest,
        "response_digest": attempt.response_digest,
    })


def locked_submissions():
    return submitted_attempts().select_for_update(no_key=True, of=("self",)).select_related(
        "assessment_version", "content_version", "offering",
    )


def unevaluated(after=None):
    return submitted_attempts(after).filter(~Exists(Evaluation.objects.filter(attempt_id=OuterRef("pk"))))


def candidates(after=None, now=None):
    now = now or timezone.now()
    any_generation = Evaluation.objects.filter(attempt_id=OuterRef("pk"))
    retryable = any_generation.filter(state__in=PENDING_STATES, replacement__isnull=True).filter(
        Q(lease_until__isnull=True) | Q(lease_until__lte=now),
    )
    return submitted_attempts(after).filter(~Exists(any_generation) | Exists(retryable))


def latest(attempt):
    return attempt.evaluations.order_by("-generation").first()


def create_generation(attempt, *, previous=None, actor=None, request_id=None, reason="", fingerprint="", result=None):
    """The caller holds the attempt lock until creation, audit and intent commit."""
    generation = previous.generation + 1 if previous else 1
    pk = evaluation_identity(attempt.pk, generation)
    event_id = request_id or pk
    evaluation = Evaluation.objects.create(
        pk=pk, attempt=attempt, offering=attempt.offering, generation=generation,
        supersedes=previous, initiator=actor, machine_actor="" if actor else MACHINE,
        request_id=event_id, rule_version=RULE_VERSION,
        response_digest=attempt.response_digest, input_digest=frozen_digest(attempt),
    )
    AuditEvent.objects.create(
        actor=actor, machine_actor=evaluation.machine_actor, offering=attempt.offering,
        course_id=attempt.offering.course_id, action="evaluation.requested", target_type="Evaluation", target_id=str(pk),
        request_id=event_id, reason=reason or "Frozen submission discovered.",
        changes={"generation": generation, "input_digest": evaluation.input_digest, "fingerprint": fingerprint, "result": result},
    )
    return evaluation


def write_progress(evaluation, **fields):
    for field, value in fields.items():
        setattr(evaluation, field, value)
    evaluation.revision += 1
    evaluation.save(update_fields=[*fields, "revision", "updated_at"])


def expected_parts(attempt, evaluation):
    rows = list(attempt.responses.select_related(*SLOTS))
    if (evaluation.rule_version != RULE_VERSION or evaluation.response_digest != attempt.response_digest
            or evaluation.input_digest != frozen_digest(attempt)
            or response_digest(attempt, rows) != attempt.response_digest
            or (2 if referenced(rows) else 1) != attempt.digest_version):
        raise FrozenInputError("Frozen submission inputs do not match")
    if any(artifact.state != "retained" for artifact in referenced(rows).values()):
        raise FrozenInputError("A submitted artifact is no longer retained")

    answers = {row.task_part_id: row for row in rows}
    tasks = attempt.assessment_version.parts.select_related("question_version").order_by("position", "id")
    results = []
    for part in tasks:
        row = answers.pop(part.pk, None)
        frozen_question = part.question_version
        if row and frozen_question.kind != row.kind:
            raise FrozenInputError("Response kind does not match its pinned question")
        if frozen_question.marking_contract["evaluation"] == "automatic" and frozen_question.kind in AUTO_KINDS:
            question(frozen_question.kind, frozen_question.prompt, frozen_question.response_schema,
                     frozen_question.public_content, frozen_question.marking_contract, publishing=True)
        if row and row.kind in ARTIFACT_KINDS:
            value = None  # The artifact stays inert. Its immutable references are checked above.
        else:
            value = row.value if row else None
        outcome, score, criteria = grade(
            frozen_question.kind, frozen_question.response_schema, frozen_question.public_content,
            frozen_question.marking_contract, part.rubric["criteria"], part.max_score,
            value, present=row is not None,
        )
        results.append(EvaluationPart(
            offering=attempt.offering, evaluation=evaluation, task_part=part, response=row,
            outcome=outcome, score=score, max_score=part.max_score, criterion_results=criteria,
        ))
    if answers or not results:
        raise FrozenInputError("Unexpected frozen response set")
    return results


def complete(attempt, evaluation, correlation_id=None):
    if evaluation.state in FINISHED_STATES:
        return evaluation.state
    try:
        results = expected_parts(attempt, evaluation)
    except (FrozenInputError, ValueError, TypeError, KeyError, ServiceError):
        write_progress(evaluation, state="operational_failure", lease_until=timezone.now() + LEASE,
                       failure_code="frozen_input_unavailable")
        action = "evaluation.deferred"
    else:
        EvaluationPart.objects.bulk_create(results)
        state = "needs_review" if any(row.score is None for row in results) else "complete"
        write_progress(evaluation, state=state, finished_at=timezone.now(), failure_code="", lease_until=None)
        action = "evaluation.processed"
    AuditEvent.objects.create(
        machine_actor=MACHINE, offering=attempt.offering, course_id=attempt.offering.course_id,
        action=action, target_type="Evaluation", target_id=str(evaluation.pk),
        request_id=correlation_id or evaluation.pk,
        changes={"state": evaluation.state, "input_digest": evaluation.input_digest},
    )
    return evaluation.state


def job_identity(evaluation_id, lease):
    return uuid5(NAMESPACE_URL, f"{JOB}:{evaluation_id}:{lease.isoformat()}")


def queue(evaluation, now):
    from .worker_tasks import evaluate_submission

    lease = now + LEASE
    write_progress(evaluation, lease_until=lease)
    evaluate_submission.apply_async(
        args=(str(evaluation.offering_id), str(evaluation.attempt_id), str(evaluation.pk),
              evaluation.response_digest, evaluation.input_digest, lease.isoformat()),
        task_id=str(job_identity(evaluation.pk, lease)), publish_on_commit=False, ignore_result=True,
        time_limit=25, soft_time_limit=20,
    )


@transaction.atomic
def reserve_batch(now, limit=BATCH_SIZE):
    ids = candidates(now=now).values("pk")
    rows = list(locked_submissions().filter(pk__in=ids).select_for_update(
        no_key=True, of=("self",), skip_locked=True,
    )[:limit])
    reserved = 0
    for attempt in rows:
        evaluation = latest(attempt) or create_generation(attempt)
        if evaluation.state in PENDING_STATES and (evaluation.lease_until is None or evaluation.lease_until <= now):
            queue(evaluation, now)
            reserved += 1
    return reserved


@transaction.atomic
def execute_job(offering_id, attempt_id, evaluation_id, response, checksum, lease, job_id):
    attempt = locked_submissions().filter(pk=attempt_id, offering_id=offering_id).first()
    if attempt is None:
        return "identity_mismatch"
    evaluation = latest(attempt)
    if (evaluation is None or evaluation.pk != evaluation_id or evaluation.response_digest != response
            or evaluation.input_digest != checksum):
        return "identity_mismatch"
    if evaluation.state in FINISHED_STATES:
        return evaluation.state
    if evaluation.lease_until != lease:
        return "stale_reservation"
    return complete(attempt, evaluation, job_id)


@transaction.atomic
def reconcile_one(attempt_id):
    attempt = locked_submissions().get(pk=attempt_id)
    evaluation = latest(attempt) or create_generation(attempt)
    return complete(attempt, evaluation)
