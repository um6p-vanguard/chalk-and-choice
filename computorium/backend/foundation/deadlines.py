"""Institutional deadline transitions. Worker transport lives in the shared adapter."""
from datetime import timedelta
from time import monotonic

from django.db import transaction
from django.db.models import Q
from django.db.models.functions import Coalesce
from django.utils import timezone

from .artifact_storage import storage
from .artifacts import SLOTS, binding_values, integrity_tokens, referenced, retain, stream_for
from .attempt_answers import response_digest
from .attempt_models import AssessmentAttempt
from .attempts import EXISTING_WRITES, receipt
from .delivery_models import AssessmentRelease, ReleaseRecipient
from .errors import ServiceError
from .models import AuditEvent, CourseOffering, Enrollment, EnrollmentPeriod, Principal, ServiceMembership

MACHINE = "holon_worker"
SWEEP_LIMIT = 16
LEASE = timedelta(minutes=2)
ACCESS_RECHECK = timedelta(minutes=15)
ARTIFACT_CHECK_SECONDS = 12


def due_drafts(now):
    return AssessmentAttempt.objects.filter(state="draft").alias(
        check_at=Coalesce("deadline_check_after", "deadline_at"),
    ).filter(check_at__lte=now).order_by("check_at", "id")


def reference_proof(attempt):
    artifacts = referenced(attempt.responses.select_related(*SLOTS)).values()
    if not artifacts:
        return set(), ""
    try:
        backend = storage()
        stop_at = monotonic() + ARTIFACT_CHECK_SECONDS
        for artifact in artifacts:
            if monotonic() >= stop_at:
                return None, "artifact_unavailable"
            if artifact.state != "ready":
                return None, "artifact_invalid"
            with stream_for(artifact, backend):
                pass
    except ServiceError as exc:
        return None, "artifact_invalid" if exc.get_codes() == "artifact_integrity" else "artifact_unavailable"
    return integrity_tokens(artifacts), ""


def check_candidate(query, expected_deadline, lease):
    attempt = query.first()
    if attempt is None or attempt.deadline_at != expected_deadline:
        return None, {"status": "identity_mismatch"}
    if attempt.state == "submitted":
        status = "deadline_finalized" if attempt.deadline_finalized_at else "already_submitted"
        return None, {"status": status}
    if attempt.deadline_at > timezone.now() or attempt.deadline_check_after != lease:
        return None, {"status": "not_due"}
    return attempt, None


def prepare_finalization(offering_id, attempt_id, deadline, lease):
    query = AssessmentAttempt.objects.filter(offering_id=offering_id, pk=attempt_id)
    attempt, outcome = check_candidate(query.select_related("release", "recipient"), deadline, lease)
    if outcome:
        return attempt, outcome, None, ""
    proof, issue = (None, "") if (
        attempt.release.status not in EXISTING_WRITES or attempt.recipient.revoked_at
    ) else reference_proof(attempt)
    return attempt, None, proof, issue


def finalize(offering_id, attempt_id, deadline, lease, job_id, *, prepared=None):
    if prepared is None:
        prepared = prepare_finalization(offering_id, attempt_id, deadline, lease)
    attempt, outcome, proof, issue = prepared
    if outcome:
        return outcome
    query = AssessmentAttempt.objects.filter(offering_id=offering_id, pk=attempt_id)
    return commit_finalization(query, attempt, deadline, lease, job_id, proof, issue)


def defer(attempt, issue, now, delay):
    AssessmentAttempt.objects.filter(pk=attempt.pk, offering_id=attempt.offering_id).update(
        deadline_check_after=now + delay, deadline_issue=issue,
    )
    return {"status": "deferred", "reason": issue}


@transaction.atomic
def commit_finalization(query, candidate, deadline, lease, job_id, proof, issue):
    # Same order as learner writes and enrollment/access mutations. The sweep locks
    # attempts only. Object I/O was completed before the first academic row lock.
    principal_id = Enrollment.objects.values_list("principal_id", flat=True).get(
        pk=candidate.enrollment_id, offering_id=candidate.offering_id,
    )
    principal = Principal.objects.select_for_update(no_key=True).get(pk=principal_id)
    member = ServiceMembership.objects.select_for_update().filter(principal=principal).first()
    offering = CourseOffering.objects.select_for_update(no_key=True).get(pk=candidate.offering_id)
    release = AssessmentRelease.objects.select_for_update().get(pk=candidate.release_id, offering=offering)
    recipient = ReleaseRecipient.objects.select_for_update().get(
        pk=candidate.recipient_id, offering=offering, release=release, enrollment_id=candidate.enrollment_id,
    )
    enrollment = Enrollment.objects.select_for_update().get(
        pk=recipient.enrollment_id, offering=offering, principal=principal,
    )
    period = EnrollmentPeriod.objects.select_for_update().filter(
        enrollment=enrollment, offering=offering, status="active",
        valid_from__lte=timezone.now(),
    ).filter(Q(valid_until__isnull=True) | Q(valid_until__gt=timezone.now())).first()
    attempt, outcome = check_candidate(query.select_for_update(), deadline, lease)
    if outcome:
        return outcome

    now = timezone.now()
    if release.status not in EXISTING_WRITES:
        return defer(attempt, "release_ineligible", now, ACCESS_RECHECK)
    if recipient.revoked_at is not None:
        return defer(attempt, "recipient_revoked", now, ACCESS_RECHECK)
    if (not principal.local_active or member is None or member.status != "active" or enrollment.status != "active"
            or period is None or (period.valid_until is not None and period.valid_until <= now)):
        return defer(attempt, "access_inactive", now, ACCESS_RECHECK)

    rows = list(attempt.responses.select_related(*SLOTS, "task_part__question_version"))
    artifacts = referenced(rows).values()
    if issue:
        return defer(attempt, issue, now, LEASE)
    if integrity_tokens(artifacts) != proof:
        return defer(attempt, "snapshot_changed", now, LEASE)
    for row in rows:
        if row.source_artifact_id or row.artifact_id:
            try:
                binding_values(attempt, row.task_part, row.value)
            except ServiceError:
                return defer(attempt, "artifact_invalid", now, LEASE)

    attempt.state = "submitted"
    attempt.revision += 1
    attempt.deadline_finalized_at = now
    attempt.deadline_check_after = None
    attempt.deadline_issue = ""
    attempt.digest_version = 2 if artifacts else 1
    attempt.response_digest = response_digest(attempt, rows)
    attempt.save(update_fields=[
        "state", "revision", "deadline_finalized_at", "deadline_check_after", "deadline_issue",
        "digest_version", "response_digest", "updated_at",
    ])
    retain(attempt, artifacts, machine_actor=MACHINE, request_id=job_id)
    AuditEvent.objects.create(
        machine_actor=MACHINE, offering=offering, course_id=offering.course_id,
        action="attempt.deadline_finalize", target_type="AssessmentAttempt", target_id=str(attempt.pk),
        reason="Captured deadline reached.", request_id=job_id, changes={"result": receipt(attempt)},
    )
    return {"status": "deadline_finalized"}
