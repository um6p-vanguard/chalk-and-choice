"""Learner entitlement, server-clock gates and audited attempt commands."""
import hashlib
import json
from datetime import timedelta

from django.core.serializers.json import DjangoJSONEncoder
from django.db import transaction
from django.db.models import Exists, OuterRef, Q
from django.db.models.functions import Now
from django.utils import timezone
from rest_framework.exceptions import NotFound

from .administration import missing, revision
from .artifact_policy import ARTIFACT_KINDS, available
from .artifacts import SLOTS, binding_values, integrity_tokens, prepare_submission, referenced, retain
from .attempt_answers import SUPPORTED, answer_value, invalid, response_digest
from .attempt_models import AssessmentAttempt, AttemptResponse
from .delivery import effective_policy, eligible_periods
from .delivery_models import AssessmentRelease, ReleaseRecipient, ReleaseRevision
from .errors import ServiceError
from .models import AuditEvent, CourseOffering, Enrollment, Principal, ServiceMembership

READ_ONLY_RELEASES = ("cancelled", "archived")
EXISTING_WRITES = ("scheduled", "open", "closed")


def conflict(code, message):
    raise ServiceError(code, message, 409)


def learner_recipients(principal):
    # The catalogue continues to hide cancellation. A direct owned URL can show retained work.
    periods = eligible_periods().filter(enrollment__principal=principal)
    attempts = AssessmentAttempt.objects.filter(recipient_id=OuterRef("pk"))
    return ReleaseRecipient.objects.filter(
        enrollment_id__in=periods.values("enrollment_id"), revoked_at__isnull=True,
        release__status__in=(*EXISTING_WRITES, *READ_ONLY_RELEASES),
    ).filter(Q(release__visible_from__lte=Now()) | Exists(attempts)).select_related(
        "release__offering__course", "release__assessment_version", "release__content_binding__content_version"
    )


def learner_recipient(principal, release_id):
    return missing(learner_recipients(principal), release_id=release_id)


def resolve_locked(principal, release_id):
    # Match existing delivery/academic command lock order. Recheck eligibility after waiting.
    member = ServiceMembership.objects.select_for_update().filter(principal=principal, status="active").first()
    if member is None:
        raise ServiceError("service_access_required", "Your account has no active service access.", 403)
    tentative = learner_recipient(principal, release_id)
    CourseOffering.objects.select_for_update(no_key=True).get(pk=tentative.offering_id)
    release = missing(AssessmentRelease.objects.select_for_update(of=("self",)).select_related(
        "offering__course", "assessment_version", "content_binding__content_version"
    ), pk=release_id, offering_id=tentative.offering_id)
    recipient = missing(ReleaseRecipient.objects.select_for_update(), pk=tentative.pk, release=release, revoked_at__isnull=True)
    enrollment = missing(Enrollment.objects.select_for_update(), pk=recipient.enrollment_id, principal=principal, status="active")
    period = missing(eligible_periods(release.offering).select_for_update(of=("self",)), enrollment=enrollment)
    if release.status == "draft" or (release.visible_from > timezone.now() and not recipient.attempts.exists()):
        raise NotFound("Resource not found.")
    return release, recipient, period


def part_rows(release):
    return list(release.assessment_version.parts.select_related("question_version").order_by("position", "id"))


def attempt_state(attempt, release, now):
    if attempt.state == "submitted":
        return "submitted"
    if release.status in READ_ONLY_RELEASES:
        return release.status
    return "expired" if now >= attempt.deadline_at else "draft"


def part_supported(part):
    return part.question_version.kind in SUPPORTED or available(part.question_version)


def gate(release, recipient, latest, parts, now):
    policy, accommodation = effective_policy(release, recipient, now)
    if latest and attempt_state(latest, release, now) == "draft":
        return "resume", policy, accommodation, None
    if policy["window"] != "open":
        return policy["window"], policy, accommodation, None
    if any(not part_supported(part) for part in parts):
        return "unsupported", policy, accommodation, None
    if latest and latest.number >= policy["attempt_limit"]:
        return "attempt_limit", policy, accommodation, None
    if latest:
        retry_at = (latest.submitted_at or latest.deadline_at) + timedelta(seconds=release.cooldown_seconds)
        if now < retry_at:
            return "cooldown", policy, accommodation, retry_at
    return "start", policy, accommodation, None


def clock_values(release, policy, now):
    duration = policy["duration_seconds"]
    closes_at = policy["closes_at"]
    deadline = min(closes_at, now + timedelta(seconds=duration)) if duration is not None else closes_at
    return deadline, {
        "schema_version": 1,
        "release_status": release.status,
        "visible_from": release.visible_from.isoformat(),
        "opens_at": release.opens_at.isoformat(),
        "effective_closes_at": closes_at.isoformat(),
        "effective_duration_seconds": duration,
        "attempt_limit": policy["attempt_limit"],
        "cooldown_seconds": release.cooldown_seconds,
        "grade_policy": release.grade_policy,
        "feedback_at": release.feedback_at.isoformat() if release.feedback_at else None,
    }


def start(release, recipient, period, request_id, now):
    latest = recipient.attempts.order_by("-number").first()
    state, policy, accommodation, _ = gate(release, recipient, latest, part_rows(release), now)
    if state == "resume":
        return latest, False
    if state != "start":
        conflict(state, {
            "unsupported": "This assessment includes a question type unavailable for submission.",
            "attempt_limit": "You have used the allowed number of attempts.",
            "cooldown": "Wait until the release cooldown ends.",
            "cancelled": "This release was cancelled.",
        }.get(state, "This release is not open for new attempts."))
    deadline, snapshot = clock_values(release, policy, now)
    content = release.content_binding.content_version
    attempt = AssessmentAttempt.objects.create(
        offering_id=release.offering_id, release=release, recipient=recipient, enrollment_id=recipient.enrollment_id,
        section_id=period.section_id, content_version=content, assessment_version_id=release.assessment_version_id,
        manifest_version=content.manifest_version, accommodation=accommodation,
        release_revision=ReleaseRevision.objects.get(release=release, number=release.revision),
        number=latest.number+1 if latest else 1, started_at=now, deadline_at=deadline,
        policy_snapshot=snapshot, start_request_id=request_id,
    )
    return attempt, True


def ensure_writable(attempt, release, now):
    if attempt.state == "submitted":
        conflict("submitted", "This attempt has already been submitted.")
    if release.status not in EXISTING_WRITES:
        conflict(release.status, "This release is read-only.")
    if now >= attempt.deadline_at:
        conflict("expired", "The captured deadline for this attempt has passed.")


def save(attempt, release, data):
    parts = {part.pk: part for part in part_rows(release)}
    entries = data["answers"]
    if len({item["task_part_id"] for item in entries}) != len(entries):
        invalid("Include each task part once in a save batch.")
    values = {}
    for item in entries:
        pk = item["task_part_id"]
        if pk not in parts:
            raise NotFound("Resource not found.")
        question = parts[pk].question_version
        if item.get("clear"):
            values[pk] = None
        else:
            if question.kind in ARTIFACT_KINDS:
                bindings = binding_values(attempt, parts[pk], item["value"])
                values[pk] = {
                    "kind": question.kind, "text_value": None, "numeric_value": None, "structured_value": None,
                    **{slot: bindings.get(slot) for slot in SLOTS},
                }
                continue
            answer = answer_value(question, item["value"])
            values[pk] = {
                "kind": question.kind,
                "text_value": answer if question.kind == "short_answer" else None,
                "numeric_value": answer if question.kind == "numeric" else None,
                "structured_value": answer if question.kind not in ("short_answer", "numeric") else None,
            }
    attempt.revision += 1
    attempt.save(update_fields=["revision", "updated_at"])
    for pk, value in values.items():
        if value is None:
            attempt.responses.filter(task_part_id=pk).delete()
        else:
            attempt.responses.update_or_create(
                task_part_id=pk, defaults={
                    **value, "offering_id": attempt.offering_id, "revision": attempt.revision,
                },
            )


def submit(attempt, release, request_id, now, verified):
    rows = list(attempt.responses.select_related(*SLOTS))
    artifacts = referenced(rows).values()
    if integrity_tokens(artifacts) != verified:
        conflict("artifact_revision_conflict", "The saved artifacts changed during verification. Refresh and retry.")
    answers = {row.task_part_id: row for row in rows}
    for part in part_rows(release):
        row = answers.get(part.pk)
        if part.required and (row is None or (row.kind == "short_answer" and not row.value.strip())):
            invalid("Answer every required question before submitting.")
        if row is not None:
            if row.kind in ARTIFACT_KINDS:
                binding_values(attempt, part, row.value)
                continue
            normalized = answer_value(part.question_version, row.value)
            if normalized != row.value or row.kind != part.question_version.kind:
                invalid("Refresh and save responses in the published format before submitting.")
    attempt.revision += 1
    attempt.state = "submitted"
    attempt.submitted_at = now
    attempt.digest_version = 2 if artifacts else 1
    attempt.response_digest = response_digest(attempt, rows)
    attempt.submit_request_id = request_id
    attempt.save(update_fields=["revision", "state", "submitted_at", "digest_version", "response_digest", "submit_request_id", "updated_at"])
    retain(attempt, artifacts)


def receipt(attempt):
    return {
        "id": str(attempt.pk), "number": attempt.number, "revision": attempt.revision, "state": attempt.state,
        "started_at": attempt.started_at.isoformat(), "deadline_at": attempt.deadline_at.isoformat(),
        "submitted_at": attempt.submitted_at.isoformat() if attempt.submitted_at else None,
        **({"deadline_finalized_at": attempt.deadline_finalized_at.isoformat()} if attempt.deadline_finalized_at else {}),
        "response_digest": attempt.response_digest, "digest_version": attempt.digest_version, "policy_snapshot": attempt.policy_snapshot,
        "evaluation_status": "not_started" if attempt.state == "submitted" else None,
    }


def attempt_command(actor, release_id, operation, data, attempt_id=None):
    verified = prepare_submission(actor, release_id, attempt_id, data) if operation == "submit" else set()
    return commit_attempt(actor, release_id, operation, data, attempt_id, verified)


@transaction.atomic
def commit_attempt(actor, release_id, operation, data, attempt_id, verified):
    principal = Principal.objects.select_for_update(no_key=True).filter(pk=actor.pk, local_active=True).first()
    if principal is None:
        raise ServiceError("service_access_required", "Your account has no active service access.", 403)
    release, recipient, period = resolve_locked(principal, release_id)
    if attempt_id is not None:
        attempt = missing(recipient.attempts.select_for_update(), pk=attempt_id, release=release)
    wire = json.dumps([operation, release_id, attempt_id, data], cls=DjangoJSONEncoder, sort_keys=True, allow_nan=False)
    fingerprint = hashlib.sha256(wire.encode()).hexdigest()
    request_id = data["request_id"]
    prior = AuditEvent.objects.filter(actor=principal, request_id=request_id).first()
    if prior:
        if prior.changes.get("fingerprint") != fingerprint:
            conflict("request_conflict", "The request ID was already used for a different operation.")
        return prior.changes["result"]

    now = timezone.now()
    category = operation
    if operation == "start":
        attempt, created = start(release, recipient, period, request_id, now)
        category = "start" if created else "resume"
    else:
        ensure_writable(attempt, release, now)
        revision(attempt, data["expected_revision"])
        if operation == "save":
            save(attempt, release, data)
        elif operation == "submit":
            submit(attempt, release, request_id, now, verified)
        else:
            raise ValueError("Unknown attempt operation.")
    result = receipt(attempt)
    AuditEvent.objects.create(
        actor=principal, course_id=release.offering.course_id, offering_id=release.offering_id,
        target_type="AssessmentAttempt", target_id=str(attempt.pk), action=f"attempt.{category}",
        reason={"start": "Learner started assigned assessment.", "resume": "Learner resumed assigned assessment.",
                "save": "Learner saved draft revision.", "submit": "Learner confirmed submission."}[category],
        request_id=request_id, changes={"fingerprint": fingerprint, "result": result},
    )
    return result
