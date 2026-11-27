"""PostgreSQL deadline policy and immutable handoff regression tests."""
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from django.db import close_old_connections, connection, connections
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

from foundation.attempt_answers import response_digest
from foundation.deadlines import LEASE, due_drafts, finalize
from foundation.errors import ServiceError
from foundation.models import Artifact, AssessmentAttempt, AssessmentRelease, AuditEvent, Principal
from foundation.services import change_enrollment, provision_member

from .test_artifacts import fixture_uploads, private
from .test_attempts import answer, attempt_url, complete, owner, practice, save_http, submit_http
from .test_authoring import sign
from .test_constraints import rejected
from .test_delivery import act, delivered, schedule, source, verify_goldens


def start_at_deadline(release, deadline):
    recipient = release.recipients.get(enrollment__principal_id=1001)
    duration = release.duration_seconds
    accommodation = recipient.accommodations.filter(
        effective_at__lte=deadline - timedelta(seconds=duration),
    ).order_by("-effective_at").first()
    if accommodation:
        duration += accommodation.extra_seconds
    with patch("foundation.attempts.timezone.now", return_value=deadline - timedelta(seconds=duration)):
        started = owner(release)
    attempt = AssessmentAttempt.objects.get(pk=started["id"])
    assert attempt.deadline_at == deadline
    return attempt


def typed_answers(release):
    return [{**row, "task_part_id": UUID(row["task_part_id"])} for row in complete(release)]


def wait_until(deadline):
    time.sleep(max(0, (deadline - timezone.now()).total_seconds() + .02))


def reserve(attempt, now=None):
    now = now or timezone.now()
    lease = now + LEASE
    assert due_drafts(now).filter(pk=attempt.pk).update(deadline_check_after=lease) == 1
    return lease


def run(attempt, lease, job_id=None):
    return finalize(attempt.offering_id, attempt.pk, attempt.deadline_at, lease, job_id or uuid4())


def test_equality_blank_missing_and_machine_audit(practice, api):
    learner, _ = sign(api, 1001)
    attempt = start_at_deadline(practice, timezone.now() + timedelta(seconds=1))
    path = attempt_url(practice, attempt.pk)
    assert save_http(learner, path, 1, [answer(practice, "method", "")]).status_code == 200
    assert submit_http(learner, path, 2).status_code == 422
    rows = list(attempt.responses.all())
    digest = response_digest(attempt, rows)
    wait_until(attempt.deadline_at)
    assert learner.get(path).json()["effective_state"] == "expired"
    job = uuid4()
    with patch("foundation.deadlines.timezone.now", return_value=attempt.deadline_at):
        lease = reserve(attempt, attempt.deadline_at)
        assert run(attempt, lease, job) == {"status": "deadline_finalized"}
    attempt.refresh_from_db()
    assert attempt.deadline_finalized_at == attempt.deadline_at
    assert attempt.submitted_at is attempt.submit_request_id is None
    assert attempt.response_digest == digest and attempt.digest_version == 1
    assert [(row.kind, row.value) for row in attempt.responses.all()] == [("short_answer", "")]
    assert run(attempt, lease, job) == {"status": "deadline_finalized"}
    audit = AuditEvent.objects.get(action="attempt.deadline_finalize", target_id=str(attempt.pk))
    assert audit.actor is None and audit.machine_actor == "holon_worker" and audit.request_id == job
    detail = learner.get(path).json()
    assert detail["deadline_status"] == "finalized" and detail["evaluation_status"] == "not_started"
    assert detail["submitted_at"] is None and not detail["can_write"]
    rejected(lambda: AssessmentAttempt.objects.filter(pk=attempt.pk).update(deadline_finalized_at=timezone.now()))


@pytest.mark.parametrize(("status", "reason"), [
    ("closed", None), ("cancelled", "release_ineligible"), ("archived", "release_ineligible"),
    ("revoked", "recipient_revoked"), ("membership", "access_inactive"), ("withdrawn", "access_inactive"),
])
def test_lifecycle_and_entitlement(practice, status, reason):
    attempt = start_at_deadline(practice, timezone.now() - timedelta(seconds=1))
    if status in ("closed", "cancelled", "archived"):
        if status == "archived":
            act(practice.offering, "release.close", practice.pk, expected_revision=practice.revision)
            practice.refresh_from_db()
        action = {"closed": "close", "cancelled": "cancel", "archived": "archive"}[status]
        act(practice.offering, f"release.{action}", practice.pk, expected_revision=practice.revision)
    elif status == "revoked":
        act(practice.offering, "release.revoke", practice.pk, recipient=attempt.recipient_id,
            expected_revision=practice.revision)
    elif status == "membership":
        principal = Principal.objects.get(pk=1001)
        provision_member(principal.pk, principal.normalized_email, principal.display_name, "participant", False)
    else:
        change_enrollment(attempt.enrollment_id, actor=Principal.objects.get(pk=1005),
                          status="withdrawn", reason="Synthetic withdrawal")

    outcome = run(attempt, reserve(attempt))
    attempt.refresh_from_db()
    if reason:
        assert outcome == {"status": "deferred", "reason": reason}
        assert attempt.state == "draft" and attempt.deadline_issue == reason and not attempt.response_digest
        assert not due_drafts(timezone.now()).filter(pk=attempt.pk).exists()
    else:
        assert outcome == {"status": "deadline_finalized"} and attempt.state == "submitted"


def test_captured_policy_survives_release_and_accommodation_changes(practice):
    attempt = start_at_deadline(practice, timezone.now() - timedelta(seconds=1))
    act(practice.offering, "release.update", practice.pk, expected_revision=practice.revision,
        **schedule(practice, duration_seconds=1800, cooldown_seconds=120))
    practice.refresh_from_db()
    act(practice.offering, "release.accommodate", practice.pk, expected_revision=practice.revision,
        recipient=attempt.recipient_id, extra_seconds=30, extra_attempts=1, deadline_extension_seconds=60,
        reason_code="approved_extension")
    before = (attempt.policy_snapshot, attempt.deadline_at, attempt.release_revision_id,
              attempt.accommodation_id, attempt.content_version_id, attempt.section_id)
    lease = reserve(attempt)
    assert finalize(uuid4(), attempt.pk, attempt.deadline_at, lease, uuid4()) == {"status": "identity_mismatch"}
    assert run(attempt, lease + timedelta(seconds=1)) == {"status": "not_due"}
    assert run(attempt, lease) == {"status": "deadline_finalized"}
    attempt.refresh_from_db()
    assert before == (attempt.policy_snapshot, attempt.deadline_at, attempt.release_revision_id,
                      attempt.accommodation_id, attempt.content_version_id, attempt.section_id)


def test_student_write_and_duplicate_finalize_serialize(practice):
    attempt = start_at_deadline(practice, timezone.now() + timedelta(seconds=1))
    owner(practice, "save", attempt.pk, expected_revision=1, schema_version=1, answers=typed_answers(practice))
    wait_until(attempt.deadline_at)
    lease = reserve(attempt)
    barrier = Barrier(3, timeout=5)

    def operate(name):
        close_old_connections()
        try:
            barrier.wait()
            if name == "submit":
                try:
                    owner(practice, "submit", attempt.pk, expected_revision=2)
                except ServiceError:
                    return "rejected"
                return "submitted"
            return run(attempt, lease)["status"]
        finally:
            connections.close_all()

    with ThreadPoolExecutor(3) as pool:
        assert sorted(pool.map(operate, ["submit", "finalize", "finalize"])) == [
            "deadline_finalized", "deadline_finalized", "rejected",
        ]
    assert AuditEvent.objects.filter(target_id=str(attempt.pk), action="attempt.deadline_finalize").count() == 1
    assert attempt.responses.count() == 3


def test_artifact_integrity_preserves_draft_then_machine_retains(private, api):
    root, release = private
    learner, _ = sign(api, 1001)
    attempt = start_at_deadline(release, timezone.now() + timedelta(seconds=2))
    path = attempt_url(release, attempt.pk)
    answers, _ = fixture_uploads(learner, path, release)
    assert save_http(learner, path, 1, answers).status_code == 200
    rows = list(attempt.responses.all())
    expected = response_digest(attempt, rows)
    source = Artifact.objects.filter(attempt=attempt, purpose="source").first()
    object_path = root / source.storage_key
    original = object_path.read_bytes()
    wait_until(attempt.deadline_at)
    lease = reserve(attempt)
    object_path.write_bytes(b"corrupt")
    assert run(attempt, lease) == {"status": "deferred", "reason": "artifact_invalid"}
    assert Artifact.objects.filter(attempt=attempt, state="ready").count() == 4
    object_path.unlink()
    attempt.refresh_from_db()
    assert run(attempt, attempt.deadline_check_after) == {"status": "deferred", "reason": "artifact_unavailable"}
    object_path.write_bytes(original)
    attempt.refresh_from_db()
    assert run(attempt, attempt.deadline_check_after) == {"status": "deadline_finalized"}
    attempt.refresh_from_db()
    assert attempt.digest_version == 2 and attempt.response_digest == expected
    assert Artifact.objects.filter(attempt=attempt, state="retained").count() == 4
    assert AuditEvent.objects.filter(action="artifact.retained", machine_actor="holon_worker").count() == 4
    assert object_path.read_bytes() == original


def test_populated_wp07_upgrade_keeps_both_submission_schemas(private, api):
    _, release = private
    typed = AssessmentRelease.objects.get(release_key="attempt-practice-comp101")
    typed_id = owner(typed)["id"]
    owner(typed, "save", typed_id, expected_revision=1, schema_version=1, answers=typed_answers(typed))
    owner(typed, "submit", typed_id, expected_revision=2)
    learner, _ = sign(api, 1001)
    artifact_id = owner(release)["id"]
    path = attempt_url(release, artifact_id)
    answers, _ = fixture_uploads(learner, path, release)
    assert save_http(learner, path, 1, answers).status_code == 200
    assert submit_http(learner, path, 2).status_code == 200
    fields = ("id", "submitted_at", "response_digest", "digest_version", "submit_request_id")
    before = list(AssessmentAttempt.objects.order_by("id").values(*fields))
    executor = MigrationExecutor(connection)
    heads = executor.loader.graph.leaf_nodes()
    prior = [("foundation", "0015_artifact_guards")]
    try:
        executor.migrate(prior)
        historical_model = executor.loader.project_state(prior).apps.get_model("foundation", "AssessmentAttempt")
        assert list(historical_model.objects.order_by("id").values(*fields)) == before
        MigrationExecutor(connection).migrate(heads)
        assert list(AssessmentAttempt.objects.order_by("id").values(*fields)) == before
        assert AssessmentAttempt.objects.filter(state="submitted", deadline_finalized_at__isnull=True).count() == 2
        assert not MigrationExecutor(connection).migration_plan(heads)
        verify_goldens()
    finally:
        MigrationExecutor(connection).migrate(heads)
