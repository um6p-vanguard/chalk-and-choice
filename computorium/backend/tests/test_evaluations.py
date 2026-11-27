import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from decimal import Decimal
from io import StringIO
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from django.core.management import call_command
from django.db import connection, connections
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

from foundation.attempt_answers import response_digest
from foundation.evaluation_feedback import learner_feedback
from foundation.evaluation_rules import FrozenInputError, choices, grade, numeric, short_answer
from foundation.evaluations import reconcile_one, unevaluated
from foundation.models import (
    Artifact, AssessmentAttempt, AssessmentRelease, AuditEvent, CurriculumAuthorGrant, Evaluation,
    EvaluationPart, MentorAssignment, Principal, ReviewDecision, TeachingAssignment,
)
from foundation.services import change_enrollment, provision_member

from .conftest import identity
from .test_artifacts import fixture_uploads, private
from .test_attempts import answer, attempt_url, owner, practice, save_http, start_http, submit_http
from .test_authoring import sign
from .test_constraints import rejected
from .test_deadline_finalization import reserve, run, start_at_deadline, wait_until
from .test_delivery import act, delivered, schedule, source, verify_goldens

ROOT = "/computorium-api/api/v1/reviews/"


@pytest.fixture
def native(practice):
    call_command("seed_evaluation_demo", feedback_seconds=20)
    return AssessmentRelease.objects.get(release_key="evaluation-practice-comp101")


def submitted(release):
    ident = owner(release)["id"]
    answers = [answer(release, "numeric", "0.005"), answer(release, "concept", ["criterion-b"]),
               answer(release, "method", "Verify the residual at each iteration.")]
    for row in answers:
        row["task_part_id"] = UUID(row["task_part_id"])
    owner(release, "save", ident, expected_revision=1, schema_version=1, answers=answers)
    owner(release, "submit", ident, expected_revision=2)
    return AssessmentAttempt.objects.get(pk=ident)


def evaluated(native):
    attempt = submitted(native)
    assert reconcile_one(attempt.pk) == "needs_review"
    evaluation = attempt.evaluations.get()
    return attempt, evaluation, evaluation.parts.get(task_part__part_key="method")


def review_url(part):
    return f"{ROOT}parts/{part.pk}/"


def decision(client, part, *, revision=1, action="accept", key=None, **extra):
    payload = {"request_id": str(uuid4()), "reason": "Synthetic review evidence", "action": action,
               "criterion_key": key, "expected_revision": revision, **extra}
    return client.post(review_url(part), payload, format="json")


@pytest.mark.parametrize(("expected", "actual", "atol", "rtol", "result"), [
    ("0", "-0.000000000001", "0.000000000001", "1", 1),
    ("-10", "-11.1", "0.1", "0.1", 1),
    ("-10", "-11.100000000001", "0.1", "0.1", 0),
    ("0", "0.000000000002", "0.000000000001", "1", 0),
    ("0", "NaN", "0", "0", None),
    ("0", "Infinity", "0", "0", None),
])
def test_numeric_boundaries(expected, actual, atol, rtol, result):
    assert numeric({"format": "decimal", "units": "m"}, {
        "comparison": "tolerance", "answer": expected, "atol": atol, "rtol": rtol,
    }, actual) == result


def test_exact_and_declared_short_answer_normalization():
    assert numeric({"format": "exact"}, {"comparison": "exact", "answer": "0.1"}, "0.1000") == 1
    with pytest.raises(FrozenInputError):
        numeric({"format": "decimal"}, {"comparison": "exact", "answer": "0.1", "atol": "1"}, "0.1")
    assert short_answer({"max_length": 20}, {"normalization": "trim_casefold", "answers": ["Straße"]}, " STRASSE ") == 1
    assert short_answer({"max_length": 20}, {"normalization": "exact", "answers": ["Straße"]}, " STRASSE ") == 0


def test_choice_policies_bounds_and_multi_criterion():
    schema = {"min_choices": 1, "max_choices": 3}
    public = {"choices": [{"id": key} for key in ("a", "b", "c")]}
    key = {"correct_ids": ["a", "b"], "partial_credit": "proportional_no_penalty"}
    assert choices("multi_select", schema, public, key, ["a", "c"]) == Decimal(".5")
    assert choices("multi_select", schema, public, key, ["b", "c", "a"]) == 1
    assert choices("multi_select", schema, public, key, ["c"]) == 0
    for invalid in ([], ["a", "a"], ["missing"], ["a", "b", "c", "d"]):
        assert choices("multi_select", schema, public, key, invalid) is None
    key["partial_credit"] = "all_or_nothing"
    assert choices("multi_select", schema, public, key, ["a", "b", "c"]) == 0
    assert choices("multi_select", schema, public, key, ["b", "a"]) == 1
    key["evaluation"] = "automatic"
    _, score, criteria = grade("multi_select", schema, public, key, [
        {"key": "a", "evaluation": "automatic"}, {"key": "b", "evaluation": "automatic"},
    ], Decimal(2), ["a", "b"], present=True)
    assert score is None and all(value["score"] is None for value in criteria.values())
    for kind in ("code_script", "code_function", "code_class", "structured", "plot_artifact", "file_artifact"):
        with pytest.raises(FrozenInputError):
            grade(kind, {}, {}, {"evaluation": "automatic"}, [], Decimal(1), None, present=False)


def test_golden_provenance_reconciliation_and_embargo(native, api):
    attempt, evaluation, method = evaluated(native)
    assert evaluation.response_digest == attempt.response_digest == response_digest(attempt, list(attempt.responses.all()))
    assert not unevaluated().exists()
    assert {row.task_part.part_key: row.score for row in evaluation.parts.select_related("task_part")} == {
        "numeric": 2, "concept": 0, "method": None,
    }
    learner, _ = sign(api, 1001)
    response = learner.get(attempt_url(native, attempt.pk))
    assert response.status_code == 200 and response.json()["evaluation_status"] == "needs_review"
    assert "evaluation_feedback" not in response.json()
    after = native.feedback_at + timedelta(seconds=1)
    feedback = learner_feedback(attempt, native, after)["evaluation_feedback"]
    assert feedback["parts"][0]["score"] == "2.0000"
    assert {row["key"] for row in feedback["parts"][2]["criteria"]} == {"reasoning"}
    assert "correct_ids" not in repr(feedback) and "criterion-a" not in repr(feedback)
    native.feedback_at = None
    assert "evaluation_feedback" not in learner_feedback(attempt, native, after)
    verify_goldens()


def test_deadline_missing_and_saved_blank_distinct(native, api):
    learner, _ = sign(api, 1001)
    attempt = start_at_deadline(native, timezone.now() + timedelta(seconds=2))
    path = attempt_url(native, attempt.pk)
    assert save_http(learner, path, 1, [answer(native, "method", "")]).status_code == 200
    assert submit_http(learner, path, 2).status_code == 422
    wait_until(attempt.deadline_at)
    assert run(attempt, reserve(attempt))["status"] == "deadline_finalized"
    assert reconcile_one(attempt.pk) == "needs_review"
    results = {row.task_part.part_key: row for row in attempt.evaluations.get().parts.select_related("task_part")}
    assert results["numeric"].outcome == "unanswered" and results["numeric"].response_id is None and results["numeric"].score == 0
    assert results["method"].outcome == "blank" and results["method"].response_id and results["method"].score is None
    attempt.refresh_from_db()
    assert attempt.responses.count() == 1 and not attempt.submitted_at and attempt.deadline_finalized_at


def test_review_history_aggregate_scope_and_regrade(native, api):
    attempt, evaluation, part = evaluated(native)
    client, _ = sign(api, 1005)
    path = review_url(part)
    assert client.get(ROOT).json()["count"] == 1
    plain = client.get(path).json()
    assert plain["score"] is None and "marking" not in plain
    marking = client.get(path + "?marking=1").json()
    assert len(marking["criteria"]) == 2
    key = str(uuid4())
    first = decision(client, part, request_id=key, action="adjust", score="1.2500")
    assert first.status_code == 200, first.content
    assert decision(client, part, request_id=key, action="adjust", score="1.2500").json() == first.json()
    assert decision(client, part, request_id=key).status_code == 409
    detail = client.get(path + "?marking=1").json()
    assert detail["score"] == "1.2500" and all(row["score"] is None for row in detail["criteria"])
    assert detail["status"] == "complete" and client.get(ROOT).json()["count"] == 0
    assert decision(client, part, revision=1).status_code == 409
    assert decision(client, part, revision=2, key="no-such-criterion").status_code == 422
    assert decision(client, part, revision=2, key="reasoning", action="adjust", score="2").status_code == 422
    correction = decision(client, part, revision=2, action="void")
    assert correction.status_code == 200, correction.content
    detail = client.get(path + "?marking=1").json()
    assert detail["decisions"][0]["supersedes"] == first.json()["id"] and detail["score"] is None
    as_of = client.get(path + "?marking=1&as_of=2").json()
    assert as_of["score"] == "1.2500" and len(as_of["decisions"]) == 1
    rejected(lambda: ReviewDecision.objects.filter(part=part).update(reason="Rewrite"))
    rejected(lambda: EvaluationPart.objects.filter(pk=part.pk).update(score=1))
    rejected(lambda: Evaluation.objects.filter(pk=evaluation.pk).update(response_digest="0" * 64))
    regrade_path = f"{ROOT}evaluations/{evaluation.pk}/regrade/"
    body = {"request_id": str(uuid4()), "reason": "Repeat deterministic evaluation", "expected_generation": 1}
    newer = client.post(regrade_path, body, format="json")
    assert newer.status_code == 200, newer.content
    assert client.post(regrade_path, body, format="json").json() == newer.json()
    assert attempt.evaluations.count() == 2 and ReviewDecision.objects.filter(part=part).count() == 2
    generations = client.get(path).json()["generations"]
    assert [row["generation"] for row in generations] == [2, 1]
    assert generations[0]["part_id"] != str(part.pk) and generations[1]["part_id"] == str(part.pk)
    assert decision(client, part, revision=3).status_code == 409


def test_scope_transfer_role_author_and_self_review(native, api):
    attempt, _, part = evaluated(native)
    client, ident = sign(api, 1005)
    foreign = AssessmentRelease.objects.get(release_key="evaluation-practice-comp201")
    assert client.get(ROOT, {"offering": foreign.offering_id}).json()["count"] == 0
    change_enrollment(attempt.enrollment_id, actor=Principal.objects.get(pk=1005),
                      section=native.offering.sections.get(code="B"), reason="Synthetic transfer")
    TeachingAssignment.objects.create(offering=native.offering, section=native.offering.sections.get(code="B"),
                                      principal_id=1003, role="grader")
    provision_member(1003, "unassigned@computorium.example", "Unassigned", "educator", True)
    ident.return_value = json.dumps(identity(1003, role="SuperUser"))
    assert client.get(review_url(part)).status_code == 404
    assert client.get(ROOT).json()["count"] == 0
    CurriculumAuthorGrant.objects.create(curriculum=native.assessment_version.curriculum, principal_id=1003, role="publisher")
    assert client.get(review_url(part) + "?marking=1").status_code == 404
    provision_member(1003, "unassigned@computorium.example", "Unassigned", "service_admin", True)
    assert client.get(ROOT).status_code == 403
    provision_member(1001, "learner@computorium.example", "Learner", "educator", True)
    TeachingAssignment.objects.create(offering=native.offering, principal_id=1001, role="instructor")
    ident.return_value = json.dumps(identity(1001))
    assert decision(client, part).status_code == 404
    ident.return_value = json.dumps(identity(1005))
    assert client.get(review_url(part)).status_code == 200
    provision_member(1005, "course-admin@computorium.example", "Course Admin", "participant", True)
    assert client.get(ROOT).status_code == 403


def test_manual_artifact_review_only_exact_retained_binding(private, api):
    _, release = private
    client, ident = sign(api, 1001)
    ident_str = start_http(client, release).json()["id"]
    path = attempt_url(release, ident_str)
    answers, objects = fixture_uploads(client, path, release)
    assert save_http(client, path, 1, answers).status_code == 200
    assert submit_http(client, path, 2).status_code == 200
    with patch("foundation.artifact_storage.storage", side_effect=AssertionError("Evaluation opened artifact bytes")):
        assert reconcile_one(ident_str) == "needs_review"
    evaluation = Evaluation.objects.get(attempt_id=ident_str)
    code = evaluation.parts.get(task_part__part_key="code")
    staff = Principal.objects.get(pk=1005)
    provision_member(staff.pk, staff.normalized_email, staff.display_name, "educator", True)
    ident.return_value = json.dumps(identity(1005))
    detail = client.get(review_url(code)).json()
    assert detail["score"] is None and detail["artifacts"]["source_artifact"]["id"] == objects[0]["id"]
    stream = client.get(f"{review_url(code)}artifacts/{objects[0]['id']}/download/")
    assert stream.status_code == 200 and b"".join(stream.streaming_content) == b"# example\n"
    assert client.get(f"{review_url(code)}artifacts/{objects[1]['id']}/download/").status_code == 404
    assert decision(client, code).status_code == 200
    for key, item in (("file", objects[1]), ("plot", objects[3])):
        result = evaluation.parts.get(task_part__part_key=key)
        path = f"{review_url(result)}artifacts/{item['id']}/download/"
        download = client.get(path + ("?preview=1" if key == "plot" else ""))
        assert download.status_code == 200
        assert b"".join(download.streaming_content)
        assert decision(client, result).status_code == 200
    assert Artifact.objects.filter(attempt_id=ident_str, state="retained").count() == 4


def test_failure_unscored_and_concurrent_recovery(native, api):
    attempt = submitted(native)
    with patch("foundation.evaluations.expected_parts", side_effect=FrozenInputError("Unavailable input")):
        assert reconcile_one(attempt.pk) == "operational_failure"
    evaluation = attempt.evaluations.get()
    assert not evaluation.parts.exists() and evaluation.failure_code == "frozen_input_unavailable"
    learner, _ = sign(api, 1001)
    detail = learner.get(attempt_url(native, attempt.pk)).json()
    assert detail["evaluation_status"] == "operational_failure" and "evaluation_feedback" not in detail
    change_enrollment(attempt.enrollment_id, actor=Principal.objects.get(pk=1005),
                      status="withdrawn", reason="Synthetic withdrawal after submission")
    assert learner.get(attempt_url(native, attempt.pk)).status_code == 404

    def process():
        try:
            return reconcile_one(attempt.pk)
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(lambda ignored: process(), range(2))) == ["needs_review", "needs_review"]
    assert attempt.evaluations.count() == 1 and evaluation.parts.count() == 3
    assert AuditEvent.objects.filter(target_id=str(evaluation.pk), action="evaluation.processed").count() == 1


def test_upgrade_preserves_deadline_submission_and_dry_run(native):
    attempt = start_at_deadline(native, timezone.now() - timedelta(seconds=1))
    run(attempt, reserve(attempt))
    attempt.refresh_from_db()
    preserved = (attempt.response_digest, attempt.deadline_finalized_at, attempt.policy_snapshot)
    executor = MigrationExecutor(connection)
    heads = executor.loader.graph.leaf_nodes()
    try:
        executor.migrate([("foundation", "0017_deadline_guards")])
        MigrationExecutor(connection).migrate(heads)
        attempt.refresh_from_db()
        assert preserved == (attempt.response_digest, attempt.deadline_finalized_at, attempt.policy_snapshot)
        out = StringIO()
        call_command("reconcile_evaluations", limit=1, stdout=out)
        assert json.loads(out.getvalue())["results"][0]["state"] == "candidate"
        assert not Evaluation.objects.exists()
        verify_goldens()
    finally:
        MigrationExecutor(connection).migrate(heads)


def test_legacy_optional_parts_remain_unanswered(practice):
    from .test_deadline_finalization import typed_answers

    started = owner(practice)
    owner(practice, "save", started["id"], expected_revision=1, schema_version=1, answers=typed_answers(practice))
    owner(practice, "submit", started["id"], expected_revision=2)
    assert reconcile_one(started["id"]) == "needs_review"
    evaluation = Evaluation.objects.get(attempt_id=started["id"])
    optional = evaluation.parts.filter(task_part__required=False)
    assert optional.count() == 2
    assert all(row.response_id is None and row.outcome == "unanswered" and row.score is None for row in optional)


def test_mentor_scope_and_private_marking_revocation(native, api):
    from foundation.models import GroupMembership, StudyGroup

    section = native.offering.sections.get(code="A")
    group = StudyGroup.objects.create(offering=native.offering, section=section, code="wp09-review", title="Synthetic review group")
    enrolled = native.recipients.get(enrollment__principal_id=1001)
    GroupMembership.objects.create(offering=native.offering, group=group, enrollment=enrolled.enrollment)
    principal = Principal.objects.get(pk=1007)
    provision_member(principal.pk, principal.normalized_email, principal.display_name, "educator", True)
    grant = MentorAssignment.objects.create(offering=native.offering, group=group, principal=principal, can_review=True)
    _, _, part = evaluated(native)
    client, _ = sign(api, 1007)
    response = client.get(ROOT, {"group": group.pk})
    assert response.status_code == 200, response.content
    assert response.json()["count"] == 1
    assert client.get(ROOT, {"group": uuid4()}).json()["count"] == 0
    assert client.get(review_url(part) + "?marking=1").status_code == 403
    assert decision(client, part, key="failure").status_code == 403
    assert decision(client, part, key="reasoning").status_code == 200
    grant.revoked_at = timezone.now()
    grant.revision += 1
    grant.save(update_fields=["revoked_at", "revision", "updated_at"])
    assert client.get(review_url(part)).status_code == 404
    assert client.get(ROOT).json()["count"] == 0
