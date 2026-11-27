"""Scope-safe review commands and projections over immutable evaluation parts."""
from decimal import Decimal

from django.conf import settings
from django.db import models, transaction
from django.db.models import Exists, F, Func, OuterRef, Q, Value
from django.utils import timezone

from .administration import missing
from .content_contracts import digest
from .errors import ServiceError
from .evaluation_models import Evaluation, EvaluationPart, FINISHED_STATES, ReviewDecision
from .evaluations import complete, create_generation, locked_submissions, queue
from .models import AuditEvent, CourseOffering, GroupMembership, MentorAssignment, Principal, ServiceMembership
from .scope import effective
from .submission_handoff import evaluation_identity


def conflict(message):
    raise ServiceError("evaluation_conflict", message, 409)


def require_educator(role):
    if role != "educator":
        raise ServiceError("review_role_required", "An educator review role is required.", 403)


def review_scope(query, actor, path, *, marking=False):
    return query.alias(
        review_allowed=Func(Value(actor.pk, output_field=models.BigIntegerField()), F(path), Value(marking),
                            function="computorium_can_review", output_field=models.BooleanField()),
    ).filter(review_allowed=True)


def review_parts(actor, *, marking=False):
    return review_scope(EvaluationPart.objects.all(), actor, "evaluation__attempt_id", marking=marking).select_related(
        "offering__course", "evaluation__attempt__section", "evaluation__attempt__enrollment__principal",
        "evaluation__attempt__assessment_version", "task_part__question_version",
        "response__source_artifact", "response__artifact",
    )


def review_evaluations(actor):
    return review_scope(Evaluation.objects.all(), actor, "attempt_id", marking=True)


def current_review_queue(actor, include_all=False):
    query = review_parts(actor).filter(evaluation__replacement__isnull=True)
    if include_all:
        return query
    return query.alias(pending=Func(F("id"), function="computorium_part_needs_review",
                                     output_field=models.BooleanField())).filter(pending=True)


def limit_to_group(query, actor, group_id):
    now = timezone.now()
    mentors = effective(MentorAssignment.objects.filter(
        principal=actor, group_id=group_id, can_review=True, group__status="active",
    ), now)
    members = GroupMembership.objects.filter(
        group_id=group_id, group__status="active", offering_id=OuterRef("offering_id"), revoked_at__isnull=True,
        enrollment_id=OuterRef("evaluation__attempt__enrollment_id"),
        valid_from__lte=OuterRef("evaluation__attempt__started_at"),
    ).filter(Q(valid_until__isnull=True) | Q(valid_until__gt=now)).filter(
        Q(group__section_id__isnull=True) | Q(group__section_id=OuterRef("evaluation__attempt__section_id")),
    )
    marking = review_scope(EvaluationPart.objects.filter(pk=OuterRef("pk")), actor, "evaluation__attempt_id", marking=True)
    return query.filter(Exists(members)).filter(Exists(marking) | Exists(mentors))


def part_result(part, decisions):
    by_key = {}
    for decision in decisions:
        by_key[decision.criterion_key] = decision
    results = []
    for criterion in part.task_part.rubric["criteria"]:
        key = criterion["key"]
        recorded = part.criterion_results[key]
        decision = by_key.get(key)
        score = decision.score if decision else recorded["score"]
        results.append({
            "key": key, "name": criterion["name"], "max_score": criterion["max_points"],
            "feedback": criterion["feedback"],
            "outcome": decision.action if decision else recorded["outcome"],
            "score": Decimal(score) if score is not None else None,
        })
    whole = by_key.get(None)
    if whole:
        score = whole.score
    else:
        values = [row["score"] for row in results]
        score = None if any(value is None for value in values) else sum(values, Decimal(0))
    return {"score": score, "outcome": whole.action if whole else part.outcome, "criteria": results}


def lock_review_actor(actor, offering_id):
    principal = missing(Principal.objects.select_for_update(no_key=True), pk=actor.pk, local_active=True)
    member = ServiceMembership.objects.select_for_update().filter(principal=principal, status="active").first()
    require_educator(member.role if member else None)
    CourseOffering.objects.select_for_update(no_key=True).get(pk=offering_id)
    return principal


def replay(actor, data, fingerprint):
    prior = AuditEvent.objects.filter(actor=actor, request_id=data["request_id"]).first()
    if not prior:
        return None
    if prior.changes.get("fingerprint") != fingerprint:
        conflict("This request ID has already been used.")
    return prior.changes["result"]


@transaction.atomic
def record_review(actor, part, data):
    actor = lock_review_actor(actor, part.offering_id)
    attempt = locked_submissions().get(pk=part.evaluation.attempt_id, offering_id=part.offering_id)
    part = missing(review_parts(actor).select_for_update(no_key=True, of=("self",)), pk=part.pk)
    key = data.get("criterion_key")
    action, amount = data["action"], data.get("score")
    payload = digest(["review", str(part.pk), key, action, str(amount), data["reason"], data["expected_revision"]])
    criterion = next((row for row in part.task_part.rubric["criteria"] if row["key"] == key), None)
    if key is not None:
        if criterion is None:
            raise ServiceError("invalid_criterion", "Select a criterion in the frozen rubric.", 422)
        if criterion["feedback"] == "private" and not review_parts(actor, marking=True).filter(pk=part.pk).exists():
            raise ServiceError("marking_scope_required", "This criterion requires private marking authority.", 403)
    prior_result = replay(actor, data, payload)
    if prior_result:
        return prior_result

    if part.evaluation.state not in FINISHED_STATES or attempt.evaluations.filter(supersedes=part.evaluation).exists():
        conflict("Choose a part in the current completed evaluation.")
    latest = part.decisions.order_by("-revision")
    revision = latest.values_list("revision", flat=True).first() or 1
    if revision != data["expected_revision"]:
        conflict("The review history changed. Reload before recording a decision.")
    maximum = Decimal(criterion["max_points"]) if criterion else part.max_score
    score = {"accept": maximum, "reject": Decimal(0), "void": None, "adjust": amount}[action]
    if (action == "adjust") != (amount is not None) or (score is not None and not Decimal(0) <= score <= maximum):
        raise ServiceError("invalid_review_score", "Supply a bounded score only for an adjustment.", 422)
    supersedes = latest.filter(criterion_key=key).first()
    decision = ReviewDecision.objects.create(
        part=part, offering_id=part.offering_id, reviewer=actor, revision=revision + 1,
        criterion_key=key, action=action, score=score, reason=data["reason"],
        request_id=data["request_id"], supersedes=supersedes,
    )
    result = {"id": str(decision.pk), "revision": decision.revision}
    AuditEvent.objects.create(
        actor=actor, offering_id=part.offering_id, course_id=part.offering.course_id,
        action="evaluation.review", target_type="ReviewDecision", target_id=str(decision.pk),
        request_id=decision.request_id, reason=decision.reason,
        changes={"part_id": str(part.pk), "fingerprint": payload, "result": result},
    )
    return result


@transaction.atomic
def regrade(actor, evaluation, data):
    actor = lock_review_actor(actor, evaluation.offering_id)
    attempt = locked_submissions().get(pk=evaluation.attempt_id, offering_id=evaluation.offering_id)
    old = missing(review_evaluations(actor), pk=evaluation.pk)
    fingerprint = digest(["regrade", str(old.pk), data["reason"], data["expected_generation"]])
    prior = replay(actor, data, fingerprint)
    if prior:
        return prior
    if (old.generation != data["expected_generation"] or old.state not in FINISHED_STATES
            or attempt.evaluations.filter(supersedes=old).exists()):
        conflict("Choose the current completed evaluation.")
    result = {"id": str(evaluation_identity(attempt.pk, old.generation + 1)), "generation": old.generation + 1}
    new = create_generation(attempt, previous=old, actor=actor, request_id=data["request_id"],
                            reason=data["reason"], fingerprint=fingerprint, result=result)
    if settings.COMPUTORIUM_EVALUATION_WORKER_ENABLED:
        queue(new, timezone.now())
    else:
        complete(attempt, new)
    return result
