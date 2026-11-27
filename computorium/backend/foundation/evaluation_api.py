"""Academic staff review routes. Parent scope precedes request parsing."""
from uuid import UUID

from django.db import IntegrityError, OperationalError, connection, transaction
from django.db.models import OuterRef, Subquery
from django.urls import path
from rest_framework import serializers
from rest_framework.exceptions import NotFound
from rest_framework.response import Response

from .admin_api import StrictInteger
from .administration import missing
from .artifact_api import private_download
from .artifacts import SLOTS, metadata, scoped_artifact
from .author_api import AuthorAPIView, Points, StableKey, StrictShape
from .errors import ServiceError
from .evaluation_models import EvaluationPart, REVIEW_ACTIONS
from .reviews import (
    current_review_queue, limit_to_group, part_result, record_review, regrade,
    require_educator, review_evaluations, review_parts,
)
from .views import ScopedPagination

HISTORY_LIMIT = 25


def points(value):
    return format(value, '.4f') if value is not None else None


class Reason(serializers.CharField):
    def to_internal_value(self, value):
        if type(value) is not str:
            raise serializers.ValidationError("Provide a text reason.")
        return super().to_internal_value(value)


class ReasonedInput(StrictShape):
    request_id = serializers.UUIDField()
    reason = Reason(max_length=1000, allow_blank=False)


class ReviewInput(ReasonedInput):
    expected_revision = StrictInteger(min_value=1)
    criterion_key = StableKey(max_length=64, required=False, allow_null=True)
    action = serializers.ChoiceField(choices=REVIEW_ACTIONS)
    score = Points(required=False)


class RegradeInput(ReasonedInput):
    expected_generation = StrictInteger(min_value=1)


def read_input(request, serializer):
    form = serializer(data=request.data)
    if not form.is_valid():
        raise ServiceError("invalid_review_request", "Provide the documented review fields and a nonblank reason.", 422)
    return form.validated_data


def query_uuid(request, key):
    if key not in request.query_params:
        return None
    try:
        return UUID(request.query_params[key])
    except ValueError:
        raise ServiceError("invalid_filter", "Filters require UUIDs.", 422) from None


def summary(part):
    evaluation = part.evaluation
    attempt = evaluation.attempt
    return {
        "id": part.pk, "evaluation_id": evaluation.pk, "attempt_id": attempt.pk,
        "generation": evaluation.generation, "attempt_number": attempt.number, "offering_id": part.offering_id,
        "course": part.offering.course.code, "section": attempt.section.code if attempt.section else None,
        "assessment": attempt.assessment_version.title, "task_position": part.task_part.position,
        "outcome": part.outcome,
    }


def history_data(decision, actor, marking):
    own_reason = decision.reason if marking or decision.reviewer_id == actor.pk else None
    return {
        "id": decision.pk, "revision": decision.revision, "criterion_key": decision.criterion_key,
        "action": decision.action, "score": points(decision.score), "reason": own_reason, "reviewed_at": decision.created_at,
        "reviewer": {"id": decision.reviewer_id, "name": decision.reviewer.display_name},
        "supersedes": decision.supersedes_id,
    }


def review_detail(part, actor, *, marking, before, as_of):
    decisions = part.decisions.all()
    if as_of is not None:
        decisions = decisions.filter(revision__lte=as_of)
    canonical = decisions.order_by("criterion_key", "-revision").distinct("criterion_key")
    result = part_result(part, canonical)
    question = part.task_part.question_version
    criteria = result["criteria"]
    history = decisions.select_related("reviewer").order_by("-revision")
    if not marking:
        private_keys = [row["key"] for row in criteria if row["feedback"] == "private"]
        criteria = [row for row in criteria if row["feedback"] != "private"]
        history = history.exclude(criterion_key__in=private_keys)
    if before:
        history = history.filter(revision__lt=before)
    recorded = list(history[:HISTORY_LIMIT + 1])
    attempt = part.evaluation.attempt
    artifacts = {}
    if part.response:
        artifacts = {slot: metadata(artifact) for slot in SLOTS if (artifact := getattr(part.response, slot))}
    counterpart = EvaluationPart.objects.filter(evaluation_id=OuterRef("id"), task_part_id=part.task_part_id)
    generations = attempt.evaluations.order_by("-generation").annotate(
        part_id=Subquery(counterpart.values("id")[:1]),
    ).values("id", "generation", "state", "part_id")
    return {
        **summary(part), "learner": attempt.enrollment.principal.display_name,
        "assessment_version_id": attempt.assessment_version_id, "content_version_id": attempt.content_version_id,
        "release_revision_id": attempt.release_revision_id, "response_digest": attempt.response_digest,
        "rule_version": part.evaluation.rule_version, "input_digest": part.evaluation.input_digest,
        "submitted_at": attempt.submitted_at, "deadline_finalized_at": attempt.deadline_finalized_at,
        "status": "complete" if result["score"] is not None else "needs_review",
        "review_revision": part.decisions.order_by("-revision").values_list("revision", flat=True).first() or 1,
        "score": points(result["score"]), "max_score": points(part.max_score), "original_score": points(part.score),
        "question": {"kind": question.kind, "prompt": question.prompt, "choices": question.public_content.get("choices", [])},
        "response": part.response.value if part.response else None, "artifacts": artifacts,
        "criteria": [{**row, "score": points(row["score"])} for row in criteria], "decisions": [history_data(row, actor, marking) for row in recorded[:HISTORY_LIMIT]],
        "next_before": recorded[HISTORY_LIMIT - 1].revision if len(recorded) > HISTORY_LIMIT else None,
        "as_of_revision": as_of, "generations": list(generations[:25]),
        **({"marking": {"contract": question.marking_contract, "rubric": part.task_part.rubric}} if marking else {}),
    }


def command_result(command, actor, target, data):
    try:
        return Response(command(actor, target, data))
    except IntegrityError:
        raise ServiceError("evaluation_conflict", "The review scope or evaluation changed. Reload and retry.", 409) from None
    except OperationalError:
        raise ServiceError("evaluation_unavailable", "Evaluation is temporarily unavailable. Retry with the same request ID.", 503) from None


class ReviewQueue(AuthorAPIView):
    def get(self, request):
        require_educator(request.auth.role)
        state = request.query_params.get("state", "pending")
        if state not in ("pending", "all"):
            raise ServiceError("invalid_filter", "Choose pending or all reviews.", 422)
        query = current_review_queue(request.user, include_all=state == "all")
        for key, field in (("offering", "offering_id"), ("section", "evaluation__attempt__section_id")):
            identifier = query_uuid(request, key)
            if identifier:
                query = query.filter(**{field: identifier})
        group = query_uuid(request, "group")
        if group:
            query = limit_to_group(query, request.user, group)
        search = request.query_params.get("search", "").strip()
        if len(search) > 120:
            raise ServiceError("invalid_search", "Search must fit within 120 characters.", 422)
        if search:
            query = query.filter(evaluation__attempt__assessment_version__title__icontains=search)
        paginator = ScopedPagination()
        page = paginator.paginate_queryset(query.order_by("evaluation__created_at", "task_part__position", "id"), request)
        return paginator.get_paginated_response([summary(part) for part in page])


class ReviewPart(AuthorAPIView):
    @transaction.atomic
    def get(self, request, part_id):
        if not connection.savepoint_ids:
            with connection.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        require_educator(request.auth.role)
        part = missing(review_parts(request.user), pk=part_id)
        marking = request.query_params.get("marking") == "1"
        if marking and not review_parts(request.user, marking=True).filter(pk=part.pk).exists():
            raise ServiceError("marking_scope_required", "Private marking access is required.", 403)
        cursors = {}
        for key in ("before", "as_of"):
            raw = request.query_params.get(key)
            if raw is not None and (len(raw) > 9 or not raw.isascii() or not raw.isdecimal() or int(raw) < 1):
                raise ServiceError("invalid_cursor", "Use a valid decision revision.", 422)
            cursors[key] = int(raw) if raw is not None else None
        return Response(review_detail(part, request.user, marking=marking, **cursors))

    def post(self, request, part_id):
        require_educator(request.auth.role)
        part = missing(review_parts(request.user), pk=part_id)
        return command_result(record_review, request.user, part, read_input(request, ReviewInput))


class ReviewArtifact(AuthorAPIView):
    def get(self, request, part_id, artifact_id):
        require_educator(request.auth.role)
        query = review_parts(request.user)
        part = missing(query, pk=part_id)
        if not part.response or artifact_id not in (part.response.source_artifact_id, part.response.artifact_id):
            raise NotFound("Resource not found.")
        row = scoped_artifact(part.evaluation.attempt, artifact_id, part.task_part_id)
        return private_download(request, row, lambda: missing(query, pk=part_id))


class Regrade(AuthorAPIView):
    def post(self, request, evaluation_id):
        require_educator(request.auth.role)
        evaluation = missing(review_evaluations(request.user), pk=evaluation_id)
        return command_result(regrade, request.user, evaluation, read_input(request, RegradeInput))


def evaluation_patterns(prefix):
    root = prefix + "reviews/"
    part = root + "parts/<uuid:part_id>/"
    return [
        path(root, ReviewQueue.as_view()),
        path(part, ReviewPart.as_view()),
        path(part + "artifacts/<uuid:artifact_id>/download/", ReviewArtifact.as_view()),
        path(root + "evaluations/<uuid:evaluation_id>/regrade/", Regrade.as_view()),
    ]
