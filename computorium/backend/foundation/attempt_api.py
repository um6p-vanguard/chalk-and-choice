"""Typed, learner-only take routes under the assigned release namespace."""
import json

from django.conf import settings
from django.db import IntegrityError, OperationalError, connection, transaction
from django.urls import path
from django.utils import timezone
from rest_framework import serializers
from rest_framework.parsers import BaseParser
from rest_framework.response import Response
from rest_framework.views import APIView

from .admin_api import StrictInteger
from .administration import missing
from .attempt_answers import MAX_BODY_BYTES, check_wire, invalid
from .artifact_policy import public_profile
from .artifacts import SLOTS, metadata
from .attempts import attempt_command, attempt_state, gate, learner_recipient, part_rows, part_supported, receipt
from .author_api import StrictShape
from .errors import ServiceError
from .evaluation_feedback import learner_feedback
from .views import ScopedPagination


class AttemptJSONParser(BaseParser):
    media_type = "application/json"

    def parse(self, stream, media_type=None, parser_context=None):
        raw = stream.read(MAX_BODY_BYTES+1)
        if len(raw) > MAX_BODY_BYTES:
            invalid("Attempt requests must fit within 512 KiB.")

        def unique(fields):
            value = dict(fields)
            if len(value) != len(fields):
                raise ValueError("Duplicate field")
            return value

        def nonfinite(_):
            raise ValueError("Nonfinite JSON value")

        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=nonfinite)
        except (ValueError, UnicodeError, RecursionError):
            invalid("Use bounded valid JSON with unique fields and finite values.")
        check_wire(value)
        return value


class StartInput(StrictShape):
    request_id = serializers.UUIDField()


class RevisionInput(StartInput):
    expected_revision = StrictInteger(min_value=1, max_value=2**31-1)


class AnswerInput(StrictShape):
    task_part_id = serializers.UUIDField()
    value = serializers.JSONField(required=False)
    clear = serializers.ChoiceField(choices=(True,), required=False)

    def to_internal_value(self, data):
        if not isinstance(data, dict) or ("clear" in data and data["clear"] is not True):
            raise serializers.ValidationError("Use literal true to clear the answer.")
        return super().to_internal_value(data)

    def validate(self, attrs):
        if ("value" in attrs) == ("clear" in attrs):
            raise serializers.ValidationError("Provide an answer value or clear.")
        return attrs


class SaveInput(RevisionInput):
    schema_version = StrictInteger(min_value=1, max_value=1)
    answers = serializers.ListField(child=AnswerInput(), min_length=1, max_length=50)


def part_data(part, *, show_question=True):
    question = part.question_version
    kind = question.kind
    schema = question.response_schema
    fields = {
        "numeric": ("format", "units", "nonfinite"),
        "short_answer": ("max_length",),
        "mcq": ("min_choices", "max_choices"),
        "multi_select": ("min_choices", "max_choices"),
        "structured": ("shape", "rank", "dtype", "max_elements", "max_bytes", "nonfinite", "fields"),
    }.get(kind, ())
    outline = {
        "id": str(part.pk), "key": part.part_key, "position": part.position, "required": part.required,
        "kind": kind, "supported": part_supported(part),
    }
    if not show_question:
        return outline
    return {
        **outline, "question_id": str(question.pk), "prompt": question.prompt,
        "schema": {name: schema[name] for name in fields if name in schema},
        "artifact_profile": public_profile(question),
        "choices": [{"id": row["id"], "text": row["text"]} for row in question.public_content.get("choices", [])],
    }


def summary(attempt, release, now):
    state = attempt_state(attempt, release, now)
    return {
        "id": str(attempt.pk), "number": attempt.number, "state": state,
        "started_at": attempt.started_at, "deadline_at": attempt.deadline_at,
        "submitted_at": attempt.submitted_at,
        **deadline_status(attempt, state),
    }


def deadline_status(attempt, state):
    if attempt.deadline_finalized_at:
        return {"deadline_finalized_at": attempt.deadline_finalized_at, "deadline_status": "finalized"}
    if state == "expired" and settings.HOLON_WORKER_ENABLED:
        status = "delayed" if attempt.deadline_issue else "pending"
        return {"deadline_status": status}
    return {}


class AttemptRead(APIView):
    @transaction.atomic
    def get(self, request, release_id, view, attempt_id=None):
        if not connection.savepoint_ids:
            with connection.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        recipient = learner_recipient(request.user, release_id)
        release = recipient.release
        now = timezone.now()
        attempts = recipient.attempts.order_by("-number")
        if view == "history":
            pager = ScopedPagination()
            results = pager.paginate_queryset(attempts, request)
            return pager.get_paginated_response([summary(item, release, now) for item in results])

        parts = part_rows(release)
        base = {
            "schema_version": 1, "release_id": str(release.pk), "server_now": now, "title": release.assessment_version.title,
            "instructions": release.assessment_version.instructions, "course": release.offering.course.code,
            "timezone": release.offering.timezone,
        }
        if view == "take":
            latest = attempts.first()
            eligibility, policy, _, retry_at = gate(release, recipient, latest, parts, now)
            return Response({
                **base, "parts": [part_data(part, show_question=policy["window"] == "open" or eligibility == "resume") for part in parts],
                "eligibility": eligibility, "window": policy["window"], "opens_at": release.opens_at,
                "effective_closes_at": policy["closes_at"], "retry_at": retry_at,
                "attempt_limit": policy["attempt_limit"], "attempts_used": latest.number if latest else 0,
                "latest": summary(latest, release, now) if latest else None,
            })

        attempt = missing(attempts.select_related("release_revision", "section"), pk=attempt_id, release=release)
        state = attempt_state(attempt, release, now)
        evaluation = learner_feedback(attempt, release, now) if attempt.state == "submitted" else {}
        return Response({
            **base, **receipt(attempt), **deadline_status(attempt, state), "parts": [part_data(part) for part in parts],
            **evaluation,
            "effective_state": state, "can_write": state == "draft",
            "content_version_id": str(attempt.content_version_id), "manifest_version": attempt.manifest_version,
            "assessment_version_id": str(attempt.assessment_version_id), "release_revision": attempt.release_revision.number,
            "accommodation_id": str(attempt.accommodation_id) if attempt.accommodation_id else None,
            "section_at_start": attempt.section.code if attempt.section else None,
            "answers": [
                {
                    "task_part_id": str(row.task_part_id), "value": row.value, "revision": row.revision, "updated_at": row.updated_at,
                    "artifacts": {slot: metadata(obj) for slot in SLOTS if (obj := getattr(row, slot)) is not None},
                }
                for row in attempt.responses.select_related(*SLOTS).order_by("task_part_id")
            ],
        })


class AttemptWrite(APIView):
    parser_classes = [AttemptJSONParser]

    def post(self, request, release_id, operation, attempt_id=None):
        if operation == "save":
            return self.http_method_not_allowed(request)
        return self.write(request, release_id, operation, attempt_id)

    def patch(self, request, release_id, operation, attempt_id=None):
        if operation != "save":
            return self.http_method_not_allowed(request)
        return self.write(request, release_id, operation, attempt_id)

    @staticmethod
    def write(request, release_id, operation, attempt_id):
        # Scope the parent before examining answer data. The command rechecks under locks.
        learner_recipient(request.user, release_id)
        shape = {"start": StartInput, "save": SaveInput, "submit": RevisionInput}[operation]
        form = shape(data=request.data)
        if not form.is_valid():
            invalid("Check the typed request, revision and answer fields.")
        try:
            return Response(attempt_command(request.user, release_id, operation, form.validated_data, attempt_id))
        except IntegrityError:
            raise ServiceError("attempt_conflict", "The attempt changed or reached a write cutoff. Refresh and retry.", 409) from None
        except OperationalError as exc:
            if getattr(exc.__cause__, "sqlstate", None) in ("40001", "40P01", "55P03"):
                raise ServiceError("attempt_conflict", "The attempt is busy. Refresh and retry.", 409) from None
            raise ServiceError("unavailable", "The service is temporarily unavailable.", 503) from None


def attempt_patterns(prefix):
    root = prefix + "assigned-releases/<uuid:release_id>/"
    child = root + "attempts/<uuid:attempt_id>/"
    return [
        path(root + "take/", AttemptRead.as_view(), {"view": "take"}),
        path(root + "attempts/", AttemptRead.as_view(), {"view": "history"}),
        path(root + "attempts/start/", AttemptWrite.as_view(), {"operation": "start"}),
        path(child, AttemptRead.as_view(), {"view": "attempt"}),
        path(child + "responses/", AttemptWrite.as_view(), {"operation": "save"}),
        path(child + "submit/", AttemptWrite.as_view(), {"operation": "submit"}),
    ]
