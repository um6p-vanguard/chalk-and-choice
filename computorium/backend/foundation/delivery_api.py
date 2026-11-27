"""Browser-only delivery routes with scoped list, detail and command contracts."""
import re
from datetime import timezone as utc_timezone

from django.db import IntegrityError, OperationalError, connection, transaction
from django.db.models import Exists, OuterRef, Prefetch, Q
from django.db.models.functions import Now
from django.urls import path
from django.utils import timezone
from rest_framework import serializers
from rest_framework.response import Response

from .admin_api import Input, StrictInteger, UpdateInput, page
from .administration import missing
from .author_api import AuthorAPIView, StrictShape
from .attempts import gate as attempt_gate, part_rows
from .content_contracts import bounded
from .delivery import (
    DeliveryScope, assigned_recipients, audience_periods, delivery_command,
    effective_policy, eligible_periods, policy_fields, published_compositions, staff_offerings,
)
from .delivery_models import (
    ACCOMMODATION_REASONS, GRADE_POLICIES, MAX_ATTEMPTS, MAX_SECONDS,
    AssessmentRelease, AudienceTarget, OfferingContentBinding, ReleaseRecipient,
)
from .errors import ServiceError
from .models import GroupMembership
from .scope import AcademicScope


class OffsetTime(serializers.DateTimeField):
    def to_internal_value(self, value):
        if not isinstance(value, str) or not re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d{1,6})?)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)", value
        ):
            raise serializers.ValidationError("Use an ISO timestamp with an explicit UTC offset.")
        result = super().to_internal_value(value)
        if not 2000 <= result.year <= 2200:
            raise serializers.ValidationError("Use a date from 2000 through 2200.")
        return result

    def default_timezone(self):
        return utc_timezone.utc


class BindingInput(Input):
    content_version_id = serializers.UUIDField()


class Selector(StrictShape):
    kind = serializers.ChoiceField(choices=["whole", "section", "group", "learner_set"])
    id = serializers.UUIDField(required=False)

    def validate(self, attrs):
        if (attrs["kind"] == "whole") == ("id" in attrs):
            raise serializers.ValidationError("Choose an explicit selector.")
        return attrs


class AudienceInput(Input):
    name = serializers.CharField(max_length=255)
    targets = serializers.ListField(child=Selector(), min_length=1, max_length=40)


class AudienceUpdate(AudienceInput, UpdateInput):
    pass


class PolicyInput(Input):
    visible_from = OffsetTime()
    opens_at = OffsetTime()
    closes_at = OffsetTime()
    duration_seconds = StrictInteger(min_value=1, max_value=MAX_SECONDS, allow_null=True)
    attempt_limit = StrictInteger(min_value=1, max_value=MAX_ATTEMPTS)
    cooldown_seconds = StrictInteger(min_value=0, max_value=MAX_SECONDS)
    grade_policy = serializers.ChoiceField(choices=GRADE_POLICIES)
    feedback_at = OffsetTime(allow_null=True)


class ReleaseInput(PolicyInput):
    release_key = serializers.RegexField(r"^[a-z][a-z0-9_-]{0,127}\Z", max_length=128)
    content_binding_id = serializers.UUIDField()
    assessment_version_id = serializers.UUIDField()
    audience_id = serializers.UUIDField()


class ScheduleInput(PolicyInput, UpdateInput):
    pass


class DistributionInput(UpdateInput):
    expected_audience_revision = StrictInteger(min_value=1)


class AccommodationInput(UpdateInput):
    supersedes_id = serializers.UUIDField(allow_null=True, required=False)
    extra_seconds = StrictInteger(min_value=0, max_value=MAX_SECONDS)
    deadline_extension_seconds = StrictInteger(min_value=0, max_value=MAX_SECONDS)
    extra_attempts = StrictInteger(min_value=0, max_value=MAX_ATTEMPTS)
    reason_code = serializers.ChoiceField(choices=ACCOMMODATION_REASONS)


SHAPES = {
    "binding.create": BindingInput, "audience.create": AudienceInput,
    "audience.update": AudienceUpdate, "release.create": ReleaseInput,
    "release.update": ScheduleInput, "release.distribute": DistributionInput,
    "release.accommodate": AccommodationInput,
}


def offering_data(row):
    return {"id": str(row.pk), "code": row.course.code, "term": row.term,
            "year": row.academic_year, "timezone": row.timezone, "delivery_key": row.delivery_key}


def composition_data(row):
    return {"id": str(row.pk), "number": row.number, "manifest_version": row.manifest_version}


def binding_data(row):
    return {"id": str(row.pk), "revision": row.revision, "content": composition_data(row.content_version),
            "effective_at": row.effective_at, "retired_at": row.retired_at}


def selector_data(row):
    for field in ("section", "group", "learner_set"):
        value = getattr(row, field + "_id")
        if value:
            return {"kind": field, "id": str(value)}
    return {"kind": "whole"}


def audience_data(row):
    return {"id": str(row.pk), "name": row.name, "revision": row.revision,
            "frozen_at": row.frozen_at, "targets": [selector_data(t) for t in row.targets.all()]}


def release_data(row):
    return {
        "id": str(row.pk), "revision": row.revision, "key": row.release_key,
        "assessment": {"id": str(row.assessment_version_id), "title": row.assessment_version.title,
                       "number": row.assessment_version.number},
        "content": composition_data(row.content_binding.content_version),
        "offering": offering_data(row.offering), "audience_id": str(row.audience_id),
        "binding_id": str(row.content_binding_id), "window": effective_policy(row)[0]["window"], **policy_fields(row),
    }


def recipient_data(row):
    return {"id": str(row.pk), "enrollment_id": str(row.enrollment_id),
            "name": row.enrollment.principal.display_name, "assigned_revision": row.assigned_revision,
            "assigned_section": row.assigned_section.code if row.assigned_section else None, "revoked_at": row.revoked_at}


def assigned_data(row):
    release = row.release
    assessment = release.assessment_version
    latest = row.attempts.order_by("-number").first()
    eligibility, policy, _, _ = attempt_gate(release, row, latest, part_rows(release), timezone.now())
    return {
        "id": str(release.pk), "title": assessment.title, "instructions": assessment.instructions,
        "offering": offering_data(release.offering),
        "assigned_section": row.assigned_section.code if row.assigned_section else None,
        "visible_from": release.visible_from, "opens_at": release.opens_at, **policy,
        "available_to_take": eligibility in ("start", "resume"),
    }


class DeliveryOfferings(AuthorAPIView):
    def get(self, request):
        return page(request, staff_offerings(AcademicScope(request.user, request.auth.role)), offering_data)


class DeliveryView(AuthorAPIView):
    @transaction.atomic
    def get(self, request, offering_id, collection, resource_id=None, recipient_id=None, operation=None):
        # Keep the scope check and secondary queries on the same database snapshot.
        if not connection.savepoint_ids:
            with connection.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        academic = AcademicScope(request.user, request.auth.role)
        offering = missing(academic.offerings(), pk=offering_id)
        scope = DeliveryScope(request.user, request.auth.role, offering)
        bindings = OfferingContentBinding.objects.filter(offering=offering).select_related("content_version")
        audiences = scope.audiences().prefetch_related(Prefetch("targets", queryset=AudienceTarget.objects.order_by("id")))
        releases = scope.releases()
        if collection == "options":
            return Response({"offering": offering_data(offering), "whole_offering": scope.full})
        if collection == "compositions":
            return page(request, published_compositions(offering), composition_data)
        if collection == "bindings":
            return page(request, bindings, binding_data)
        if collection == "assessments":
            binding = missing(bindings, pk=resource_id)
            versions = binding.content_version.assessments.filter(assessment_version__status="published").select_related("assessment_version")
            return page(request, versions, lambda r: {"id": str(r.assessment_version_id),
                        "title": r.assessment_version.title, "number": r.assessment_version.number})
        if collection in ("sections", "groups", "sets"):
            options = {"sections": scope.section_options(), "groups": scope.group_options(), "sets": scope.set_options()}
            query = options[collection]
            if collection != "sets":
                query = query.filter(status="active")
            return page(request, query, lambda row: {"id": str(row.pk), "name": row.name if collection == "sets" else f"{row.code} · {row.title}"})
        if collection == "audiences":
            return page(request, audiences, audience_data) if resource_id is None else Response(audience_data(missing(audiences, pk=resource_id)))
        if collection == "preview":
            audience = missing(audiences, pk=resource_id)
            return Response({"count": audience_periods(audience, scope).count(), "revision": audience.revision})
        if collection == "releases" and resource_id is None:
            return page(request, releases, release_data)
        release = missing(releases, pk=resource_id)
        recipients = scope.recipients(release)
        if collection == "releases":
            return Response({**release_data(release), "recipient_count": recipients.count()})
        if collection == "revisions":
            return page(request, release.revisions.all(), lambda row: {
                "number": row.number, "audience_id": str(row.audience_id), "effective_at": row.effective_at, **policy_fields(row),
            })
        if collection == "recipients":
            return page(request, recipients, recipient_data)
        recipient = missing(recipients, pk=recipient_id)
        policy, latest = effective_policy(release, recipient)
        return Response({
            **recipient_data(recipient), "effective_policy": policy,
            "accommodation": None if latest is None else {
                "id": str(latest.pk), "effective_at": latest.effective_at, "extra_seconds": latest.extra_seconds,
                "deadline_extension_seconds": latest.deadline_extension_seconds, "extra_attempts": latest.extra_attempts,
            },
        })


class DeliveryWrite(AuthorAPIView):
    def post(self, request, offering_id, operation, resource_id=None, recipient_id=None, collection=None):
        if operation in ("audience.update", "release.update"):
            return self.http_method_not_allowed(request)
        return self.write(request, offering_id, operation, resource_id, recipient_id)

    def patch(self, request, offering_id, operation, resource_id=None, recipient_id=None, collection=None):
        if operation not in ("audience.update", "release.update"):
            return self.http_method_not_allowed(request)
        return self.write(request, offering_id, operation, resource_id, recipient_id)

    def write(self, request, offering_id, operation, resource_id, recipient_id):
        bounded(request.data, 65536)
        form = SHAPES.get(operation, UpdateInput)(data=request.data)
        if not form.is_valid():
            raise ServiceError("invalid_delivery_input", "Check the typed delivery fields, reason and request ID.", 422)
        try:
            result = delivery_command(request.user, offering_id, operation, form.validated_data, resource_id, recipient_id)
        except (IntegrityError, OperationalError):
            raise ServiceError("delivery_conflict", "A delivery record changed or violates its constraints. Refresh before retrying.", 409) from None
        return Response(result)


class AssignedView(AuthorAPIView):
    def get(self, request, resource_id=None):
        query = assigned_recipients(request.user)
        if resource_id is None:
            return page(request, query, assigned_data)
        return Response(assigned_data(missing(query, release_id=resource_id)))


class MentorReleases(AuthorAPIView):
    def get(self, request):
        grants = AcademicScope(request.user, request.auth.role).mentoring
        groups = GroupMembership.objects.filter(
            group_id__in=grants.values("group_id"), enrollment_id=OuterRef("enrollment_id"),
            revoked_at__isnull=True, valid_from__lte=Now(),
        ).filter(Q(valid_until__isnull=True) | Q(valid_until__gt=Now())).filter(
            Q(group__section__isnull=True) | Q(group__section_id=OuterRef("section_id"))
        )
        periods = eligible_periods().filter(Exists(groups))
        recipients = ReleaseRecipient.objects.filter(
            enrollment_id__in=periods.values("enrollment_id"), revoked_at__isnull=True,
        )
        releases = AssessmentRelease.objects.filter(
            pk__in=recipients.values("release_id"), status__in=("scheduled", "open", "closed"), visible_from__lte=Now(),
        ).select_related("assessment_version", "offering__course")
        return page(request, releases, lambda row: {"id": str(row.pk), "title": row.assessment_version.title,
                    "offering": offering_data(row.offering), "window": effective_policy(row)[0]["window"]})


class DeliveryCollection(DeliveryView, DeliveryWrite):
    pass


def delivery_patterns(prefix):
    root = prefix + "offerings/<uuid:offering_id>/delivery/"
    audience = "audiences/<uuid:resource_id>/"
    release = "releases/<uuid:resource_id>/"
    recipient = release + "recipients/<uuid:recipient_id>/"
    patterns = [
        path(prefix + "delivery/offerings/", DeliveryOfferings.as_view()),
        path(prefix + "assigned-releases/", AssignedView.as_view()),
        path(prefix + "assigned-releases/<uuid:resource_id>/", AssignedView.as_view()),
        path(prefix + "mentor-releases/", MentorReleases.as_view()),
    ]
    for segment in ("options", "compositions", "sections", "groups", "sets"):
        patterns.append(path(root + segment + "/", DeliveryView.as_view(), {"collection": segment}))
    for collection, category in (("bindings", "binding"), ("audiences", "audience"), ("releases", "release")):
        patterns.append(path(root + collection + "/", DeliveryCollection.as_view(),
                             {"collection": collection, "operation": category + ".create"}))
    for route, collection, operation in (
        (audience, "audiences", "audience.update"),
        (release, "releases", "release.update"),
    ):
        patterns.append(path(root + route, DeliveryCollection.as_view(), {"collection": collection, "operation": operation}))
    for route, collection in (
        ("bindings/<uuid:resource_id>/assessments/", "assessments"), (audience + "preview/", "preview"),
        (release + "revisions/", "revisions"), (release + "recipients/", "recipients"), (recipient, "recipient"),
    ):
        patterns.append(path(root + route, DeliveryView.as_view(), {"collection": collection}))
    for route, operation in (
        ("bindings/<uuid:resource_id>/retire/", "binding.retire"),
        (audience + "freeze/", "audience.freeze"), (audience + "remove/", "audience.remove"),
        (recipient + "revoke/", "release.revoke"), (recipient + "accommodations/", "release.accommodate"),
        *((release + action + "/", "release." + action) for action in ("distribute", "add", "open", "close", "cancel", "archive")),
    ):
        patterns.append(path(root + route, DeliveryWrite.as_view(), {"operation": operation}))
    return patterns
