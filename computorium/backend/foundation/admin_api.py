"""Typed WP02 endpoints. All writes enter the scoped transaction service."""
from django.db import IntegrityError, OperationalError
from django.db.models import Q
from django.utils import timezone
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .administration import (CourseAdministrationPolicy, LocalCohortPolicy, MentorGroupReadPolicy,
    RosterReadPolicy, command, missing)
from .errors import ServiceError
from .models import (AuditEvent, Cohort, CohortMembership, Enrollment, GroupMembership,
    LearnerSet, LearnerSetMember, MentorAssignment, Section, TeachingAssignment, validate_timezone)
from .scope import AcademicScope, effective
from .views import ScopedPagination, StrictBoolean, section_data


class StrictInteger(serializers.IntegerField):
    def to_internal_value(self, value):
        if type(value) is not int:
            raise serializers.ValidationError("Use a JSON integer.")
        return super().to_internal_value(value)


class Input(serializers.Serializer):
    request_id = serializers.UUIDField()
    reason = serializers.CharField(max_length=2000, min_length=1)

    def to_internal_value(self, data):
        if not isinstance(data, dict) or set(data) - set(self.fields):
            raise serializers.ValidationError("Unknown fields.")
        return super().to_internal_value(data)


class UpdateInput(Input):
    expected_revision = StrictInteger(min_value=1)


class SectionInput(Input):
    code = serializers.CharField(max_length=32)
    title = serializers.CharField(max_length=255)


class SectionUpdate(UpdateInput):
    code = serializers.CharField(max_length=32, required=False)
    title = serializers.CharField(max_length=255, required=False)
    status = serializers.ChoiceField(choices=["active", "closed"], required=False)


class OfferingUpdate(UpdateInput):
    academic_year = StrictInteger(min_value=1900, max_value=2200, required=False)
    term = serializers.CharField(max_length=32, required=False)
    delivery_key = serializers.CharField(max_length=64, required=False)
    starts_at = serializers.DateTimeField(required=False)
    ends_at = serializers.DateTimeField(required=False)
    timezone = serializers.CharField(max_length=64, validators=[validate_timezone], required=False)
    status = serializers.ChoiceField(choices=["planned", "active", "closed", "archived"], required=False)


class EnrollInput(Input):
    principal_id = StrictInteger(min_value=1, max_value=2**63-1)
    section_id = serializers.UUIDField(allow_null=True, required=False)


class TransitionInput(UpdateInput):
    section_id = serializers.UUIDField(allow_null=True)
    status = serializers.ChoiceField(choices=["active", "suspended", "withdrawn", "completed"])


class StaffInput(EnrollInput):
    role = serializers.ChoiceField(choices=["instructor", "grader", "teaching_assistant"])
    valid_until = serializers.DateTimeField(allow_null=True, required=False)


class GroupInput(Input):
    code = serializers.CharField(max_length=64)
    title = serializers.CharField(max_length=255)
    section_id = serializers.UUIDField(allow_null=True, required=False)


class MemberInput(Input):
    enrollment_id = serializers.UUIDField()


class MentorInput(Input):
    principal_id = StrictInteger(min_value=1, max_value=2**63-1)
    can_review = StrictBoolean()
    valid_until = serializers.DateTimeField(allow_null=True, required=False)


class SetInput(Input):
    name = serializers.CharField(max_length=255)


class CohortInput(SetInput):
    admitting_year = StrictInteger(min_value=1900, max_value=2200, allow_null=True, required=False)


class CohortMemberInput(Input):
    principal_id = StrictInteger(min_value=1, max_value=2**63-1)


INPUTS = {"offering.update": OfferingUpdate, "section.create": SectionInput, "section.update": SectionUpdate,
    "enrollment.create": EnrollInput, "enrollment.transition": TransitionInput,
    "staff.create": StaffInput, "staff.revoke": UpdateInput,
    "group.create": GroupInput, "group_member.create": MemberInput, "group_member.revoke": UpdateInput,
    "mentor.create": MentorInput, "mentor.revoke": UpdateInput,
    "set.create": SetInput, "set_member.create": MemberInput,
    "cohort.create": CohortInput, "cohort_member.create": CohortMemberInput, "cohort_member.close": UpdateInput}


def mutate(request, operation, **kwargs):
    serializer = INPUTS[operation](data=request.data)
    if not serializer.is_valid():
        raise ServiceError("invalid_input", "Check the required typed fields, reason and request ID.", 422)
    try:
        result = command(actor=request.user, operation=operation, data=serializer.validated_data, **kwargs)
    except (IntegrityError, OperationalError):
        # Includes transaction/deadlock conflicts; transaction has already rolled back.
        raise ServiceError("write_conflict", "The change conflicts with current records. Refresh and retry.", 409) from None
    return Response(result)


def page(request, query, serialize):
    paginator = ScopedPagination()
    return paginator.get_paginated_response([serialize(row) for row in paginator.paginate_queryset(query.order_by("id"), request)])


def record(row, *names):
    result = {"id": str(row.pk), "revision": row.revision}
    for name in names:
        value = getattr(row, name)
        result[name] = str(value) if name.endswith("_id") and value is not None else value
    return result


def period_data(row):
    return record(row, "enrollment_id", "section_id", "status", "valid_from", "valid_until")


def roster_data(row):
    return {**record(row.enrollment, "status"), "principal": {"id": row.enrollment.principal_id, "name": row.enrollment.principal.display_name},
        "section_id": str(row.section_id) if row.section_id else None, "period_id": str(row.pk)}


class RosterView(APIView):
    def get(self, request, offering_id):
        scope = AcademicScope(request.user, request.auth.role)
        missing(scope.offerings(), pk=offering_id)
        query = RosterReadPolicy.current(scope, offering_id)
        search = request.query_params.get("q", "").strip()
        if len(search) > 128:
            raise ServiceError("invalid_search", "Search is too long.", 422)
        if search:
            query = query.filter(enrollment__principal__display_name__icontains=search)
        section = request.query_params.get("section")
        if section:
            field = serializers.UUIDField()
            try:
                key = field.run_validation(section)
            except serializers.ValidationError:
                raise ServiceError("invalid_filter", "Use a valid section identifier.", 422) from None
            query = query.filter(section_id=key)
        return page(request, query, roster_data)

    def post(self, request, offering_id):
        return mutate(request, "enrollment.create", offering_id=offering_id)


class EnrollmentView(APIView):
    def get(self, request, offering_id, resource_id):
        scope = AcademicScope(request.user, request.auth.role)
        missing(scope.offerings(), pk=offering_id)
        # Historical visibility is by each period's recorded section, never the new one.
        periods = RosterReadPolicy.periods(scope, offering_id).filter(enrollment_id=resource_id)
        if not periods.exists():
            from rest_framework.exceptions import NotFound
            raise NotFound("Resource not found.")
        return page(request, periods, period_data)

    def post(self, request, offering_id, resource_id):
        return mutate(request, "enrollment.transition", offering_id=offering_id, resource_id=resource_id)


class CollectionView(APIView):
    """Explicit URL kinds share transport, not authorization or querysets."""
    def get(self, request, offering_id=None, resource_id=None, kind=None):
        scope = AcademicScope(request.user, request.auth.role)
        if kind in ("cohorts", "cohort-members"):
            LocalCohortPolicy.require(request.user, request.auth.role)
            if kind == "cohorts":
                return page(request, Cohort.objects.filter(source="local"), lambda o: record(o, "name", "source", "admitting_year"))
            cohort = missing(Cohort.objects.filter(source="local"), pk=resource_id)
            return page(request, CohortMembership.objects.filter(cohort=cohort), lambda o: record(o, "principal_id", "valid_from", "valid_until"))
        missing(scope.offerings(), pk=offering_id)
        admin = scope.administration.filter(course__offerings__id=offering_id).exists()
        if kind == "sections":
            return page(request, scope.sections(offering_id), lambda o: {**section_data(o), "revision": o.revision})
        if kind == "groups":
            query = MentorGroupReadPolicy.groups(scope, offering_id)
            return page(request, query, lambda o: record(o, "code", "title", "section_id", "status"))
        if kind in ("group-members", "mentors"):
            group = missing(MentorGroupReadPolicy.groups(scope, offering_id), pk=resource_id)
            if kind == "mentors":
                query = MentorAssignment.objects.filter(group=group)
                if not admin:
                    query = effective(query.filter(principal=request.user), scope.now)
                return page(request, query, lambda o: record(o, "principal_id", "can_review", "valid_from", "valid_until", "revoked_at"))
            memberships = effective(GroupMembership.objects.filter(group=group, group__status="active", enrollment__status="active",
                enrollment__principal__local_active=True, enrollment__principal__membership__status="active"), scope.now)
            # Group eligibility is about its learners, not the mentor's own enrollments.
            from .models import EnrollmentPeriod
            eligible = EnrollmentPeriod.objects.filter(offering_id=offering_id, status="active", valid_from__lte=scope.now).filter(Q(valid_until__isnull=True) | Q(valid_until__gt=scope.now))
            if group.section_id:
                eligible = eligible.filter(section_id=group.section_id)
            memberships = memberships.filter(enrollment_id__in=eligible.values("enrollment_id")).select_related("enrollment__principal")
            return page(request, memberships, lambda o: {**record(o, "enrollment_id", "valid_from", "valid_until", "revoked_at"),
                "principal": {"id": o.enrollment.principal_id, "name": o.enrollment.principal.display_name}})
        if kind == "staff":
            query = TeachingAssignment.objects.filter(offering_id=offering_id)
            if not admin:
                query = effective(query.filter(principal=request.user), scope.now)
            return page(request, query, lambda o: record(o, "principal_id", "section_id", "role", "valid_from", "valid_until", "revoked_at"))
        CourseAdministrationPolicy.require(request.user, request.auth.role, offering_id)
        if kind == "sets":
            return page(request, LearnerSet.objects.filter(offering_id=offering_id), lambda o: record(o, "name", "frozen_at"))
        if kind == "set-members":
            learner_set = missing(LearnerSet.objects.filter(offering_id=offering_id), pk=resource_id)
            return page(request, LearnerSetMember.objects.filter(learner_set=learner_set), lambda o: record(o, "enrollment_id"))
        if kind == "audit":
            offering = missing(scope.offerings(), pk=offering_id)
            query = AuditEvent.objects.filter(Q(offering_id=offering_id) | Q(offering__isnull=True, course_id=offering.course_id))
            return page(request, query, lambda o: {"id": str(o.pk), "action": o.action, "target_type": o.target_type,
                "target_id": o.target_id, "reason": o.reason, "created_at": o.created_at,
                "actor_id": o.actor_id, "fields": o.changes.get("fields", [])})
        raise ServiceError("invalid_operation", "Unsupported operation.", 422)

    def post(self, request, offering_id=None, resource_id=None, kind=None):
        operations = {"sections": "section.create", "staff": "staff.create", "groups": "group.create", "group-members": "group_member.create",
            "mentors": "mentor.create", "sets": "set.create", "set-members": "set_member.create", "cohorts": "cohort.create", "cohort-members": "cohort_member.create"}
        if kind not in operations:
            raise ServiceError("invalid_operation", "Unsupported operation.", 422)
        return mutate(request, operations[kind], offering_id=offering_id, resource_id=resource_id)


class MetadataView(APIView):
    def patch(self, request, offering_id, resource_id=None):
        return mutate(request, "section.update" if resource_id else "offering.update", offering_id=offering_id, resource_id=resource_id)


class RevokeView(APIView):
    def post(self, request, offering_id=None, resource_id=None, child_id=None, operation=None):
        return mutate(request, operation, offering_id=offering_id, resource_id=resource_id, child_id=child_id)
