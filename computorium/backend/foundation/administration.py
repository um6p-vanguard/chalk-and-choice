"""Operation-specific policy, scoped reads and transactional academic commands."""
import hashlib
import json

from django.core.serializers.json import DjangoJSONEncoder
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework.exceptions import NotFound

from .errors import ServiceError
from .models import (AuditEvent, Cohort, CohortMembership, CourseOffering, Enrollment,
    EnrollmentPeriod, GroupMembership, LearnerSet, LearnerSetMember, MentorAssignment,
    Principal, Section, ServiceMembership, StudyGroup, TeachingAssignment)
from .scope import AcademicScope, effective
from .services import change_enrollment


def missing(query, **filters):
    obj = query.filter(**filters).first()
    if obj is None:
        raise NotFound("Resource not found.")
    return obj


class CourseAdministrationPolicy:
    @staticmethod
    def offerings(actor, role):
        scope = AcademicScope(actor, role)
        return CourseOffering.objects.filter(course_id__in=scope.administration.values("course_id"))

    @classmethod
    def require(cls, actor, role, offering_id, *, lock=False):
        query = cls.offerings(actor, role)
        return missing(query.select_for_update() if lock else query, pk=offering_id)


class RosterReadPolicy:
    @staticmethod
    def periods(scope, offering_id):
        teaching = scope.teaching.filter(offering_id=offering_id, role__in=["instructor", "teaching_assistant"])
        if scope.administration.filter(course__offerings__id=offering_id).exists() or teaching.filter(section__isnull=True).exists():
            return EnrollmentPeriod.objects.filter(offering_id=offering_id)
        return EnrollmentPeriod.objects.filter(offering_id=offering_id, section_id__in=teaching.values("section_id"))

    @classmethod
    def current(cls, scope, offering_id):
        staff = scope.administration.filter(course__offerings__id=offering_id).exists() or scope.teaching.filter(offering_id=offering_id, role__in=["instructor", "teaching_assistant"]).exists()
        if not staff:
            raise ServiceError("permission_denied", "A current roster grant is required.", 403)
        return cls.periods(scope, offering_id).filter(valid_until__isnull=True).select_related("enrollment__principal", "section")


class MentorGroupReadPolicy:
    @staticmethod
    def groups(scope, offering_id):
        own = scope.mentoring.filter(offering_id=offering_id).values("group_id")
        query = StudyGroup.objects.filter(offering_id=offering_id)
        if scope.administration.filter(course__offerings__id=offering_id).exists():
            return query
        teaching = scope.teaching.filter(offering_id=offering_id, role__in=["instructor", "teaching_assistant"])
        if teaching.filter(section__isnull=True).exists():
            return query
        return query.filter(Q(pk__in=own) | Q(section_id__in=teaching.values("section_id")))


class LocalCohortPolicy:
    @staticmethod
    def require(actor, role):
        if role != "service_admin":
            raise ServiceError("permission_denied", "Local directory administration is required.", 403)


def eligible_principal(auth_id, *, staff=False):
    query = ServiceMembership.objects.select_for_update().filter(principal_id=auth_id, principal__local_active=True, status="active")
    if staff:
        query = query.filter(role__in=["educator", "service_admin"])
    member = query.first()
    if member is None:
        raise ServiceError("ineligible_principal", "Use a known, active provisioned principal with the required eligibility.", 422)
    return member.principal


def revision(obj, expected):
    if obj.revision != expected:
        raise ServiceError("revision_conflict", "This record changed. Refresh before retrying.", 409)


def close_grant(obj, now):
    if obj.revoked_at is not None or (obj.valid_until is not None and obj.valid_until <= now):
        raise ServiceError("grant_closed", "This grant is already closed; create a new grant.", 409)
    obj.revoked_at = now
    if obj.valid_until is None and obj.valid_from < now:
        obj.valid_until = now
    obj.revision += 1
    obj.save(update_fields=["revoked_at", "valid_until", "revision", "updated_at"])


@transaction.atomic
def command(*, actor, offering_id=None, operation, data, resource_id=None, child_id=None):
    # Serialize this actor's request IDs across offerings, and revalidate membership.
    principal = missing(Principal.objects.select_for_update(), pk=actor.pk, local_active=True)
    member = missing(ServiceMembership.objects.select_for_update(), principal=principal, status="active")
    directory = operation.startswith("cohort")
    offering = None
    if directory:
        LocalCohortPolicy.require(principal, member.role)
    else:
        offering = CourseAdministrationPolicy.require(principal, member.role, offering_id, lock=True)
    fingerprint = hashlib.sha256(json.dumps([operation, str(offering_id), str(resource_id), str(child_id), data], cls=DjangoJSONEncoder, sort_keys=True).encode()).hexdigest()
    prior = AuditEvent.objects.filter(actor=principal, request_id=data["request_id"]).first()
    if prior:
        if prior.changes.get("fingerprint") != fingerprint:
            raise ServiceError("request_conflict", "The request ID was already used for a different operation.", 409)
        return prior.changes["result"]
    now = timezone.now()
    values = {k: v for k, v in data.items() if k not in ("request_id", "reason", "expected_revision")}
    obj = None
    if operation == "offering.update":
        obj = offering
        revision(obj, data["expected_revision"])
        for key, value in values.items():
            setattr(obj, key, value)
        if obj.ends_at <= obj.starts_at:
            raise ServiceError("invalid_interval", "Offering end must follow its start.", 422)
        obj.revision += 1
        obj.save()
    elif operation in ("section.create", "section.update"):
        if operation.endswith("create"):
            obj = Section.objects.create(offering=offering, **values)
        else:
            obj = missing(Section.objects.select_for_update().filter(offering=offering), pk=resource_id)
            revision(obj, data["expected_revision"])
            for key, value in values.items():
                setattr(obj, key, value)
            obj.revision += 1
            obj.save()
    elif operation == "enrollment.create":
        target = eligible_principal(values["principal_id"])
        section = missing(Section.objects.filter(offering=offering, status="active"), pk=values["section_id"]) if values.get("section_id") else None
        obj = Enrollment.objects.create(principal=target, offering=offering)
        change_enrollment(obj.pk, actor=principal, section=section, reason=data["reason"], at=now)
        obj.refresh_from_db()
    elif operation == "enrollment.transition":
        obj = missing(Enrollment.objects.select_for_update().filter(offering=offering), pk=resource_id)
        revision(obj, data["expected_revision"])
        if values["status"] == "active":
            eligible_principal(obj.principal_id)
        section = missing(Section.objects.filter(offering=offering, status="active"), pk=values["section_id"]) if values.get("section_id") else None
        change_enrollment(obj.pk, actor=principal, section=section, status=values["status"], reason=data["reason"], at=now)
        obj.refresh_from_db()
    elif operation in ("staff.create", "mentor.create"):
        target = eligible_principal(values["principal_id"], staff=True)
        if target.pk == principal.pk:
            raise ServiceError("self_grant", "Another course administrator must authorize this grant.", 403)
        until = values.get("valid_until")
        if until is not None and until <= now:
            raise ServiceError("invalid_interval", "Grant end must be in the future.", 422)
        if operation == "staff.create":
            section = missing(Section.objects.filter(offering=offering, status="active"), pk=values["section_id"]) if values.get("section_id") else None
            obj = TeachingAssignment.objects.create(offering=offering, section=section, principal=target, role=values["role"], valid_from=now, valid_until=until)
        else:
            group = missing(StudyGroup.objects.filter(offering=offering, status="active"), pk=resource_id)
            obj = MentorAssignment.objects.create(offering=offering, group=group, principal=target, can_review=values["can_review"], valid_from=now, valid_until=until)
    elif operation in ("staff.revoke", "mentor.revoke", "group_member.revoke"):
        model = {"staff.revoke": TeachingAssignment, "mentor.revoke": MentorAssignment, "group_member.revoke": GroupMembership}[operation]
        query = model.objects.select_for_update().filter(offering=offering)
        if operation != "staff.revoke":
            group = missing(StudyGroup.objects.filter(offering=offering), pk=resource_id)
            query = query.filter(group=group)
        obj = missing(query, pk=child_id if child_id else resource_id)
        revision(obj, data["expected_revision"])
        close_grant(obj, now)
    elif operation == "group.create":
        section = missing(Section.objects.filter(offering=offering, status="active"), pk=values.pop("section_id")) if values.get("section_id") else None
        values.pop("section_id", None)
        obj = StudyGroup.objects.create(offering=offering, section=section, **values)
    elif operation in ("group_member.create", "set_member.create"):
        enrollment = missing(Enrollment.objects.select_for_update().filter(offering=offering, status="active"), pk=values["enrollment_id"])
        eligible_principal(enrollment.principal_id)
        if operation == "group_member.create":
            group = missing(StudyGroup.objects.filter(offering=offering, status="active"), pk=resource_id)
            period = missing(EnrollmentPeriod.objects.filter(enrollment=enrollment, status="active", valid_until__isnull=True))
            if group.section_id and group.section_id != period.section_id:
                raise ServiceError("invalid_scope", "The enrollment is outside the group's section.", 422)
            obj = GroupMembership.objects.create(offering=offering, group=group, enrollment=enrollment, valid_from=now)
        else:
            learner_set = missing(LearnerSet.objects.filter(offering=offering, frozen_at__isnull=True), pk=resource_id)
            obj = LearnerSetMember.objects.create(offering=offering, learner_set=learner_set, enrollment=enrollment)
    elif operation == "set.create":
        obj = LearnerSet.objects.create(offering=offering, **values)
    elif operation == "cohort.create":
        obj = Cohort.objects.create(source="local", **values)
    elif operation == "cohort_member.create":
        cohort = missing(Cohort.objects.filter(source="local"), pk=resource_id)
        target = missing(Principal.objects, pk=values["principal_id"])
        obj = CohortMembership.objects.create(cohort=cohort, principal=target, valid_from=now)
    elif operation == "cohort_member.close":
        cohort = missing(Cohort.objects.filter(source="local"), pk=resource_id)
        obj = missing(CohortMembership.objects.select_for_update().filter(cohort=cohort), pk=child_id)
        revision(obj, data["expected_revision"])
        if obj.valid_until is not None:
            raise ServiceError("membership_closed", "The membership is already closed.", 409)
        obj.valid_until = now
        obj.revision += 1
        obj.save(update_fields=["valid_until", "revision", "updated_at"])
    else:
        raise ServiceError("invalid_operation", "Unsupported operation.", 422)
    result = {"id": str(obj.pk), "revision": obj.revision}
    AuditEvent.objects.create(actor=principal, offering=offering, course_id=offering.course_id if offering else None,
        action=operation, target_type=obj.__class__.__name__, target_id=str(obj.pk), reason=data["reason"], request_id=data["request_id"],
        changes={"fingerprint": fingerprint, "result": result, "fields": sorted(values)})
    return result
