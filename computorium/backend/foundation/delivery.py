"""Scoped delivery commands and recipient entitlements."""
import hashlib
import json
import uuid
from datetime import timedelta

from django.core.serializers.json import DjangoJSONEncoder
from django.db import connection, transaction
from django.db.models import Exists, OuterRef, Q
from django.db.models.functions import Now
from django.utils import timezone

from .administration import missing, revision
from .content_models import AssessmentVersion, CourseContentVersion, CourseCurriculum
from .delivery_models import (
    POLICY_FIELDS, Accommodation, AssessmentRelease, Audience, AudienceTarget,
    OfferingContentBinding, ReleaseRecipient, ReleaseRevision,
)
from .errors import ServiceError
from .models import (
    AuditEvent, CourseOffering, EnrollmentPeriod, GroupMembership, LearnerSet,
    LearnerSetMember, Principal, Section, ServiceMembership, StudyGroup,
)
from .scope import AcademicScope

LIVE = ("scheduled", "open")
TRANSITIONS = {
    "close": (LIVE, "closed"),
    "cancel": (("draft", *LIVE), "cancelled"),
    "archive": (("closed", "cancelled"), "archived"),
    "open": (("scheduled",), "open"),
}


def invalid(message):
    raise ServiceError("invalid_delivery", message, 422)


def conflict(message):
    raise ServiceError("delivery_conflict", message, 409)


def staff_offerings(scope):
    return CourseOffering.objects.filter(
        Q(course_id__in=scope.administration.values("course_id"))
        | Q(id__in=scope.teaching.filter(role="instructor").values("offering_id"))
    ).select_related("course")


class DeliveryScope:
    def __init__(self, actor, role, offering, *, lock=False):
        scope = AcademicScope(actor, role)
        administration = scope.administration.filter(course_id=offering.course_id)
        instructors = scope.teaching.filter(offering=offering, role="instructor")
        if lock:
            administration = administration.select_for_update()
            instructors = instructors.select_for_update()
        admin = list(administration.values_list("pk", flat=True))
        sections = list(instructors.values_list("section_id", flat=True))
        if not admin and not sections:
            raise ServiceError("delivery_grant_required", "A current instructor or course administration grant is required.", 403)
        self.offering = offering
        self.full = bool(admin) or None in sections
        self.sections = [section for section in sections if section is not None]

    def section_options(self):
        query = Section.objects.filter(offering=self.offering)
        return query if self.full else query.filter(pk__in=self.sections)

    def group_options(self):
        query = StudyGroup.objects.filter(offering=self.offering)
        return query if self.full else query.filter(section_id__in=self.sections)

    def set_options(self):
        query = LearnerSet.objects.filter(offering=self.offering)
        return query if self.full else query.none()

    def audiences(self):
        query = Audience.objects.filter(offering=self.offering)
        if self.full:
            return query
        allowed = Q(section_id__in=self.sections) | Q(group__section_id__in=self.sections)
        forbidden = AudienceTarget.objects.filter(audience_id=OuterRef("pk")).exclude(allowed)
        return query.filter(~Exists(forbidden))

    def releases(self):
        return AssessmentRelease.objects.filter(
            offering=self.offering, audience_id__in=self.audiences().values("pk")
        ).select_related("assessment_version", "content_binding__content_version", "audience", "offering__course")

    def recipients(self, release):
        query = ReleaseRecipient.objects.filter(release=release, offering=self.offering)
        if not self.full:
            periods = eligible_periods(self.offering).filter(section_id__in=self.sections)
            query = query.filter(enrollment_id__in=periods.values("enrollment_id"))
        return query.select_related("enrollment__principal", "assigned_section")

    def selectors(self, inputs):
        selectors = []
        seen = set()
        for item in inputs:
            kind, key = item["kind"], item.get("id")
            if (kind, key) in seen:
                invalid("Choose each selector once.")
            seen.add((kind, key))
            if kind == "whole":
                if not self.full:
                    raise ServiceError("selector_scope", "This selector requires offering-wide authority.", 403)
                selectors.append({"whole_offering": True})
                continue
            options = {"section": self.section_options(), "group": self.group_options(), "learner_set": self.set_options()}
            query = options[kind]
            if kind != "learner_set":
                query = query.filter(status="active")
            missing(query, pk=key)
            selectors.append({kind + "_id": key})
        return selectors


def eligible_periods(offering=None):
    query = EnrollmentPeriod.objects.filter(
        status="active", enrollment__status="active", enrollment__principal__local_active=True,
        enrollment__principal__membership__status="active", valid_from__lte=Now(),
    ).filter(Q(valid_until__isnull=True) | Q(valid_until__gt=Now()))
    return query.filter(offering=offering) if offering is not None else query


def audience_periods(audience, scope):
    periods = eligible_periods(audience.offering)
    if not scope.full:
        periods = periods.filter(section_id__in=scope.sections)
    targets = list(audience.targets.all())
    if any(target.whole_offering for target in targets):
        return periods
    sections = [target.section_id for target in targets if target.section_id]
    groups = [target.group_id for target in targets if target.group_id]
    sets = [target.learner_set_id for target in targets if target.learner_set_id]
    group_matches = GroupMembership.objects.filter(
        group_id__in=groups, group__status="active", enrollment_id=OuterRef("enrollment_id"),
        revoked_at__isnull=True, valid_from__lte=Now(),
    ).filter(Q(valid_until__isnull=True) | Q(valid_until__gt=Now())).filter(
        Q(group__section__isnull=True) | Q(group__section_id=OuterRef("section_id"))
    )
    set_matches = LearnerSetMember.objects.filter(learner_set_id__in=sets, enrollment_id=OuterRef("enrollment_id"))
    return periods.filter(Q(section_id__in=sections) | Exists(group_matches) | Exists(set_matches))


def published_compositions(offering):
    approvals = CourseCurriculum.objects.filter(course_id=offering.course_id, revoked_at__isnull=True)
    return CourseContentVersion.objects.filter(
        course_id=offering.course_id, status="published", curriculum_id__in=approvals.values("curriculum_id")
    )


def approval(content, course_id):
    return missing(CourseCurriculum.objects.select_for_update(), course_id=course_id,
                   curriculum_id=content.curriculum_id, revoked_at__isnull=True)


def release_source(offering, binding_id, assessment_id):
    binding = missing(OfferingContentBinding.objects.select_for_update(), pk=binding_id,
                      offering=offering, retired_at__isnull=True, effective_at__lte=timezone.now())
    content = missing(CourseContentVersion.objects.select_for_update(), pk=binding.content_version_id,
                      course_id=offering.course_id, status="published")
    approval(content, offering.course_id)
    assessment = missing(AssessmentVersion.objects.select_for_update().filter(
        pk__in=content.assessments.values("assessment_version_id")
    ), pk=assessment_id, status="published")
    return binding, assessment


def policy_fields(row):
    return {field: getattr(row, field) for field in POLICY_FIELDS}


def check_policy(values):
    visible, opens, closes = (values[name] for name in ("visible_from", "opens_at", "closes_at"))
    if not visible <= opens < closes:
        invalid("Visibility must be at or before opening, and closing must follow opening.")
    if values["feedback_at"] is not None and values["feedback_at"] < closes:
        invalid("Feedback time must be at or after the closing time.")


def save_snapshot(release, actor, reason, now):
    ReleaseRevision.objects.create(
        release=release, offering_id=release.offering_id, audience_id=release.audience_id,
        number=release.revision, actor=actor, reason=reason, effective_at=now, **policy_fields(release),
    )


def snapshot_recipients(release, audience, scope):
    periods = audience_periods(audience, scope).filter(
        ~Exists(ReleaseRecipient.objects.filter(release=release, enrollment_id=OuterRef("enrollment_id")))
    )
    # A single INSERT SELECT shares an eligibility snapshot across the whole union.
    sql, params = periods.order_by().values_list("enrollment_id", "section_id").query.sql_with_params()
    with connection.cursor() as cursor:
        cursor.execute(f"""
            INSERT INTO foundation_releaserecipient
              (id, created_at, updated_at, revision, offering_id, release_id, enrollment_id, assigned_section_id, assigned_revision)
            SELECT md5(%s::text || ':' || source.enrollment_id::text)::uuid, statement_timestamp(), statement_timestamp(), 1, %s, %s, source.enrollment_id, source.section_id, %s
              FROM ({sql}) AS source(enrollment_id, section_id)
        """, (release.pk, release.offering_id, release.pk, release.revision, *params))
        return cursor.rowcount


def effective_policy(release, recipient=None, now=None):
    now = now or timezone.now()
    latest = None if recipient is None else recipient.accommodations.filter(effective_at__lte=now).order_by("-effective_at", "-created_at", "-id").first()
    duration, closes, attempts = release.duration_seconds, release.closes_at, release.attempt_limit
    if latest:
        if duration is not None:
            duration += latest.extra_seconds
        closes += timedelta(seconds=latest.deadline_extension_seconds)
        attempts += latest.extra_attempts
    if release.status not in LIVE:
        window = release.status
    elif now < release.visible_from:
        window = "hidden"
    elif now < release.opens_at:
        window = "upcoming"
    elif now < closes:
        window = "open"
    else:
        window = "closed"
    return {"closes_at": closes, "duration_seconds": duration, "attempt_limit": attempts, "window": window}, latest


def assigned_recipients(actor):
    periods = eligible_periods().filter(enrollment__principal=actor)
    return ReleaseRecipient.objects.filter(
        enrollment_id__in=periods.values("enrollment_id"), revoked_at__isnull=True,
        release__status__in=(*LIVE, "closed"), release__visible_from__lte=Now(),
    ).select_related("release__offering__course", "release__assessment_version", "assigned_section")


def staff_recipient(scope, release, recipient_id, *, lock=False):
    query = scope.recipients(release)
    if lock:
        query = query.select_for_update(of=("self",))
    return missing(query, pk=recipient_id)


def replace_selectors(audience, selectors):
    audience.targets.all().delete()
    AudienceTarget.objects.bulk_create([
        AudienceTarget(offering_id=audience.offering_id, audience=audience, **selector)
        for selector in selectors
    ])


@transaction.atomic
def delivery_command(actor, offering_id, operation, data, resource_id=None, recipient_id=None):
    principal = missing(Principal.objects.select_for_update(), pk=actor.pk, local_active=True)
    member = missing(ServiceMembership.objects.select_for_update(), principal=principal, status="active")
    offering = missing(CourseOffering.objects.select_for_update().filter(
        pk__in=AcademicScope(principal, member.role).offerings().values("pk")
    ), pk=offering_id)
    scope = DeliveryScope(principal, member.role, offering, lock=True)
    category, action = operation.split(".")
    obj = None
    recipient = None
    selectors = None
    if category == "audience":
        if action == "remove" and not scope.full:
            raise ServiceError("delivery_grant_required", "Removing a draft audience requires offering-wide authority.", 403)
        if action in ("create", "update"):
            selectors = scope.selectors(data["targets"])
        if action not in ("create", "remove"):
            obj = missing(scope.audiences().select_for_update(), pk=resource_id)
    elif category == "release" and action == "create":
        audience = missing(scope.audiences().select_for_update(), pk=data["audience_id"])
    elif category == "release":
        obj = missing(scope.releases().select_for_update(of=("self",)), pk=resource_id)
        if recipient_id:
            recipient = staff_recipient(scope, obj, recipient_id, lock=True)
    elif category == "binding" and action == "retire" and not scope.full:
        raise ServiceError("delivery_grant_required", "Retiring a binding requires offering-wide authority.", 403)

    fingerprint = hashlib.sha256(json.dumps(
        [operation, offering_id, resource_id, recipient_id, data], cls=DjangoJSONEncoder, sort_keys=True
    ).encode()).hexdigest()
    prior = AuditEvent.objects.filter(actor=principal, request_id=data["request_id"]).first()
    if prior:
        if prior.changes.get("fingerprint") != fingerprint:
            conflict("The request ID was already used for a different operation.")
        return prior.changes["result"]

    now = timezone.now()
    obj_id = uuid.uuid5(uuid.NAMESPACE_URL, f"computorium:delivery:{principal.pk}:{data['request_id']}")
    extra = {}
    if category == "binding":
        if action == "create":
            content = missing(published_compositions(offering).select_for_update(), pk=data["content_version_id"])
            approval(content, offering.course_id)
            obj = OfferingContentBinding.objects.create(
                id=obj_id, offering=offering, content_version=content, approved_by=principal, effective_at=now,
            )
        else:
            obj = missing(OfferingContentBinding.objects.select_for_update(), offering=offering, pk=resource_id)
            revision(obj, data["expected_revision"])
            if obj.retired_at:
                conflict("This binding is already retired.")
            obj.retired_at = now
            obj.revision += 1
            obj.save()
    elif category == "audience":
        if action == "create":
            obj = Audience.objects.create(id=obj_id, offering=offering, name=data["name"], created_by=principal)
            replace_selectors(obj, selectors)
        else:
            if obj is None:
                obj = missing(scope.audiences().select_for_update(), pk=resource_id)
            revision(obj, data["expected_revision"])
            if obj.frozen_at:
                conflict("This audience is frozen.")
            if action == "remove":
                key, number = obj.pk, obj.revision
                obj.targets.all().delete()
                obj.delete()
                obj.pk = key
                extra = {"revision": number, "removed": True}
            else:
                if action == "freeze":
                    obj.frozen_at = now
                else:
                    obj.name = data["name"]
                    replace_selectors(obj, selectors)
                obj.revision += 1
                obj.save()
    elif action == "create":
        binding, assessment = release_source(offering, data["content_binding_id"], data["assessment_version_id"])
        policy = {field: data[field] for field in POLICY_FIELDS if field != "status"}
        check_policy(policy)
        obj = AssessmentRelease.objects.create(
            id=obj_id, offering=offering, content_binding=binding, assessment_version=assessment,
            audience=audience, created_by=principal, release_key=data["release_key"], **policy,
        )
        save_snapshot(obj, principal, data["reason"], now)
    else:
        revision(obj, data["expected_revision"])
        audience = missing(scope.audiences().select_for_update(), pk=obj.audience_id)
        extra = change_release(obj, audience, scope, recipient, principal, action, data, now)

    result = {"id": str(obj.pk), "revision": obj.revision, **extra}
    if category == "release":
        result["status"] = obj.status
    AuditEvent.objects.create(
        actor=principal, offering=offering, course_id=offering.course_id,
        action=f"delivery.{operation}", target_type=type(obj).__name__, target_id=str(obj.pk),
        reason=data["reason"], request_id=data["request_id"],
        changes={"fingerprint": fingerprint, "result": result},
    )
    return result


def change_release(release, audience, scope, recipient, actor, action, data, now):
    if action in ("update", "add", "revoke", "accommodate") and release.status not in (
        ("draft", *LIVE) if action == "update" else LIVE
    ):
        conflict("This release state does not allow that change.")
    if action in ("distribute", "add") and release.closes_at <= now:
        conflict("Extend the release window before distributing or adding recipients.")
    if action == "update":
        check_policy(data)
        for field in POLICY_FIELDS:
            if field != "status":
                setattr(release, field, data[field])
    elif action == "distribute":
        if release.status != "draft":
            conflict("Only a draft can be distributed.")
        revision(audience, data["expected_audience_revision"])
        release_source(scope.offering, release.content_binding_id, release.assessment_version_id)
        if not audience.frozen_at:
            audience.frozen_at = now
            audience.revision += 1
            audience.save()
        release.status = "scheduled" if now < release.opens_at else "open"
    elif action in TRANSITIONS:
        allowed, target = TRANSITIONS[action]
        if release.status not in allowed or (action == "open" and not release.opens_at <= now < release.closes_at):
            conflict("The release cannot enter that state at this time.")
        release.status = target
    elif action in ("revoke", "accommodate") and recipient.revoked_at:
        conflict("The recipient's assignment is already revoked.")

    release.revision += 1
    release.save()
    save_snapshot(release, actor, data["reason"], now)
    if action in ("distribute", "add"):
        count = snapshot_recipients(release, audience, scope)
        if not count:
            conflict("There are no new eligible recipients for this audience.")
        return {"added_count": count}
    if action == "revoke":
        recipient.revoked_at = now
        recipient.revision += 1
        recipient.save(update_fields=["revoked_at", "revision", "updated_at"])
        return {"recipient_id": str(recipient.pk)}
    if action == "accommodate":
        return grant_accommodation(release, recipient, actor, data, now)
    return {}


def grant_accommodation(release, recipient, actor, data, now):
    missing(eligible_periods(release.offering), enrollment_id=recipient.enrollment_id)
    _, latest = effective_policy(release, recipient, now)
    if data.get("supersedes_id") != (latest.pk if latest else None):
        conflict("Select the latest accommodation for this recipient.")
    fields = ("extra_seconds", "deadline_extension_seconds", "extra_attempts")
    adjustment = {field: data[field] for field in fields}
    if not any(adjustment.values()):
        invalid("Provide at least one positive adjustment.")
    if adjustment["extra_seconds"] and release.duration_seconds is None:
        invalid("Extra duration requires a finite base duration.")
    if latest and any(adjustment[field] < getattr(latest, field) for field in fields):
        invalid("Supersession cannot shorten an existing adjustment.")
    applied = Accommodation.objects.create(
        offering_id=release.offering_id, recipient=recipient, supersedes=latest,
        approved_by=actor, reason_code=data["reason_code"], effective_at=now, **adjustment,
    )
    return {"recipient_id": str(recipient.pk), "accommodation_id": str(applied.pk)}
