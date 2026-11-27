"""Offering-local delivery records and typed policy history."""
from django.db import models
from django.db.models import F, Q
from django.utils import timezone

from .content_models import AssessmentVersion, CourseContentVersion
from .models import CourseOffering, Enrollment, LearnerSet, Principal, Record, Section, StudyGroup

GRADE_POLICIES = ("highest", "latest", "first", "manual")
RELEASE_STATES = ("draft", "scheduled", "open", "closed", "cancelled", "archived")
ACCOMMODATION_REASONS = ("accessibility", "approved_extension", "technical_interruption", "administrative")
MAX_SECONDS = 31_536_000
MAX_ATTEMPTS = 1000


def scoped():
    return models.UniqueConstraint(fields=("id", "offering"), name="%(class)s_offering_unique")


class OfferingContentBinding(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    content_version = models.ForeignKey(CourseContentVersion, on_delete=models.PROTECT)
    approved_by = models.ForeignKey(Principal, on_delete=models.PROTECT)
    effective_at = models.DateTimeField(default=timezone.now)
    retired_at = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            scoped(),
            models.UniqueConstraint(fields=("offering", "content_version"), condition=Q(retired_at__isnull=True), name="active_binding_unique"),
            models.CheckConstraint(condition=Q(retired_at__isnull=True) | Q(retired_at__gte=F("effective_at")), name="binding_retirement_order"),
        ]


class Audience(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    name = models.CharField(max_length=255)
    created_by = models.ForeignKey(Principal, on_delete=models.PROTECT)
    frozen_at = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            scoped(),
            models.CheckConstraint(condition=Q(name__regex=r"\S"), name="audience_name_nonblank"),
        ]


class AudienceTarget(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    audience = models.ForeignKey(Audience, related_name="targets", on_delete=models.PROTECT)
    whole_offering = models.BooleanField(default=False)
    section = models.ForeignKey(Section, null=True, blank=True, on_delete=models.PROTECT)
    group = models.ForeignKey(StudyGroup, null=True, blank=True, on_delete=models.PROTECT)
    learner_set = models.ForeignKey(LearnerSet, null=True, blank=True, on_delete=models.PROTECT)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=(
                Q(whole_offering=True, section__isnull=True, group__isnull=True, learner_set__isnull=True)
                | Q(whole_offering=False, section__isnull=False, group__isnull=True, learner_set__isnull=True)
                | Q(whole_offering=False, section__isnull=True, group__isnull=False, learner_set__isnull=True)
                | Q(whole_offering=False, section__isnull=True, group__isnull=True, learner_set__isnull=False)
            ), name="audience_target_exactly_one"),
            models.UniqueConstraint(fields=("audience", "whole_offering"), condition=Q(whole_offering=True), name="audience_whole_unique"),
            *[models.UniqueConstraint(fields=("audience", field), name=f"audience_{field}_unique") for field in ("section", "group", "learner_set")],
        ]


POLICY_FIELDS = ("status", "visible_from", "opens_at", "closes_at", "duration_seconds", "attempt_limit", "cooldown_seconds", "grade_policy", "feedback_at")


class DeliveryPolicy(Record):
    status = models.CharField(max_length=12, choices=[(x, x) for x in RELEASE_STATES], default="draft")
    visible_from = models.DateTimeField()
    opens_at = models.DateTimeField()
    closes_at = models.DateTimeField()
    duration_seconds = models.PositiveIntegerField(null=True, blank=True)
    attempt_limit = models.PositiveIntegerField(default=1)
    cooldown_seconds = models.PositiveIntegerField(default=0)
    grade_policy = models.CharField(max_length=8, choices=[(x, x) for x in GRADE_POLICIES], default="manual")
    feedback_at = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        abstract = True
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=Q(status__in=RELEASE_STATES, grade_policy__in=GRADE_POLICIES), name="%(class)s_policy_choices"),
            models.CheckConstraint(condition=Q(visible_from__lte=F("opens_at"), opens_at__lt=F("closes_at")), name="%(class)s_window_order"),
            models.CheckConstraint(condition=Q(feedback_at__isnull=True) | Q(feedback_at__gte=F("closes_at")), name="%(class)s_feedback_order"),
            models.CheckConstraint(condition=Q(duration_seconds__isnull=True) | Q(duration_seconds__range=(1, MAX_SECONDS)), name="%(class)s_duration_bounds"),
            models.CheckConstraint(condition=Q(attempt_limit__range=(1, MAX_ATTEMPTS), cooldown_seconds__range=(0, MAX_SECONDS)), name="%(class)s_limit_bounds"),
        ]


class AssessmentRelease(DeliveryPolicy):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    content_binding = models.ForeignKey(OfferingContentBinding, on_delete=models.PROTECT)
    assessment_version = models.ForeignKey(AssessmentVersion, on_delete=models.PROTECT)
    audience = models.ForeignKey(Audience, on_delete=models.PROTECT)
    created_by = models.ForeignKey(Principal, on_delete=models.PROTECT)
    release_key = models.SlugField(max_length=128)

    class Meta(DeliveryPolicy.Meta):
        constraints = DeliveryPolicy.Meta.constraints + [
            scoped(),
            models.UniqueConstraint(fields=("offering", "release_key"), name="release_offering_key_unique"),
            models.CheckConstraint(condition=Q(release_key__regex=r"^[a-z][a-z0-9_-]{0,127}$"), name="release_key_valid"),
        ]
        indexes = [models.Index(fields=("offering", "status", "visible_from"), name="release_visibility_idx")]


class ReleaseRevision(DeliveryPolicy):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    release = models.ForeignKey(AssessmentRelease, related_name="revisions", on_delete=models.PROTECT)
    audience = models.ForeignKey(Audience, on_delete=models.PROTECT)
    number = models.PositiveIntegerField()
    actor = models.ForeignKey(Principal, on_delete=models.PROTECT)
    reason = models.CharField(max_length=2000)
    effective_at = models.DateTimeField(default=timezone.now)

    class Meta(DeliveryPolicy.Meta):
        constraints = DeliveryPolicy.Meta.constraints + [
            models.UniqueConstraint(fields=("release", "number"), name="release_revision_number_unique"),
            models.CheckConstraint(condition=Q(number__gte=1, reason__regex=r"\S"), name="release_revision_provenance"),
        ]


class ReleaseRecipient(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    release = models.ForeignKey(AssessmentRelease, related_name="recipients", on_delete=models.PROTECT)
    enrollment = models.ForeignKey(Enrollment, on_delete=models.PROTECT)
    assigned_section = models.ForeignKey(Section, null=True, blank=True, on_delete=models.PROTECT)
    assigned_revision = models.PositiveIntegerField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            scoped(),
            models.UniqueConstraint(fields=("release", "enrollment"), name="release_enrollment_unique"),
            models.CheckConstraint(condition=Q(assigned_revision__gte=1), name="recipient_assigned_revision_positive"),
        ]


class Accommodation(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    recipient = models.ForeignKey(ReleaseRecipient, related_name="accommodations", on_delete=models.PROTECT)
    supersedes = models.OneToOneField("self", null=True, blank=True, on_delete=models.PROTECT)
    approved_by = models.ForeignKey(Principal, on_delete=models.PROTECT)
    effective_at = models.DateTimeField(default=timezone.now)
    reason_code = models.CharField(max_length=32, choices=[(x, x) for x in ACCOMMODATION_REASONS])
    extra_seconds = models.PositiveIntegerField(default=0)
    deadline_extension_seconds = models.PositiveIntegerField(default=0)
    extra_attempts = models.PositiveIntegerField(default=0)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=("id", "recipient", "offering"), name="accommodation_chain_key"),
            models.UniqueConstraint(fields=("recipient",), condition=Q(supersedes__isnull=True), name="accommodation_one_root"),
            models.CheckConstraint(condition=Q(
                reason_code__in=ACCOMMODATION_REASONS,
                extra_seconds__range=(0, MAX_SECONDS),
                deadline_extension_seconds__range=(0, MAX_SECONDS),
                extra_attempts__range=(0, MAX_ATTEMPTS),
            ) & (Q(extra_seconds__gt=0) | Q(deadline_extension_seconds__gt=0) | Q(extra_attempts__gt=0)), name="accommodation_policy_bounds"),
        ]
