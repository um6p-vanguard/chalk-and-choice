import uuid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from django.contrib.postgres.constraints import ExclusionConstraint
from django.contrib.postgres.fields import DateTimeRangeField
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models.functions import Lower, Trim, Upper
from django.utils import timezone


def validate_timezone(value):
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValidationError("Use a valid IANA timezone.") from None


class Record(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    updated_at = models.DateTimeField(auto_now=True)
    revision = models.PositiveIntegerField(default=1)

    class Meta:
        abstract = True
        constraints = [models.CheckConstraint(condition=models.Q(revision__gte=1), name="%(class)s_revision_positive")]


class Principal(models.Model):
    auth_user_id = models.PositiveBigIntegerField(primary_key=True)
    normalized_email = models.EmailField(max_length=254)
    display_name = models.CharField(max_length=255)
    local_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def is_authenticated(self):
        return True

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(auth_user_id__gt=0), name="principal_positive_auth_id"),
            models.CheckConstraint(condition=models.Q(normalized_email=Lower(Trim("normalized_email"))), name="principal_normalized_email"),
            models.UniqueConstraint(Lower("normalized_email"), name="principal_email_unique"),
        ]


class ServiceMembership(Record):
    class Role(models.TextChoices):
        PARTICIPANT = "participant", "Participant"
        EDUCATOR = "educator", "Educator"
        SERVICE_ADMIN = "service_admin", "Service administrator"

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        DISABLED = "disabled", "Disabled"

    principal = models.OneToOneField(Principal, on_delete=models.PROTECT, related_name="membership")
    role = models.CharField(max_length=32, choices=Role.choices)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.ACTIVE)
    provisioned_by = models.CharField(max_length=64)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=models.Q(role__in=["participant", "educator", "service_admin"]), name="membership_role_valid"),
            models.CheckConstraint(condition=models.Q(status__in=["active", "disabled"]), name="membership_status_valid"),
        ]


class Course(Record):
    code = models.CharField(max_length=64, unique=True)
    title = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    status = models.CharField(max_length=16, choices=[("active", "Active"), ("retired", "Retired")], default="active")

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=models.Q(code=Upper(Trim("code"))) & models.Q(code__regex=r"^[A-Z][A-Z0-9_-]{0,63}$"), name="course_code_canonical"),
            models.CheckConstraint(condition=models.Q(status__in=["active", "retired"]), name="course_status_valid"),
        ]


class CourseOffering(Record):
    course = models.ForeignKey(Course, on_delete=models.PROTECT, related_name="offerings")
    academic_year = models.PositiveIntegerField()
    term = models.CharField(max_length=32)
    delivery_key = models.CharField(max_length=64, default="main")
    starts_at = models.DateTimeField()
    ends_at = models.DateTimeField()
    timezone = models.CharField(max_length=64, validators=[validate_timezone])
    status = models.CharField(max_length=16, choices=[(s, s.title()) for s in ["planned", "active", "closed", "archived"]], default="planned")

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=["course", "academic_year", "term", "delivery_key"], name="offering_delivery_unique"),
            models.CheckConstraint(condition=models.Q(ends_at__gt=models.F("starts_at")), name="offering_time_order"),
            models.CheckConstraint(condition=models.Q(academic_year__gte=1900, academic_year__lte=2200), name="offering_year_valid"),
            models.CheckConstraint(condition=models.Q(status__in=["planned", "active", "closed", "archived"]), name="offering_status_valid"),
        ]


class Section(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT, related_name="sections")
    code = models.CharField(max_length=32)
    title = models.CharField(max_length=255)
    status = models.CharField(max_length=16, choices=[("active", "Active"), ("closed", "Closed")], default="active")

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=["offering", "code"], name="section_code_unique"),
            models.UniqueConstraint(fields=["id", "offering"], name="section_scope_unique"),
            models.CheckConstraint(condition=models.Q(status__in=["active", "closed"]), name="section_status_valid"),
        ]


class Enrollment(Record):
    principal = models.ForeignKey(Principal, on_delete=models.PROTECT, related_name="enrollments")
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT, related_name="enrollments")
    status = models.CharField(max_length=16, choices=[(s, s.title()) for s in ["invited", "active", "suspended", "withdrawn", "completed"]], default="invited")
    admitted_at = models.DateTimeField(default=timezone.now)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=["principal", "offering"], name="enrollment_person_offering_unique"),
            models.UniqueConstraint(fields=["id", "offering"], name="enrollment_scope_unique"),
            models.CheckConstraint(condition=models.Q(status__in=["invited", "active", "suspended", "withdrawn", "completed"]), name="enrollment_status_valid"),
        ]


class TimeRange(models.Func):
    function = "TSTZRANGE"
    output_field = DateTimeRangeField()


class EnrollmentPeriod(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    enrollment = models.ForeignKey(Enrollment, on_delete=models.PROTECT, related_name="periods")
    section = models.ForeignKey(Section, null=True, blank=True, on_delete=models.PROTECT)
    status = models.CharField(max_length=16, choices=[(s, s.title()) for s in ["active", "suspended", "withdrawn", "completed"]])
    valid_from = models.DateTimeField()
    valid_until = models.DateTimeField(null=True, blank=True)
    reason = models.TextField()
    actor = models.ForeignKey(Principal, on_delete=models.PROTECT, related_name="recorded_enrollment_periods")

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=models.Q(valid_until__isnull=True) | models.Q(valid_until__gt=models.F("valid_from")), name="enrollment_period_time_order"),
            models.CheckConstraint(condition=models.Q(status__in=["active", "suspended", "withdrawn", "completed"]), name="enrollment_period_status_valid"),
            models.UniqueConstraint(fields=["enrollment"], condition=models.Q(valid_until__isnull=True), name="enrollment_one_open_period"),
            ExclusionConstraint(name="enrollment_period_no_overlap", expressions=[("enrollment", "="), (TimeRange("valid_from", "valid_until", models.Value("[)")), "&&")]),
        ]
        indexes = [models.Index(fields=["offering", "section", "status"], name="period_scope_status_idx")]


class CourseAdministration(Record):
    course = models.ForeignKey(Course, on_delete=models.PROTECT, related_name="administrators")
    principal = models.ForeignKey(Principal, on_delete=models.PROTECT, related_name="course_administrations")
    valid_from = models.DateTimeField(default=timezone.now)
    valid_until = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=models.Q(valid_until__isnull=True) | models.Q(valid_until__gt=models.F("valid_from")), name="course_admin_time_order"),
            ExclusionConstraint(name="course_admin_no_overlap", expressions=[("course", "="), ("principal", "="), (TimeRange("valid_from", "valid_until", models.Value("[)")), "&&")], condition=models.Q(revoked_at__isnull=True)),
        ]


class TeachingAssignment(Record):
    principal = models.ForeignKey(Principal, on_delete=models.PROTECT, related_name="teaching_assignments")
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT, related_name="teaching_assignments")
    section = models.ForeignKey(Section, on_delete=models.PROTECT, null=True, blank=True)
    role = models.CharField(max_length=32, choices=[(s, s.replace("_", " ").title()) for s in ["instructor", "grader", "teaching_assistant"]])
    valid_from = models.DateTimeField(default=timezone.now)
    valid_until = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=models.Q(valid_until__isnull=True) | models.Q(valid_until__gt=models.F("valid_from")), name="teaching_time_order"),
            models.CheckConstraint(condition=models.Q(role__in=["instructor", "grader", "teaching_assistant"]), name="teaching_role_valid"),
            models.UniqueConstraint(fields=["principal", "offering", "role"], condition=models.Q(section__isnull=True, revoked_at__isnull=True, valid_until__isnull=True), name="teaching_whole_offering_unique"),
            models.UniqueConstraint(fields=["principal", "offering", "section", "role"], condition=models.Q(section__isnull=False, revoked_at__isnull=True, valid_until__isnull=True), name="teaching_section_unique"),
        ]
        indexes = [models.Index(fields=["offering", "section", "role"], name="teaching_scope_role_idx")]


class AuditEvent(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    actor = models.ForeignKey(Principal, on_delete=models.PROTECT, null=True, blank=True)
    operator = models.CharField(max_length=128, blank=True)
    machine_actor = models.CharField(max_length=64, blank=True)
    course = models.ForeignKey(Course, on_delete=models.PROTECT, null=True, blank=True)
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT, null=True, blank=True)
    action = models.CharField(max_length=128)
    target_type = models.CharField(max_length=64)
    target_id = models.CharField(max_length=128)
    reason = models.TextField(blank=True)
    changes = models.JSONField(default=dict)
    request_id = models.UUIDField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["actor", "request_id"], name="audit_actor_request_unique"), models.CheckConstraint(
            name="audit_exactly_one_actor",
            condition=(models.Q(actor__isnull=False, operator="", machine_actor="")
                       | (models.Q(actor__isnull=True, machine_actor="") & ~models.Q(operator=""))
                       | (models.Q(actor__isnull=True, operator="") & ~models.Q(machine_actor=""))),
        )]


class StudyGroup(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    section = models.ForeignKey(Section, null=True, blank=True, on_delete=models.PROTECT)
    code = models.CharField(max_length=64)
    title = models.CharField(max_length=255)
    status = models.CharField(max_length=16, default="active", choices=[("active", "Active"), ("archived", "Archived")])

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=["offering", "code"], name="group_code_unique"),
            models.UniqueConstraint(fields=["id", "offering"], name="group_scope_unique"),
            models.CheckConstraint(condition=models.Q(status__in=["active", "archived"]), name="group_status_valid"),
        ]


class GroupMembership(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    group = models.ForeignKey(StudyGroup, on_delete=models.PROTECT, related_name="memberships")
    enrollment = models.ForeignKey(Enrollment, on_delete=models.PROTECT)
    valid_from = models.DateTimeField(default=timezone.now)
    valid_until = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=models.Q(valid_until__isnull=True) | models.Q(valid_until__gt=models.F("valid_from")), name="group_member_time_order"),
            ExclusionConstraint(name="group_member_no_overlap", expressions=[("group", "="), ("enrollment", "="), (TimeRange("valid_from", "valid_until", models.Value("[)")), "&&")]),
        ]


class MentorAssignment(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    group = models.ForeignKey(StudyGroup, on_delete=models.PROTECT, related_name="mentors")
    principal = models.ForeignKey(Principal, on_delete=models.PROTECT)
    valid_from = models.DateTimeField(default=timezone.now)
    valid_until = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    can_review = models.BooleanField(default=False)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=models.Q(valid_until__isnull=True) | models.Q(valid_until__gt=models.F("valid_from")), name="mentor_time_order"),
            ExclusionConstraint(name="mentor_no_overlap", expressions=[("group", "="), ("principal", "="), (TimeRange("valid_from", "valid_until", models.Value("[)")), "&&")], condition=models.Q(revoked_at__isnull=True)),
        ]


class Cohort(Record):
    external_key = models.CharField(max_length=128, null=True, blank=True)
    name = models.CharField(max_length=255)
    admitting_year = models.PositiveIntegerField(null=True, blank=True)
    source = models.CharField(max_length=64, default="local")

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=["source", "external_key"], condition=models.Q(external_key__isnull=False), name="cohort_source_key_unique"),
            models.CheckConstraint(condition=models.Q(admitting_year__isnull=True) | models.Q(admitting_year__gte=1900, admitting_year__lte=2200), name="cohort_year_valid"),
        ]


class CohortMembership(Record):
    cohort = models.ForeignKey(Cohort, on_delete=models.PROTECT)
    principal = models.ForeignKey(Principal, on_delete=models.PROTECT)
    valid_from = models.DateTimeField(default=timezone.now)
    valid_until = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=models.Q(valid_until__isnull=True) | models.Q(valid_until__gt=models.F("valid_from")), name="cohort_member_time_order"),
            ExclusionConstraint(name="cohort_member_no_overlap", expressions=[("cohort", "="), ("principal", "="), (TimeRange("valid_from", "valid_until", models.Value("[)")), "&&")]),
        ]


class LearnerSet(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    name = models.CharField(max_length=255)
    source_cohort = models.ForeignKey(Cohort, null=True, blank=True, on_delete=models.PROTECT)
    frozen_at = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [models.UniqueConstraint(fields=["id", "offering"], name="learner_set_scope_unique")]


class LearnerSetMember(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    learner_set = models.ForeignKey(LearnerSet, on_delete=models.PROTECT, related_name="members")
    enrollment = models.ForeignKey(Enrollment, on_delete=models.PROTECT)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [models.UniqueConstraint(fields=["learner_set", "enrollment"], name="learner_set_member_unique")]


from .content_models import (AssessmentDefinition, AssessmentVersion, ContentAssessment, ContentResource, CourseContentVersion,
    CourseCurriculum, Curriculum, CurriculumAuthorGrant, InstructionalResource, QuestionVersion, TaskPart, LearningOutcome, OutcomeMapping)  # noqa: E402,F401

from .delivery_models import (Accommodation, AssessmentRelease, Audience, AudienceTarget,  # noqa: E402,F401
    OfferingContentBinding, ReleaseRecipient, ReleaseRevision)

from .attempt_models import AssessmentAttempt, AttemptResponse  # noqa: E402,F401

from .artifact_models import Artifact  # noqa: E402,F401

from .evaluation_models import Evaluation, EvaluationPart, ReviewDecision  # noqa: E402,F401
