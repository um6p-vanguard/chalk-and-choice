"""Reusable authored definitions; no delivery, outcomes or execution models."""
from django.db import models

from .models import Course, Principal, Record

KINDS = ["code_script", "code_function", "code_class", "numeric", "structured", "mcq", "multi_select", "short_answer", "plot_artifact", "file_artifact"]


class Curriculum(Record):
    key = models.SlugField(max_length=64, unique=True)
    title = models.CharField(max_length=255)
    status = models.CharField(max_length=16, default="active")

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [models.CheckConstraint(condition=models.Q(status__in=["active", "retired"]), name="curriculum_status_valid")]


class CurriculumAuthorGrant(Record):
    curriculum = models.ForeignKey(Curriculum, on_delete=models.PROTECT)
    principal = models.ForeignKey(Principal, on_delete=models.PROTECT)
    role = models.CharField(max_length=16)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=models.Q(role__in=["author", "publisher"]), name="author_role_valid"),
            models.UniqueConstraint(fields=["curriculum", "principal", "role"], condition=models.Q(revoked_at__isnull=True), name="author_active_unique"),
        ]


class CourseCurriculum(Record):
    course = models.ForeignKey(Course, on_delete=models.PROTECT)
    curriculum = models.ForeignKey(Curriculum, on_delete=models.PROTECT)
    approved_by = models.ForeignKey(Principal, on_delete=models.PROTECT)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [models.UniqueConstraint(fields=["course", "curriculum"], condition=models.Q(revoked_at__isnull=True), name="course_curriculum_active_unique")]


class PublishedRecord(Record):
    number = models.PositiveIntegerField()
    status = models.CharField(max_length=16, default="draft")
    digest = models.CharField(max_length=64, null=True, blank=True)
    published_at = models.DateTimeField(null=True, blank=True)
    published_by = models.ForeignKey(Principal, null=True, blank=True, on_delete=models.PROTECT, related_name="+")

    class Meta(Record.Meta):
        abstract = True
        constraints = Record.Meta.constraints + [
            models.CheckConstraint(condition=models.Q(number__gt=0), name="%(class)s_number_positive"),
            models.CheckConstraint(condition=models.Q(status__in=["draft", "published", "retired"]), name="%(class)s_status_valid"),
            models.CheckConstraint(condition=(models.Q(status="draft", digest__isnull=True, published_at__isnull=True, published_by__isnull=True)
                | (models.Q(status__in=["published", "retired"], published_at__isnull=False, published_by__isnull=False, digest__isnull=False) & models.Q(digest__regex=r"^[0-9a-f]{64}$"))), name="%(class)s_publication_metadata"),
        ]


class QuestionVersion(PublishedRecord):
    curriculum = models.ForeignKey(Curriculum, on_delete=models.PROTECT)
    stable_key = models.SlugField(max_length=128)
    parent = models.ForeignKey("self", null=True, blank=True, on_delete=models.PROTECT)
    kind = models.CharField(max_length=32)
    prompt = models.TextField()
    response_schema = models.JSONField()
    public_content = models.JSONField()
    marking_contract = models.JSONField()

    class Meta(PublishedRecord.Meta):
        constraints = PublishedRecord.Meta.constraints + [
            models.UniqueConstraint(fields=["curriculum", "stable_key", "number"], name="question_family_number_unique"),
            models.UniqueConstraint(fields=["id", "curriculum"], name="question_curriculum_unique"),
            models.CheckConstraint(condition=models.Q(kind__in=KINDS), name="question_kind_valid"),
        ]


class AssessmentDefinition(Record):
    curriculum = models.ForeignKey(Curriculum, on_delete=models.PROTECT)
    stable_key = models.SlugField(max_length=128)
    title = models.CharField(max_length=255)
    retired_at = models.DateTimeField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=["curriculum", "stable_key"], name="assessment_key_unique"),
            models.UniqueConstraint(fields=["id", "curriculum"], name="definition_curriculum_unique"),
        ]


class AssessmentVersion(PublishedRecord):
    curriculum = models.ForeignKey(Curriculum, on_delete=models.PROTECT)
    definition = models.ForeignKey(AssessmentDefinition, on_delete=models.PROTECT)
    parent = models.ForeignKey("self", null=True, blank=True, on_delete=models.PROTECT)
    title = models.CharField(max_length=255)
    instructions = models.TextField(blank=True)
    evaluator_contract_version = models.CharField(max_length=32, default="1")
    max_score = models.DecimalField(max_digits=12, decimal_places=4, default=0)
    rubric = models.JSONField(default=dict)

    class Meta(PublishedRecord.Meta):
        constraints = PublishedRecord.Meta.constraints + [
            models.UniqueConstraint(fields=["definition", "number"], name="assessment_number_unique"),
            models.UniqueConstraint(fields=["id", "curriculum"], name="assessment_curriculum_unique"),
            models.CheckConstraint(condition=models.Q(max_score__gte=0, max_score__lte=1000000), name="assessment_score_finite"),
        ]


class TaskPart(Record):
    curriculum = models.ForeignKey(Curriculum, on_delete=models.PROTECT)
    assessment_version = models.ForeignKey(AssessmentVersion, on_delete=models.PROTECT, related_name="parts")
    question_version = models.ForeignKey(QuestionVersion, on_delete=models.PROTECT)
    part_key = models.SlugField(max_length=64)
    position = models.PositiveIntegerField()
    max_score = models.DecimalField(max_digits=12, decimal_places=4)
    required = models.BooleanField(default=True)
    rubric = models.JSONField()

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=["assessment_version", "part_key"], name="part_key_unique"),
            models.UniqueConstraint(fields=["assessment_version", "position"], name="part_position_unique"),
            models.CheckConstraint(condition=models.Q(position__gt=0), name="part_position_positive"),
            models.CheckConstraint(condition=models.Q(max_score__gte=0, max_score__lte=1000000), name="part_score_finite"),
        ]


class InstructionalResource(PublishedRecord):
    curriculum = models.ForeignKey(Curriculum, on_delete=models.PROTECT)
    stable_key = models.SlugField(max_length=128)
    parent = models.ForeignKey("self", null=True, blank=True, on_delete=models.PROTECT)
    title = models.CharField(max_length=255)
    kind = models.CharField(max_length=16, default="reading")
    body = models.TextField(blank=True)
    safe_uri = models.URLField(max_length=2048, blank=True)

    class Meta(PublishedRecord.Meta):
        constraints = PublishedRecord.Meta.constraints + [
            models.UniqueConstraint(fields=["curriculum", "stable_key", "number"], name="resource_number_unique"),
            models.UniqueConstraint(fields=["id", "curriculum"], name="resource_curriculum_unique"),
            models.CheckConstraint(condition=models.Q(kind__in=["reading", "tutorial", "video", "worksheet", "other"]), name="resource_kind_valid"),
            models.CheckConstraint(condition=~models.Q(body="") | ~models.Q(safe_uri=""), name="resource_source_required"),
        ]


class CourseContentVersion(PublishedRecord):
    manifest_version = models.PositiveSmallIntegerField(default=1)
    course = models.ForeignKey(Course, on_delete=models.PROTECT)
    curriculum = models.ForeignKey(Curriculum, on_delete=models.PROTECT)
    parent = models.ForeignKey("self", null=True, blank=True, on_delete=models.PROTECT)

    class Meta(PublishedRecord.Meta):
        constraints = PublishedRecord.Meta.constraints + [
            models.CheckConstraint(condition=models.Q(manifest_version__in=[1, 2]), name="content_manifest_version_valid"),
            models.UniqueConstraint(fields=["course", "curriculum", "number"], name="content_course_number_unique"),
            models.UniqueConstraint(fields=["id", "curriculum"], name="content_curriculum_unique"),
        ]


class ContentAssessment(Record):
    curriculum = models.ForeignKey(Curriculum, on_delete=models.PROTECT)
    content_version = models.ForeignKey(CourseContentVersion, on_delete=models.PROTECT, related_name="assessments")
    assessment_version = models.ForeignKey(AssessmentVersion, on_delete=models.PROTECT)
    position = models.PositiveIntegerField()

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=["content_version", "assessment_version"], name="content_assessment_unique"),
            models.UniqueConstraint(fields=["content_version", "position"], name="content_assessment_position_unique"),
            models.CheckConstraint(condition=models.Q(position__gt=0), name="content_assessment_position_positive"),
        ]


class ContentResource(Record):
    curriculum = models.ForeignKey(Curriculum, on_delete=models.PROTECT)
    content_version = models.ForeignKey(CourseContentVersion, on_delete=models.PROTECT, related_name="resources")
    resource = models.ForeignKey(InstructionalResource, on_delete=models.PROTECT)
    position = models.PositiveIntegerField()
    purpose = models.CharField(max_length=16, default="instruction")

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=["content_version", "resource"], name="content_resource_unique"),
            models.UniqueConstraint(fields=["content_version", "position"], name="content_resource_position_unique"),
            models.CheckConstraint(condition=models.Q(position__gt=0), name="content_resource_position_positive"),
            models.CheckConstraint(condition=models.Q(purpose__in=["instruction", "practice", "reference"]), name="resource_purpose_valid"),
        ]


class LearningOutcome(Record):
    content_version = models.ForeignKey(CourseContentVersion, on_delete=models.PROTECT, related_name="outcomes")
    code = models.CharField(max_length=64)
    statement = models.CharField(max_length=2000)
    position = models.PositiveIntegerField()
    authored_by = models.ForeignKey(Principal, on_delete=models.PROTECT, related_name="+")

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=["content_version", "code"], name="outcome_code_unique"),
            models.UniqueConstraint(fields=["content_version", "position"], deferrable=models.Deferrable.DEFERRED, name="outcome_position_unique"),
            models.UniqueConstraint(fields=["id", "content_version"], name="outcome_parent_unique"),
            models.CheckConstraint(condition=models.Q(code__regex=r"^[A-Za-z][A-Za-z0-9_-]{0,63}$"), name="outcome_code_valid"),
            models.CheckConstraint(condition=models.Q(statement__regex=r"\S"), name="outcome_statement_nonblank"),
            models.CheckConstraint(condition=models.Q(position__gt=0), name="outcome_position_positive"),
        ]
        indexes = [models.Index(fields=["content_version", "position"], name="outcome_authoring_idx")]


class OutcomeMapping(Record):
    content_version = models.ForeignKey(CourseContentVersion, on_delete=models.PROTECT, related_name="outcome_mappings")
    outcome = models.ForeignKey(LearningOutcome, on_delete=models.PROTECT, related_name="mappings")
    task_part = models.ForeignKey(TaskPart, on_delete=models.PROTECT)
    criterion_key = models.CharField(max_length=128)
    authored_by = models.ForeignKey(Principal, on_delete=models.PROTECT, related_name="+")

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=["content_version", "task_part", "criterion_key", "outcome"], name="outcome_mapping_unique"),
            models.CheckConstraint(condition=models.Q(criterion_key__regex=r"^(__part__|[a-z][a-z0-9_-]{0,63})$"), name="mapping_criterion_valid"),
        ]
        indexes = [models.Index(fields=["content_version", "task_part", "criterion_key"], name="outcome_mapping_lookup_idx")]
