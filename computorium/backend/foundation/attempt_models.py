"""Native numbered attempts and typed responses."""
from django.contrib.postgres.constraints import ExclusionConstraint
from django.db import models
from django.db.models import F, Q
from django.db.models.functions import Coalesce, Least

from .content_models import AssessmentVersion, CourseContentVersion, TaskPart
from .delivery_models import Accommodation, AssessmentRelease, ReleaseRecipient, ReleaseRevision
from .models import CourseOffering, Enrollment, Record, Section, TimeRange


class AssessmentAttempt(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    release = models.ForeignKey(AssessmentRelease, on_delete=models.PROTECT)
    recipient = models.ForeignKey(ReleaseRecipient, on_delete=models.PROTECT, related_name="attempts")
    enrollment = models.ForeignKey(Enrollment, on_delete=models.PROTECT)
    section = models.ForeignKey(Section, null=True, blank=True, on_delete=models.PROTECT)
    content_version = models.ForeignKey(CourseContentVersion, on_delete=models.PROTECT)
    assessment_version = models.ForeignKey(AssessmentVersion, on_delete=models.PROTECT)
    release_revision = models.ForeignKey(ReleaseRevision, on_delete=models.PROTECT)
    accommodation = models.ForeignKey(Accommodation, null=True, blank=True, on_delete=models.PROTECT)
    manifest_version = models.PositiveSmallIntegerField()
    number = models.PositiveIntegerField()
    state = models.CharField(max_length=12, default="draft", choices=[("draft", "Draft"), ("submitted", "Submitted")])
    started_at = models.DateTimeField()
    deadline_at = models.DateTimeField()
    policy_snapshot = models.JSONField()
    start_request_id = models.UUIDField()
    submitted_at = models.DateTimeField(null=True, blank=True)
    deadline_finalized_at = models.DateTimeField(null=True, blank=True)
    deadline_check_after = models.DateTimeField(null=True, blank=True)
    deadline_issue = models.CharField(max_length=24, blank=True, default="")
    response_digest = models.CharField(max_length=64, null=True, blank=True)
    digest_version = models.PositiveSmallIntegerField(default=1)
    submit_request_id = models.UUIDField(null=True, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=("id", "offering"), name="attempt_offering_unique"),
            models.UniqueConstraint(fields=("recipient", "number"), name="attempt_recipient_number_unique"),
            models.UniqueConstraint(fields=("recipient", "start_request_id"), name="attempt_start_request_unique"),
            models.UniqueConstraint(fields=("recipient", "submit_request_id"), name="attempt_submit_request_unique"),
            models.CheckConstraint(condition=Q(digest_version=1) | Q(digest_version=2, state="submitted"), name="attempt_digest_version"),
            models.CheckConstraint(condition=Q(number__gte=1, manifest_version__in=(1, 2), deadline_at__gt=F("started_at")), name="attempt_snapshot_bounds"),
            models.CheckConstraint(condition=(
                Q(state="draft", submitted_at__isnull=True, response_digest__isnull=True, submit_request_id__isnull=True,
                  deadline_finalized_at__isnull=True)
                | Q(state="submitted", submitted_at__gte=F("started_at"), submitted_at__lt=F("deadline_at"),
                    submitted_at__isnull=False, response_digest__isnull=False, response_digest__regex=r"^[0-9a-f]{64}$",
                    submit_request_id__isnull=False, deadline_finalized_at__isnull=True)
                | Q(state="submitted", submitted_at__isnull=True, submit_request_id__isnull=True,
                    deadline_finalized_at__isnull=False, deadline_finalized_at__gte=F("deadline_at"),
                    response_digest__isnull=False, response_digest__regex=r"^[0-9a-f]{64}$")
            ), name="attempt_submission_shape"),
            models.CheckConstraint(condition=(
                Q(deadline_check_after__isnull=True, deadline_issue="")
                | Q(state="draft", deadline_check_after__isnull=False, deadline_check_after__gt=F("deadline_at"),
                    deadline_issue__in=("", "release_ineligible", "recipient_revoked", "access_inactive",
                                        "artifact_unavailable", "artifact_invalid", "snapshot_changed"))
            ), name="attempt_deadline_check_shape"),
            ExclusionConstraint(name="attempt_nonoverlapping_work", expressions=[
                ("recipient", "="),
                (TimeRange("started_at", Least("deadline_at", "submitted_at"), models.Value("[)")), "&&"),
            ]),
        ]
        indexes = [
            models.Index(fields=("state", "submitted_at", "id"), name="attempt_submission_scan_idx"),
            models.Index(Coalesce("deadline_check_after", "deadline_at"), "id",
                         condition=Q(state="draft"), name="attempt_deadline_due_idx"),
            models.Index(fields=("id",), condition=Q(state="submitted"), name="attempt_handoff_idx"),
        ]


class AttemptResponse(Record):
    offering = models.ForeignKey(CourseOffering, on_delete=models.PROTECT)
    attempt = models.ForeignKey(AssessmentAttempt, on_delete=models.PROTECT, related_name="responses")
    task_part = models.ForeignKey(TaskPart, on_delete=models.PROTECT)
    kind = models.CharField(max_length=16)
    text_value = models.TextField(null=True, blank=True)
    numeric_value = models.CharField(max_length=24, null=True, blank=True)
    structured_value = models.JSONField(null=True, blank=True)
    source_artifact = models.ForeignKey("Artifact", null=True, related_name="source_responses", on_delete=models.PROTECT)
    artifact = models.ForeignKey("Artifact", null=True, related_name="file_responses", on_delete=models.PROTECT)

    @property
    def value(self):
        if self.kind in ("code_script", "code_function", "code_class"):
            return {"source_artifact_id": str(self.source_artifact_id)}
        if self.kind == "file_artifact":
            return {"artifact_id": str(self.artifact_id)}
        if self.kind == "plot_artifact":
            return {"source_artifact_id": str(self.source_artifact_id), "artifact_id": str(self.artifact_id)}
        if self.kind == "short_answer":
            return self.text_value
        if self.kind == "numeric":
            return self.numeric_value
        return self.structured_value

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=("attempt", "task_part"), name="attempt_response_part_unique"),
            models.CheckConstraint(condition=(
                (Q(source_artifact__isnull=True, artifact__isnull=True) & (
                    Q(kind="short_answer", text_value__isnull=False, numeric_value__isnull=True, structured_value__isnull=True)
                    | Q(kind="numeric", text_value__isnull=True, numeric_value__isnull=False, structured_value__isnull=True)
                    | Q(kind__in=("mcq", "multi_select", "structured"), text_value__isnull=True, numeric_value__isnull=True, structured_value__isnull=False)
                )) | (Q(text_value__isnull=True, numeric_value__isnull=True, structured_value__isnull=True) & (
                    Q(kind__in=("code_script", "code_function", "code_class"), source_artifact__isnull=False, artifact__isnull=True)
                    | Q(kind="file_artifact", source_artifact__isnull=True, artifact__isnull=False)
                    | Q(kind="plot_artifact", source_artifact__isnull=False, artifact__isnull=False)
                ))
            ), name="attempt_response_typed_value"),
        ]
