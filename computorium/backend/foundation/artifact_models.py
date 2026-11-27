"""Private object identity and provenance."""
from django.db import models
from django.db.models import Q

from .models import CourseOffering, Curriculum, Enrollment, Principal, Record, TaskPart

DELIVERY_PURPOSES = ("source", "file_response", "plot")
CURRICULUM_PURPOSES = ("resource", "private_test")
STATES = ("pending", "ready", "quarantined", "retained")
HEX_SHA = r"^[0-9a-f]{64}$"


class Artifact(Record):
    scope_kind = models.CharField(max_length=12, default="delivery")
    offering = models.ForeignKey(CourseOffering, null=True, on_delete=models.PROTECT)
    curriculum = models.ForeignKey(Curriculum, null=True, on_delete=models.PROTECT)
    enrollment = models.ForeignKey(Enrollment, null=True, on_delete=models.PROTECT)
    attempt = models.ForeignKey("AssessmentAttempt", null=True, related_name="artifacts", on_delete=models.PROTECT)
    task_part = models.ForeignKey(TaskPart, null=True, on_delete=models.PROTECT)
    owner = models.ForeignKey(Principal, on_delete=models.PROTECT)
    purpose = models.CharField(max_length=16)
    storage_key = models.CharField(max_length=32, unique=True)
    display_name = models.CharField(max_length=140)
    media_type = models.CharField(max_length=64)
    byte_size = models.PositiveBigIntegerField()
    raw_sha256 = models.CharField(max_length=64)
    sha256 = models.CharField(max_length=64)
    request_id = models.UUIDField()
    fingerprint = models.CharField(max_length=64)
    state = models.CharField(max_length=12, default="pending")
    completed_at = models.DateTimeField(null=True)
    bound_source = models.ForeignKey("self", null=True, on_delete=models.PROTECT)
    source_sha256 = models.CharField(max_length=64, blank=True, default="")

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=("id", "offering"), name="artifact_offering_unique"),
            models.UniqueConstraint(fields=("attempt", "request_id"), name="artifact_attempt_request_unique"),
            models.UniqueConstraint(fields=("curriculum", "owner", "request_id"), name="artifact_curriculum_request_unique"),
            models.CheckConstraint(condition=(
                Q(scope_kind="delivery", offering__isnull=False, curriculum__isnull=True, enrollment__isnull=False,
                    attempt__isnull=False, task_part__isnull=False, purpose__in=DELIVERY_PURPOSES)
                | Q(scope_kind="curriculum", offering__isnull=True, curriculum__isnull=False, enrollment__isnull=True,
                    attempt__isnull=True, task_part__isnull=True, purpose__in=CURRICULUM_PURPOSES)
            ), name="artifact_exact_scope"),
            models.CheckConstraint(condition=Q(
                state__in=STATES, byte_size__gte=1, byte_size__lte=10_485_760, storage_key__regex=r"^[0-9a-f]{32}$",
                sha256__regex=HEX_SHA, raw_sha256__regex=HEX_SHA, fingerprint__regex=HEX_SHA,
                display_name__regex=r"^[A-Za-z0-9_ -][A-Za-z0-9_. -]*$",
            ), name="artifact_metadata_shape"),
            models.CheckConstraint(condition=(
                Q(state="pending", completed_at__isnull=True) | (~Q(state="pending") & Q(completed_at__isnull=False))
            ), name="artifact_completion_state"),
            models.CheckConstraint(condition=(
                Q(purpose="plot", bound_source__isnull=False, source_sha256__regex=HEX_SHA, media_type="image/png")
                | (~Q(purpose="plot") & Q(bound_source__isnull=True, source_sha256=""))
            ), name="artifact_source_binding"),
            models.CheckConstraint(condition=(
                ~Q(purpose="source") | Q(media_type="text/plain", byte_size__lte=131072)
            ), name="artifact_source_bounds"),
        ]
        indexes = [
            models.Index(fields=("offering", "owner"), name="artifact_quota_idx"),
            models.Index(fields=("state", "id"), name="artifact_reconcile_idx"),
        ]
