"""Frozen native grading generations and append-only review decisions."""
from django.db import models
from django.db.models import F, Q

from .models import Record

PENDING_STATES = ("queued", "operational_failure")
FINISHED_STATES = ("complete", "needs_review")
OUTCOMES = ("correct", "incorrect", "partial", "unanswered", "blank", "invalid", "manual")
REVIEW_ACTIONS = ("accept", "reject", "adjust", "void")


class Evaluation(Record):
    offering = models.ForeignKey("CourseOffering", on_delete=models.PROTECT)
    attempt = models.ForeignKey("AssessmentAttempt", on_delete=models.PROTECT, related_name="evaluations")
    generation = models.PositiveIntegerField()
    rule_version = models.CharField(max_length=24)
    response_digest = models.CharField(max_length=64)
    input_digest = models.CharField(max_length=64)
    supersedes = models.OneToOneField("self", null=True, on_delete=models.PROTECT, related_name="replacement")
    initiator = models.ForeignKey("Principal", null=True, on_delete=models.PROTECT)
    machine_actor = models.CharField(max_length=24, blank=True)
    request_id = models.UUIDField()
    state = models.CharField(max_length=24, default="queued")
    lease_until = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    failure_code = models.CharField(max_length=24, blank=True)

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=("id", "offering"), name="evaluation_offering_unique"),
            models.UniqueConstraint(fields=("attempt", "generation"), name="evaluation_generation_unique"),
            models.CheckConstraint(condition=(
                Q(generation=1, supersedes__isnull=True, initiator__isnull=True, machine_actor="native_evaluator")
                | Q(generation__gt=1, supersedes__isnull=False, initiator__isnull=False, machine_actor="")
            ), name="evaluation_generation_shape"),
            models.CheckConstraint(condition=(
                Q(state="queued", finished_at__isnull=True, failure_code="")
                | Q(state="operational_failure", finished_at__isnull=True, failure_code="frozen_input_unavailable")
                | Q(state__in=FINISHED_STATES, finished_at__isnull=False, lease_until__isnull=True, failure_code="")
            ), name="evaluation_state_shape"),
            models.CheckConstraint(condition=Q(response_digest__regex=r"^[0-9a-f]{64}$",
                                               input_digest__regex=r"^[0-9a-f]{64}$"),
                                   name="evaluation_digest_shape"),
        ]
        indexes = [models.Index(fields=("attempt", "lease_until"), condition=Q(state__in=PENDING_STATES),
                                name="evaluation_recovery_idx")]


class EvaluationPart(Record):
    offering = models.ForeignKey("CourseOffering", on_delete=models.PROTECT)
    evaluation = models.ForeignKey(Evaluation, on_delete=models.PROTECT, related_name="parts")
    task_part = models.ForeignKey("TaskPart", on_delete=models.PROTECT)
    response = models.ForeignKey("AttemptResponse", null=True, on_delete=models.PROTECT)
    outcome = models.CharField(max_length=16)
    score = models.DecimalField(max_digits=12, decimal_places=4, null=True)
    max_score = models.DecimalField(max_digits=12, decimal_places=4)
    criterion_results = models.JSONField()

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=("id", "offering"), name="evaluation_part_offering_unique"),
            models.UniqueConstraint(fields=("evaluation", "task_part"), name="evaluation_part_task_unique"),
            models.CheckConstraint(condition=Q(outcome__in=OUTCOMES, max_score__gte=0, max_score__lte=1000000)
                                   & (Q(score__isnull=True) | Q(score__gte=0, score__lte=F("max_score"))),
                                   name="evaluation_part_score_shape"),
        ]


class ReviewDecision(Record):
    offering = models.ForeignKey("CourseOffering", on_delete=models.PROTECT)
    part = models.ForeignKey(EvaluationPart, on_delete=models.PROTECT, related_name="decisions")
    reviewer = models.ForeignKey("Principal", on_delete=models.PROTECT)
    criterion_key = models.CharField(max_length=64, null=True)
    action = models.CharField(max_length=8)
    score = models.DecimalField(max_digits=12, decimal_places=4, null=True)
    reason = models.CharField(max_length=1000)
    request_id = models.UUIDField()
    supersedes = models.OneToOneField("self", null=True, on_delete=models.PROTECT, related_name="replacement")

    class Meta(Record.Meta):
        constraints = Record.Meta.constraints + [
            models.UniqueConstraint(fields=("part", "revision"), name="review_part_revision_unique"),
            models.UniqueConstraint(fields=("reviewer", "request_id"), name="review_actor_request_unique"),
            models.CheckConstraint(condition=Q(action__in=REVIEW_ACTIONS), name="review_action_valid"),
            models.CheckConstraint(condition=(
                Q(action="void", score__isnull=True)
                | Q(action__in=("accept", "reject", "adjust"), score__isnull=False, score__gte=0, score__lte=1000000)
            ), name="review_score_shape"),
        ]
