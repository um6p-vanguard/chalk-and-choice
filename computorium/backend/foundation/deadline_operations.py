"""Internal read-only operations. The Worker token cannot access this interface."""
from functools import wraps
from secrets import compare_digest
from uuid import UUID

from django.conf import settings
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_GET
from holon_tasks.django_app.models import JobExecution, TaskOutbox

from .attempt_models import AssessmentAttempt
from .evaluations import unevaluated
from .submission_handoff import evaluation_identity
from .deadline_schedule import SWEEP
from .deadlines import due_drafts

PAGE_SIZE = 50


def operations_only(view):
    @wraps(view)
    def authorize(request):
        secret = settings.COMPUTORIUM_OPERATIONS_TOKEN
        if not secret:
            return JsonResponse({"error": "operations_disabled"}, status=404)
        expected = f"Bearer {secret}".encode()
        if not compare_digest(request.headers.get("Authorization", "").encode(), expected):
            return JsonResponse({"error": "operations_authentication_required"}, status=403)
        return view(request)
    return authorize


def handoff_rows(after=None):
    return unevaluated(after)


def handoff_item(attempt):
    return {
        "evaluation_identity": str(evaluation_identity(attempt.pk)),
        "attempt_id": attempt.pk, "attempt_number": attempt.number, "offering_id": attempt.offering_id,
        "release_id": attempt.release_id, "release_revision_id": attempt.release_revision_id,
        "assessment_version_id": attempt.assessment_version_id, "content_version_id": attempt.content_version_id,
        "manifest_version": attempt.manifest_version, "response_digest": attempt.response_digest,
        "digest_version": attempt.digest_version, "submitted_at": attempt.submitted_at,
        "deadline_finalized_at": attempt.deadline_finalized_at, "state": "awaiting_evaluation",
    }


@require_GET
@operations_only
def submissions(request):
    try:
        after = UUID(request.GET["after"]) if "after" in request.GET else None
    except ValueError:
        return JsonResponse({"error": "invalid_cursor"}, status=400)
    rows = list(handoff_rows(after)[:PAGE_SIZE + 1])
    return JsonResponse({
        "schema_version": 1, "results": [handoff_item(row) for row in rows[:PAGE_SIZE]],
        "next_after": rows[PAGE_SIZE - 1].pk if len(rows) > PAGE_SIZE else None,
    })


@require_GET
@operations_only
def metrics(request):
    now = timezone.now()
    drafts = AssessmentAttempt.objects.filter(state="draft", deadline_at__lte=now)
    pending = TaskOutbox.objects.filter(published_at__isnull=True)
    sweep = JobExecution.objects.filter(task_name=SWEEP, status="completed").order_by("-updated_at").first()
    oldest = pending.order_by("created_at").first()
    queued = TaskOutbox.objects.filter(published_at__isnull=False).order_by("-published_at").first()
    delivered = JobExecution.objects.filter(pk=queued.task_id).first() if queued else None
    queue_delay = max(0, (delivered.created_at - queued.published_at).total_seconds()) if delivered else None
    return JsonResponse({
        "overdue_drafts": drafts.count(),
        "eligible_for_deadline_scan": due_drafts(now).count(),
        "deferred_drafts": drafts.exclude(deadline_issue="").count(),
        "awaiting_evaluation": handoff_rows().count(),
        "outbox_pending": pending.count(),
        "outbox_retry_pending": pending.filter(attempts__gt=0).count(),
        "oldest_outbox_seconds": (now - oldest.created_at).total_seconds() if oldest else None,
        "last_sweep_age_seconds": (now - sweep.updated_at).total_seconds() if sweep else None,
        "latest_published_job_delay_seconds": queue_delay,
        "failed_execution_receipts": JobExecution.objects.filter(status="failed").count(),
    })
