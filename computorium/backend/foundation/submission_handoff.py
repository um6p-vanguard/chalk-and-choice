"""SubmissionProcessing v1. Usable by the owner without the worker adapter."""
from uuid import NAMESPACE_URL, uuid5

from .attempt_models import AssessmentAttempt


def evaluation_identity(attempt_id, generation=1):
    name = f"urn:computorium:evaluation:v1:{attempt_id}"
    return uuid5(NAMESPACE_URL, name if generation == 1 else f"{name}:generation:{generation}")


def submitted_attempts(after=None):
    query = AssessmentAttempt.objects.filter(state="submitted").order_by("id")
    return query.filter(id__gt=after) if after else query
