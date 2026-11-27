"""Learner-safe results from the captured feedback window and reviewed scores."""
from decimal import Decimal

from django.db.models import Prefetch
from django.utils.dateparse import parse_datetime

from .evaluation_models import ReviewDecision
from .evaluations import latest
from .reviews import part_result


def permits(feedback, done):
    return feedback == "public" or (feedback == "after_review" and done)


def learner_feedback(attempt, release, now):
    evaluation = latest(attempt)
    if evaluation is None or evaluation.state == "queued":
        return {"evaluation_status": "not_started"}
    if evaluation.state == "operational_failure":
        return {"evaluation_status": "operational_failure"}

    parts = evaluation.parts.select_related("task_part__question_version").prefetch_related(
        Prefetch("decisions", queryset=ReviewDecision.objects.order_by("part_id", "criterion_key", "-revision").distinct(
            "part_id", "criterion_key",
        ), to_attr="current_decisions"),
    ).order_by("task_part__position", "id")
    effective = [(part, part_result(part, part.current_decisions)) for part in parts]
    done = all(result["score"] is not None for _, result in effective)
    status = {"evaluation_status": "complete" if done else "needs_review"}
    timestamp = attempt.policy_snapshot.get("feedback_at")
    captured = parse_datetime(timestamp) if timestamp else None
    if not captured or not release.feedback_at or now < max(captured, release.feedback_at):
        return status
    rows = []
    for part, result in effective:
        if not permits(part.task_part.question_version.marking_contract["feedback"], done):
            continue
        criteria = [
            {key: value for key, value in criterion.items() if key != "feedback"}
            for criterion in result["criteria"] if permits(criterion["feedback"], done)
        ]
        score_visible = len(criteria) == len(result["criteria"])
        rows.append({
            "task_part_id": part.task_part_id, "position": part.task_part.position,
            "score": result["score"] if score_visible else None, "max_score": part.max_score,
            "criteria": criteria,
        })
    all_visible = done and len(rows) == len(effective) and all(row["score"] is not None for row in rows)
    total_score = sum((row["score"] for row in rows), Decimal(0)) if all_visible else None
    total_max = sum((row["max_score"] for row in rows), Decimal(0)) if all_visible else None
    for row in rows:
        for field in ("score", "max_score"):
            if row[field] is not None:
                row[field] = format(row[field], ".4f")
        for criterion in row["criteria"]:
            if criterion["score"] is not None:
                criterion["score"] = format(criterion["score"], ".4f")
    return {
        **status,
        "evaluation_feedback": {
            "schema_version": 1, "generation": evaluation.generation,
            "score": format(total_score, ".4f") if total_score is not None else None,
            "max_score": format(total_max, ".4f") if total_max is not None else None,
            "parts": rows,
        },
    }
