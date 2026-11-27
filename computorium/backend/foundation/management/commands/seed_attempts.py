"""Synthetic learner-taking content and releases, using published source commands."""
import uuid
from datetime import datetime, timezone
from decimal import Decimal

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.db.models import Max

from foundation.authoring import author_command, replace_members, replace_parts
from foundation.delivery import delivery_command
from foundation.models import (
    AssessmentDefinition, AssessmentRelease, AssessmentVersion,
    CourseContentVersion, CourseOffering, Curriculum, Principal, QuestionVersion,
)

from .seed_authoring import stable as wp03
from .seed_outcomes import stable as wp04


def stable(key):
    return uuid.uuid5(uuid.NAMESPACE_URL, "https://computorium.invalid/wp06/" + key)


SPECS = (
    ("concept", "mcq", "Select one interval property.", {"min_choices": 1, "max_choices": 1}),
    ("checks", "multi_select", "Select two or three validation checks.", {"min_choices": 2, "max_choices": 3}),
    ("method", "short_answer", "Describe your verification method.", {"max_length": 400}),
    ("shape", "structured", "Enter a two-by-two matrix of finite numbers.", {
        "rank": 2, "shape": [2, 2], "dtype": "float64", "comparator": "exact",
        "nonfinite": "reject", "max_elements": 4, "max_bytes": 128,
    }),
)
CHOICES = [
    {"id": "k-alpha", "text": "Check input bounds"},
    {"id": "k-beta", "text": "Record a candidate result"},
    {"id": "k-gamma", "text": "Check stopping conditions"},
]


@transaction.atomic
def seed():
    name = settings.DATABASES["default"]["NAME"]
    if (not settings.DEBUG or not settings.ALLOW_SYNTHETIC_DATA
        or not name.startswith(("computorium", "test_computorium"))
        or Principal.objects.exclude(normalized_email__endswith="@computorium.example").exists()
        or AssessmentRelease.objects.filter(release_key__startswith="attempt-practice-").exists()):
        raise CommandError("Use an opted-in disposable WP05 synthetic database without WP06 fixtures.")
    curriculum = Curriculum.objects.get(pk=wp03("curriculum"))
    actor = Principal.objects.get(pk=1005)

    def author(operation, kind, row, course=None, **extra):
        return author_command(
            actor=actor, curriculum_id=curriculum.pk, operation=operation, kind=kind,
            resource_id=row.pk, course_id=course.pk if course else None,
            data={"request_id": stable(operation + str(row.pk)), "reason": "Approved synthetic attempt fixture",
                  "expected_revision": row.revision, **extra},
        )

    questions = [("numeric", QuestionVersion.objects.get(pk=wp03("question:newton-root")))]
    for key, kind, prompt, schema in SPECS:
        public = {"schema_version": 1, "examples": []}
        marking = {"schema_version": 1, "feedback": "private", "evaluation": "manual"}
        if kind in ("mcq", "multi_select"):
            public["choices"] = CHOICES
            marking.update(evaluation="automatic", partial_credit="all_or_nothing",
                           correct_ids=["k-alpha", "k-gamma"] if kind == "multi_select" else ["k-alpha"])
        row = QuestionVersion.objects.create(
            id=stable("question:" + key), curriculum=curriculum, stable_key="wp06-" + key, number=1,
            kind=kind, prompt=prompt, response_schema={"schema_version": 1, **schema},
            public_content=public, marking_contract=marking,
        )
        author("publish", "questions", row)
        questions.append((key, row))
    definition = AssessmentDefinition.objects.create(
        id=stable("definition"), curriculum=curriculum, stable_key="response-practice", title="Response practice",
    )
    assessment = AssessmentVersion.objects.create(
        id=stable("assessment"), definition=definition, curriculum=curriculum, number=1,
        title="Response practice", instructions="Save one response at a time, review your work, and submit.",
        max_score=Decimal(5), rubric={"schema_version": 1},
    )
    replace_parts(assessment, [
        {"question_version_id": row.pk, "part_key": key, "max_score": Decimal(1), "required": key in ("numeric", "concept", "method"),
         "rubric": {"schema_version": 1, "criteria": [
             {"key": "reasoning", "name": "Reasoning", "description": "Synthetic criterion",
              "max_points": "1.0000", "feedback": "private", "evaluation": "manual"}
         ]}}
        for key, row in questions
    ])
    author("publish", "assessments", assessment)

    for course_code, section, duration, limit in (("COMP101", "A", 3600, 2), ("COMP201", "N", 1800, 1)):
        offering = CourseOffering.objects.get(course__code=course_code, term="fall")
        course = offering.course
        earlier = CourseContentVersion.objects.get(pk=wp04("composition:" + course_code))
        number = CourseContentVersion.objects.filter(course=course, curriculum=curriculum).aggregate(Max("number"))["number__max"] + 1
        content = CourseContentVersion.objects.create(
            id=stable("composition:" + course_code), course=course, curriculum=curriculum,
            number=number, parent=earlier,
        )
        replace_members(content, {"assessment_ids": [assessment.pk], "resource_ids": []})
        if course_code == "COMP201":
            outcome = author("outcome.create", "compositions", content, course,
                             code="LO-RESPONSES", statement="Explain and represent a numerical result.", position=1)
            content.refresh_from_db()
            author("mapping.create", "compositions", content, course, outcome_id=uuid.UUID(outcome["outcome_id"]),
                   task_part_id=assessment.parts.get(part_key="numeric").pk, criterion_key="reasoning")
            content.refresh_from_db()
        author("publish", "compositions", content, course)

        def delivery(operation, target=None, recipient=None, **fields):
            return delivery_command(actor, offering.pk, operation, {
                "request_id": stable(course_code + operation), "reason": "Approved synthetic attempt fixture", **fields,
            }, target, recipient)

        binding = delivery("binding.create", content_version_id=content.pk)
        audience = delivery("audience.create", name=f"Response practice · {section}",
                            targets=[{"kind": "section", "id": offering.sections.get(code=section).pk}])
        opens = datetime(2026, 1, 1, tzinfo=timezone.utc)
        closes = datetime(2099, 12, 30 if course_code == "COMP101" else 29, tzinfo=timezone.utc)
        release = delivery(
            "release.create", release_key="attempt-practice-" + course_code.lower(),
            content_binding_id=binding["id"], assessment_version_id=assessment.pk, audience_id=audience["id"],
            visible_from=opens, opens_at=opens, closes_at=closes, duration_seconds=duration,
            attempt_limit=limit, cooldown_seconds=0, grade_policy="manual", feedback_at=None,
        )
        delivery("release.distribute", release["id"], expected_revision=1, expected_audience_revision=1)
        if course_code == "COMP201":
            row = AssessmentRelease.objects.get(pk=release["id"]).recipients.get(enrollment__principal_id=1001)
            delivery("release.accommodate", release["id"], row.pk, expected_revision=2,
                     extra_seconds=900, deadline_extension_seconds=1800, extra_attempts=1,
                     reason_code="approved_extension")


class Command(BaseCommand):
    help = "Publish and distribute synthetic assessments with native WP06 answer types."

    def handle(self, *args, **options):
        seed()
        transaction.on_commit(lambda: self.stdout.write("Synthetic learner-taking releases assigned."))
