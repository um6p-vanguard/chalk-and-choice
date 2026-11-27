"""Publish WP09 synthetic marking fixtures through the native authoring APIs."""
from datetime import timedelta
from decimal import Decimal
from uuid import NAMESPACE_URL, uuid5

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.db.models import Max
from django.utils import timezone

from foundation.authoring import author_command, replace_members, replace_parts
from foundation.delivery import delivery_command
from foundation.services import provision_member
from foundation.models import (
    AssessmentDefinition, AssessmentRelease, AssessmentVersion, CourseContentVersion, Principal, QuestionVersion,
)


def stable(key):
    return uuid5(NAMESPACE_URL, "https://computorium.invalid/wp09/" + key)


def criterion(key, label, points, method="automatic", feedback="public"):
    return {"key": key, "name": label, "description": "", "max_points": points,
            "evaluation": method, "feedback": feedback}


@transaction.atomic
def seed(feedback_seconds=None):
    database = settings.DATABASES["default"]
    if (not settings.DEBUG or not settings.ALLOW_SYNTHETIC_DATA
            or database["HOST"] not in ("localhost", "127.0.0.1")
            or not database["NAME"].startswith(("computorium", "test_computorium"))
            or Principal.objects.exclude(normalized_email__endswith="@computorium.example").exists()
            or AssessmentRelease.objects.filter(release_key__startswith="evaluation-practice-").exists()):
        raise CommandError("Use an opted-in disposable WP08 database with the synthetic attempt fixtures.")
    releases = list(AssessmentRelease.objects.filter(release_key__in=("attempt-practice-comp101", "attempt-practice-comp201")).select_related(
        "offering__course", "assessment_version__curriculum", "content_binding__content_version",
    ))
    if len(releases) != 2:
        raise CommandError("Load seed_demo --attempts before publishing the evaluation fixtures.")
    actor = Principal.objects.get(pk=1005)
    curriculum = releases[0].assessment_version.curriculum

    def publish(collection, row, course=None):
        author_command(actor=actor, curriculum_id=curriculum.pk, operation="publish", kind=collection,
                       resource_id=row.pk, course_id=course.pk if course else None,
                       data={"expected_revision": row.revision, "reason": "Synthetic evaluation fixture",
                             "request_id": stable("publish:" + str(row.pk))})

    schemas = [
        ("numeric", "numeric", "Give the residual in the declared units.",
         {"format": "decimal", "units": "residual", "nonfinite": "reject"},
         {}, {"evaluation": "automatic", "comparison": "tolerance", "answer": "0", "atol": "0.005", "rtol": "0"},
         [criterion("tolerance", "Residual tolerance", "2.0000")]),
        ("concept", "mcq", "Choose the condition used to test convergence.",
         {"min_choices": 1, "max_choices": 1},
         {"choices": [{"id": "criterion-a", "text": "Residual bound"}, {"id": "criterion-b", "text": "Elapsed time"}]},
         {"evaluation": "automatic", "correct_ids": ["criterion-a"], "partial_credit": "all_or_nothing"},
         [criterion("selection", "Convergence selection", "1.0000")]),
        ("method", "short_answer", "Explain how you would verify convergence and report failure.",
         {"max_length": 400}, {}, {"evaluation": "manual"},
         [criterion("reasoning", "Verification reasoning", "1.0000", "manual"),
          criterion("failure", "Failure analysis", "1.0000", "manual", "private")]),
    ]
    tasks = []
    for key, kind, prompt, response, public, marking, criteria in schemas:
        question = QuestionVersion.objects.create(
            pk=stable("question:" + key), curriculum=curriculum, stable_key="wp09-" + key, number=1,
            kind=kind, prompt=prompt, response_schema={"schema_version": 1, **response},
            public_content={"schema_version": 1, "examples": [], **public},
            marking_contract={"schema_version": 1, "feedback": "public", **marking},
        )
        publish("questions", question)
        tasks.append({"question_version_id": question.pk, "part_key": key, "required": True,
                      "max_score": sum(Decimal(row["max_points"]) for row in criteria),
                      "rubric": {"schema_version": 1, "criteria": criteria}})
    definition = AssessmentDefinition.objects.create(pk=stable("definition"), curriculum=curriculum,
                                                      stable_key="native-evaluation", title="Native evaluation practice")
    assessment = AssessmentVersion.objects.create(
        pk=stable("assessment"), definition=definition, curriculum=curriculum, number=1,
        title="Native evaluation practice", instructions="Compare the residual and explain your verification.",
        max_score=Decimal(5), rubric={"schema_version": 1},
    )
    replace_parts(assessment, tasks)
    publish("assessments", assessment)

    now = timezone.now()
    for original in releases:
        offering = original.offering
        number = CourseContentVersion.objects.filter(course=offering.course, curriculum=curriculum).aggregate(Max("number"))["number__max"] + 1
        content = CourseContentVersion.objects.create(
            course=offering.course, curriculum=curriculum, number=number, parent=original.content_binding.content_version,
        )
        replace_members(content, {"assessment_ids": [assessment.pk], "resource_ids": []})
        publish("compositions", content, offering.course)

        def deliver(operation, target=None, **fields):
            return delivery_command(actor, offering.pk, operation, {
                "request_id": stable(str(offering.pk) + operation), "reason": "Synthetic evaluation fixture", **fields,
            }, target)

        binding = deliver("binding.create", content_version_id=content.pk)
        section = original.recipients.get(enrollment__principal_id=1001).assigned_section_id
        audience = deliver("audience.create", name="Native evaluation practice",
                           targets=[{"kind": "section", "id": section}])
        closes = now + timedelta(seconds=feedback_seconds) if feedback_seconds else original.closes_at
        row = deliver("release.create", release_key="evaluation-practice-" + offering.course.code.lower(),
                      content_binding_id=binding["id"], audience_id=audience["id"], assessment_version_id=assessment.pk,
                      opens_at=original.opens_at, visible_from=original.visible_from, closes_at=closes,
                      duration_seconds=120, attempt_limit=2, cooldown_seconds=0, grade_policy="manual",
                      feedback_at=closes if feedback_seconds else None)
        deliver("release.distribute", row["id"], expected_revision=1, expected_audience_revision=1)
    provision_member(actor.pk, actor.normalized_email, actor.display_name, "educator", True,
                     machine_actor="synthetic-fixture")


class Command(BaseCommand):
    help = "Publish deterministic and manual WP09 practice in synthetic COMP101 and COMP201."

    def add_arguments(self, parser):
        parser.add_argument("--feedback-seconds", type=int)

    def handle(self, **options):
        seconds = options["feedback_seconds"]
        if seconds is not None and not 5 <= seconds <= 300:
            raise CommandError("Use 5 to 300 seconds for the locally released feedback fixture.")
        seed(seconds)
        self.stdout.write("Synthetic native evaluation releases published.")
