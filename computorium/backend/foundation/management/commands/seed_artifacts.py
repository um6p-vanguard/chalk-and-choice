"""Disposable published artifact assessment and optional safe snapshot examples."""
import io
import uuid
from datetime import datetime, timezone
from decimal import Decimal

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.db.models import Max
from PIL import Image

from foundation.artifacts import upload
from foundation.attempts import attempt_command
from foundation.authoring import author_command, replace_members, replace_parts
from foundation.delivery import delivery_command
from foundation.models import (
    AssessmentDefinition, AssessmentRelease, AssessmentVersion, CourseContentVersion, CourseOffering,
    Curriculum, Principal, QuestionVersion,
)

from .seed_authoring import stable as wp03


def stable(key):
    return uuid.uuid5(uuid.NAMESPACE_URL, "https://computorium.invalid/wp07/" + key)


def png():
    stream = io.BytesIO()
    Image.new("RGB", (12, 8), (12, 96, 84)).save(stream, format="PNG")
    return stream.getvalue()


@transaction.atomic
def publish():
    database = settings.DATABASES["default"]["NAME"]
    if (not settings.DEBUG or not settings.ALLOW_SYNTHETIC_DATA
        or not database.startswith(("computorium", "test_computorium"))
        or Principal.objects.exclude(normalized_email__endswith="@computorium.example").exists()
        or AssessmentVersion.objects.filter(pk=stable("assessment")).exists()):
        raise CommandError("Use a disposable, explicitly opted-in synthetic database with WP06 content.")
    curriculum = Curriculum.objects.get(pk=wp03("curriculum"))
    publisher = Principal.objects.get(pk=1005)

    def author(operation, kind, row, course=None):
        return author_command(
            actor=publisher, curriculum_id=curriculum.pk, operation=operation, kind=kind, resource_id=row.pk,
            course_id=course.pk if course else None,
            data={"request_id": stable(operation+str(row.pk)), "reason": "Approved synthetic artifact fixture",
                  "expected_revision": row.revision},
        )

    question_rows = {}
    for key, kind, prompt, media in (
        ("file", "file_artifact", "Upload a literal text or CSV observation.", ["text/plain", "text/csv"]),
        ("plot", "plot_artifact", "Provide a PNG and its source snapshot.", ["image/png"]),
    ):
        row = QuestionVersion.objects.create(
            id=stable("question:"+key), curriculum=curriculum, stable_key="wp07-"+key, number=1, kind=kind,
            prompt=prompt, public_content={"schema_version":1, "examples":[]},
            response_schema={"schema_version":1, "allowed_types":media, "max_bytes":131_072},
            marking_contract={"schema_version":1, "evaluation":"manual", "feedback":"private"},
        )
        author("publish", "questions", row)
        question_rows[key] = row
    script = QuestionVersion.objects.get(pk=wp03("question:binary-search"))
    numeric = QuestionVersion.objects.get(pk=wp03("question:newton-root"))
    definition = AssessmentDefinition.objects.create(
        id=stable("definition"), curriculum=curriculum, stable_key="artifact-practice", title="Artifact practice",
    )
    assessment = AssessmentVersion.objects.create(
        id=stable("assessment"), definition=definition, curriculum=curriculum, number=1,
        title="Artifact practice", instructions="Save source, one file, a source-bound PNG and a number.",
        max_score=Decimal(4), rubric={"schema_version":1},
    )
    parts = []
    for key, row in (("code", script), ("file", question_rows["file"]), ("plot", question_rows["plot"]), ("numeric", numeric)):
        criteria = script.marking_contract["manual_rubric"]["criteria"] if key=="code" else [
            {"key":"evidence", "name":"Evidence", "description":"For manual review",
             "max_points":"1.0000", "feedback":"private", "evaluation":"manual"}
        ]
        parts.append({"question_version_id":row.pk, "part_key":key, "max_score":Decimal(1), "required":True,
                      "rubric":{"schema_version":1, "criteria":criteria}})
    replace_parts(assessment, parts)
    author("publish", "assessments", assessment)

    for code, section in (("COMP101", "A"), ("COMP201", "N")):
        offering = CourseOffering.objects.get(course__code=code, term="fall")
        course = offering.course
        number = (CourseContentVersion.objects.filter(course=course, curriculum=curriculum).aggregate(Max("number"))["number__max"] or 0)+1
        content = CourseContentVersion.objects.create(
            id=stable("composition:"+code), course=course, curriculum=curriculum, number=number,
        )
        replace_members(content, {"assessment_ids":[assessment.pk], "resource_ids":[]})
        author("publish", "compositions", content, course)

        def delivery(operation, target=None, **fields):
            return delivery_command(publisher, offering.pk, operation, {
                "request_id":stable(code+operation), "reason":"Approved synthetic artifact release", **fields,
            }, target)

        binding = delivery("binding.create", content_version_id=content.pk)
        audience = delivery("audience.create", name=f"Artifact practice · {section}",
                            targets=[{"kind":"section","id":offering.sections.get(code=section).pk}])
        opens = datetime(2026, 1, 1, tzinfo=timezone.utc)
        release = delivery(
            "release.create", release_key="artifact-practice-"+code.lower(), content_binding_id=binding["id"],
            assessment_version_id=assessment.pk, audience_id=audience["id"], visible_from=opens,
            opens_at=opens, closes_at=datetime(2099,12,30,tzinfo=timezone.utc), duration_seconds=3600,
            attempt_limit=2, cooldown_seconds=0, grade_policy="manual", feedback_at=None,
        )
        delivery("release.distribute", release["id"], expected_revision=1, expected_audience_revision=1)


def stage_examples():
    actor = Principal.objects.get(pk=1001)
    release = AssessmentRelease.objects.get(release_key="artifact-practice-comp201")
    attempt = uuid.UUID(attempt_command(actor, release.pk, "start", {"request_id":stable("sample-start")})["id"])
    part = release.assessment_version.parts.get(part_key="plot")

    def stage(key, data, suffix, purpose, source=None):
        arguments = {"request_id":stable(key), "task_part_id":part.pk, "purpose":purpose}
        if source:
            arguments["source_artifact_id"] = uuid.UUID(source)
        return upload(actor, release.pk, attempt, arguments, key+suffix, "", lambda:io.BytesIO(data), len(data))["id"]

    first = stage("source-a", b"# synthetic source\n", ".txt", "source")
    image = stage("plot-a", png(), ".png", "plot", first)
    stage("source-b", b"# changed synthetic source\n", ".txt", "source")
    attempt_command(actor, release.pk, "save", {
        "request_id":stable("sample-pair"), "expected_revision":1, "schema_version":1,
        "answers":[{"task_part_id":part.pk, "value":{"source_artifact_id":first, "artifact_id":image}}],
    }, attempt)


class Command(BaseCommand):
    help = "Publish guarded synthetic artifact assessments in COMP101 and COMP201."

    def add_arguments(self, parser):
        parser.add_argument("--snapshots", action="store_true", help="Also stage a valid plot and an unbound new source in private storage.")

    def handle(self, *args, **options):
        if options["snapshots"] and transaction.get_connection().in_atomic_block:
            raise CommandError("Run snapshot staging as a separate command with private storage configured.")
        publish()
        if options["snapshots"]:
            stage_examples()
        self.stdout.write("Synthetic artifact releases assigned.")
