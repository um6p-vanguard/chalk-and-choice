"""Synthetic WP05 recipes with stable release identities on existing publications."""
import uuid
from datetime import datetime, timezone

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from foundation.delivery import delivery_command
from foundation.delivery_models import OfferingContentBinding
from foundation.models import CourseContentVersion, CourseOffering, Principal, StudyGroup
from .seed_authoring import stable as wp03
from .seed_outcomes import stable as wp04


def stable(key):
    return uuid.uuid5(uuid.NAMESPACE_URL, "https://computorium.invalid/wp05/" + key)


def seed():
    if not settings.DEBUG or not settings.ALLOW_SYNTHETIC_DATA:
        raise CommandError("Use explicitly opted-in synthetic data.")
    name = settings.DATABASES["default"]["NAME"]
    if not name.startswith(("computorium", "test_computorium")) or Principal.objects.exclude(
        normalized_email__endswith="@computorium.example"
    ).exists() or OfferingContentBinding.objects.exists():
        raise CommandError("Use an isolated WP04 synthetic database without delivery history.")
    actor = Principal.objects.get(pk=1005)
    fixtures = (
        ("COMP101", 2, "binary-newton-101", "A"),
        ("COMP201", 2, "binary-newton-201", "N"),
        ("COMP101", 1, "binary-newton-legacy", "B"),
    )
    for code, version, key, section_code in fixtures:
        offering = CourseOffering.objects.get(course__code=code, term="fall")
        section = offering.sections.get(code=section_code)
        content = CourseContentVersion.objects.get(pk=(wp04 if version == 2 else wp03)("composition:" + code))
        assessment_id = content.assessments.get().assessment_version_id

        def command(operation, resource_id=None, **values):
            return delivery_command(actor, offering.pk, operation, {
                "request_id": stable(key + ":" + operation),
                "reason": "Approved synthetic release fixture",
                **values,
            }, resource_id=resource_id)

        binding = command("binding.create", content_version_id=content.pk)
        targets = [{"kind": "section", "id": section.pk}]
        if code == "COMP101" and section_code == "A":
            group = StudyGroup.objects.get(offering=offering, code="TEAM-A")
            targets.append({"kind": "group", "id": group.pk})
        audience = command("audience.create", name=f"{code} section {section_code}", targets=targets)
        release = command(
            "release.create", content_binding_id=binding["id"], assessment_version_id=assessment_id,
            audience_id=audience["id"], release_key=key,
            visible_from=datetime(2026, 1, 1, tzinfo=timezone.utc),
            opens_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            closes_at=datetime(2099, 12, 31, tzinfo=timezone.utc),
            duration_seconds=3600, attempt_limit=2, cooldown_seconds=0, grade_policy="manual", feedback_at=None,
        )
        command("release.distribute", release["id"], expected_revision=1, expected_audience_revision=1)


class Command(BaseCommand):
    help = "Create synthetic releases referencing original WP03 and WP04 publications."

    @transaction.atomic
    def handle(self, *args, **options):
        seed()
        transaction.on_commit(lambda: self.stdout.write("Synthetic release snapshots assigned."))
