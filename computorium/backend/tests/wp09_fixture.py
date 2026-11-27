"""Create synthetic, already submitted native work for Chrome and Worker checks."""
import os
import sys
from urllib.parse import urlsplit
from uuid import uuid4


def main():
    db = urlsplit(os.environ.get("DATABASE_URL", ""))
    if (os.environ.get("ALLOW_SYNTHETIC_DATA") != "true" or db.hostname not in ("localhost", "127.0.0.1")
            or not db.path.startswith("/computorium_wp09_")):
        raise SystemExit("Use an explicitly opted-in disposable WP09 database.")
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.test_settings")
    import django
    django.setup()

    from foundation.attempts import attempt_command
    from foundation.evaluations import reconcile_one
    from foundation.models import AssessmentRelease, Principal

    if Principal.objects.exclude(normalized_email__endswith="@computorium.example").exists():
        raise SystemExit("Only synthetic principals may exist in the fixture database.")
    course = sys.argv[1] if len(sys.argv) == 2 else "comp101"
    if course not in ("comp101", "comp201"):
        raise SystemExit("Select comp101 or comp201.")
    actor = Principal.objects.get(pk=1001)
    release = AssessmentRelease.objects.get(release_key=f"evaluation-practice-{course}")
    opened = attempt_command(actor, release.pk, "start", {"request_id": uuid4()})
    values = {"numeric": "0.005", "concept": ["criterion-b"], "method": "Verify residual at each iteration."}
    answers = [{"task_part_id": part.pk, "value": values[part.part_key]} for part in release.assessment_version.parts.all()]
    attempt_command(actor, release.pk, "save", {
        "request_id": uuid4(), "expected_revision": 1, "schema_version": 1, "answers": answers,
    }, opened["id"])
    attempt_command(actor, release.pk, "submit", {"request_id": uuid4(), "expected_revision": 2}, opened["id"])
    if os.environ.get("WP09_FIXTURE_EVALUATE") == "true":
        assert reconcile_one(opened["id"]) == "needs_review"
    print(opened["id"])


if __name__ == "__main__":
    main()
