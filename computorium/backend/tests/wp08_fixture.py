"""Create a real, already-due empty attempt in a disposable browser/Worker DB.

Run after seed_demo --attempts. For a second draft on restart, pass comp201.
"""
import os
import sys
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4


def main():
    url = urlsplit(os.environ["DATABASE_URL"])
    if (os.environ.get("ALLOW_SYNTHETIC_DATA") != "true"
            or url.hostname not in ("localhost", "127.0.0.1") or not url.path.startswith("/computorium_wp08_")):
        raise SystemExit("Use an explicitly opted-in disposable WP08 database.")
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.test_settings")
    import django
    django.setup()
    from django.utils import timezone
    from foundation.attempts import attempt_command
    from foundation.models import AssessmentRelease, Principal
    if Principal.objects.exclude(normalized_email__endswith="@computorium.example").exists():
        raise SystemExit("Only synthetic principals may exist in the fixture database.")
    course = sys.argv[1] if len(sys.argv) == 2 else "comp101"
    if course not in ("comp101", "comp201"):
        raise SystemExit("Select comp101 or comp201.")
    actor = Principal.objects.get(pk=1001)
    release = AssessmentRelease.objects.get(release_key=f"attempt-practice-{course}")
    recipient = release.recipients.get(enrollment__principal=actor)
    now = timezone.now()
    duration = release.duration_seconds
    accommodation = recipient.accommodations.filter(
        effective_at__lte=now - timedelta(seconds=duration + 1),
    ).order_by("-effective_at").first()
    if accommodation:
        duration += accommodation.extra_seconds
    with patch("foundation.attempts.timezone.now", return_value=now - timedelta(seconds=duration + 1)):
        receipt = attempt_command(actor, release.pk, "start", {"request_id": uuid4()})
    print(receipt["id"])


if __name__ == "__main__":
    main()
