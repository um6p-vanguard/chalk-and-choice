"""Read-only inventory and explicitly reviewed recovery of an exact stored object."""
import hashlib
import json
import uuid
from collections import Counter

from django.core.management.base import BaseCommand, CommandError

from foundation.artifact_storage import InvalidObject, MissingObject, storage, verified_stream
from foundation.artifacts import finish
from foundation.errors import ServiceError
from foundation.models import Artifact


class Command(BaseCommand):
    help = "Report private artifact inconsistencies without deletion. Review requires an explicit object and reason."

    def add_arguments(self, parser):
        parser.add_argument("--limit", type=int, default=100)
        parser.add_argument("--review-id", type=uuid.UUID)
        parser.add_argument("--apply", action="store_true")
        parser.add_argument("--reason")

    def handle(self, *args, **options):
        limit, review = options["limit"], options["review_id"]
        if not 1 <= limit <= 1000 or (options["apply"] and not review):
            raise CommandError("Select a bounded inventory or explicitly target a review.")
        reason = (options["reason"] or "").strip()
        if options["apply"] and (not reason or len(reason) > 2000):
            raise CommandError("Supply a reason for the explicit review.")
        try:
            backend = storage()
            if review:
                self.review(backend, review, options["apply"], reason)
            else:
                self.inventory(backend, limit)
        except (ServiceError, OSError):
            raise CommandError("Private artifact storage or review is unavailable.") from None

    def review(self, backend, key, apply, reason):
        row = Artifact.objects.filter(pk=key, scope_kind="delivery", state="quarantined").select_related(
            "owner", "attempt",
        ).first()
        if row is None:
            raise CommandError("No eligible quarantined delivery artifact.")
        try:
            with verified_stream(backend, row):
                pass
        except (InvalidObject, MissingObject):
            raise CommandError("The original validated bytes are missing or do not match the recorded SHA-256.") from None
        if apply:
            finish(row.owner, row.attempt.release_id, row.attempt_id, row.pk, "ready", review_reason=reason)
        self.stdout.write(json.dumps({"id":str(row.pk), "verified":True, "applied":apply}))

    def inventory(self, backend, limit):
        counts = Counter()
        issues = []
        rows = list(Artifact.objects.order_by("id")[:limit+1])
        keys = backend.keys(limit+1)
        registered = set(Artifact.objects.filter(storage_key__in=keys[:limit]).values_list("storage_key", flat=True))
        for row in rows[:limit]:
            counts[row.state] += 1
            properties = []
            try:
                with verified_stream(backend, row):
                    pass
                if row.state == "pending":
                    properties.append("stored_pending")
            except MissingObject:
                properties.append("missing")
            except InvalidObject:
                properties.append("corrupt")
            if row.state == "ready" and not (
                row.source_responses.exists() or row.file_responses.exists() or row.artifact_set.exists()
            ):
                properties.append("unreferenced_ready")
            if row.state == "retained":
                properties.append("submitted_reference")
            for status in properties:
                counts[status] += 1
                if status != "submitted_reference":
                    issues.append({"id":str(row.pk), "status":status})
        for key in keys[:limit]:
            if key in registered:
                continue
            try:
                uuid.UUID(hex=key)
            except ValueError:
                counts["unregistered_stage_or_foreign_entry"] += 1
            else:
                counts["object_without_record"] += 1
                issues.append({"object_fingerprint":hashlib.sha256(key.encode()).hexdigest(), "status":"object_without_record"})
        self.stdout.write(json.dumps({
            "dry_run":True, "counts":dict(counts), "sample":issues,
            "truncated":len(rows)>limit or len(keys)>limit,
        }, sort_keys=True))
