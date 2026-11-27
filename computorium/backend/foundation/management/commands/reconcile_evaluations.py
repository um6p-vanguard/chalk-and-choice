"""Explicit, bounded standalone reconciliation. Dry-run by default."""
import json
from uuid import UUID

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from foundation.evaluations import MAX_PAGE_SIZE, candidates, reconcile_one


class Command(BaseCommand):
    help = "Inspect or process a page of frozen submissions using native WP09 rules."

    def add_arguments(self, parser):
        parser.add_argument("--limit", type=int, default=20)
        parser.add_argument("--after", type=UUID)
        parser.add_argument("--apply", action="store_true")

    def handle(self, **options):
        limit = options["limit"]
        if not 1 <= limit <= MAX_PAGE_SIZE:
            raise CommandError("Choose a limit from 1 to 50.")
        if options["apply"] and settings.COMPUTORIUM_EVALUATION_WORKER_ENABLED:
            raise CommandError("Disable asynchronous evaluation before applying standalone reconciliation.")
        rows = list(candidates(options["after"]).values_list("id", flat=True)[:limit + 1])
        self.stdout.write(json.dumps({
            "schema_version": 1,
            "results": [
                {"attempt_id": str(pk), "state": reconcile_one(pk) if options["apply"] else "candidate"}
                for pk in rows[:limit]
            ],
            "next_after": str(rows[limit - 1]) if len(rows) > limit else None,
        }))
