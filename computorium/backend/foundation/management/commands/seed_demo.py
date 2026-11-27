from django.conf import settings
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction


class Command(BaseCommand):
    help = "Load deterministic synthetic academic fixtures; never creates browser sessions."

    def add_arguments(self, parser):
        parser.add_argument("--administration", action="store_true", help="Also load WP02 two-course teams, groups and local populations.")
        parser.add_argument("--authoring", action="store_true", help="Also load WP02 academics and deterministic WP03 authoring recipes.")
        parser.add_argument("--outcomes", action="store_true", help="Also add explicit WP04 local outcome examples on new composition versions.")

        parser.add_argument("--delivery", action="store_true", help="Also assign synthetic WP05 releases.")

        parser.add_argument("--attempts", action="store_true", help="Also assign synthetic WP06 learner-taking releases.")

        parser.add_argument("--artifacts", action="store_true", help="Also assign synthetic WP07 artifact releases.")

    @transaction.atomic
    def handle(self, *args, **options):
        if not settings.DEBUG or not settings.ALLOW_SYNTHETIC_DATA or not settings.DATABASES["default"]["NAME"].startswith("computorium"):
            raise CommandError("Synthetic data requires DEBUG, explicit opt-in and a Computorium database.")
        # A fixture is for a fresh disposable local database, not an upsert over history.
        from foundation.models import Principal
        if Principal.objects.exists():
            raise CommandError("Use a fresh local database; existing academic history is preserved.")
        fixtures = ["academic_demo", "administration_demo"] if options["administration"] or options["authoring"] or options["outcomes"] or options["delivery"] or options["attempts"] or options["artifacts"] else ["academic_demo"]
        call_command("loaddata", *fixtures, verbosity=0)
        if options["authoring"] or options["outcomes"] or options["delivery"] or options["attempts"] or options["artifacts"]:call_command("seed_authoring")
        if options["outcomes"] or options["delivery"] or options["attempts"] or options["artifacts"]:call_command("seed_outcomes")
        if options["delivery"] or options["attempts"] or options["artifacts"]:call_command("seed_delivery")
        if options["attempts"] or options["artifacts"]:call_command("seed_attempts")
        if options["artifacts"]:call_command("seed_artifacts")
        transaction.on_commit(lambda:self.stdout.write("Synthetic academics loaded. Auth sessions were not created."))
