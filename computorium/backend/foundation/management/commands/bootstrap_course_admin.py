from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from foundation.models import AuditEvent, Course, CourseAdministration, Principal, ServiceMembership
from foundation.scope import effective


class Command(BaseCommand):
    help = "Explicit operator bootstrap for one course; never inherits a central role."

    def add_arguments(self, parser):
        parser.add_argument("--auth-user-id", type=int, required=True)
        parser.add_argument("--course-code", required=True)
        parser.add_argument("--course-title", required=True)
        parser.add_argument("--operator", required=True)
        parser.add_argument("--reason", required=True)
        parser.add_argument("--confirm-service", required=True)

    @transaction.atomic
    def handle(self, *args, **options):
        if options["confirm_service"] != settings.SERVICE_SLUG or not options["operator"].strip() or not options["reason"].strip():
            raise CommandError("Explicit service confirmation, operator and reason are required.")
        principal = Principal.objects.select_for_update().filter(pk=options["auth_user_id"], local_active=True).first()
        if principal is None or not ServiceMembership.objects.select_for_update().filter(principal=principal, status="active", role__in=["educator", "service_admin"]).first():
            raise CommandError("Provision an active educator/service administrator first.")
        code = options["course_code"].strip().upper()
        course, _ = Course.objects.get_or_create(code=code, defaults={"title": options["course_title"].strip()})
        course.full_clean()
        course = Course.objects.select_for_update().get(pk=course.pk)
        grants = effective(CourseAdministration.objects.filter(course=course), timezone.now())
        if grants.filter(principal=principal).exists():
            self.stdout.write("Course administration already assigned; no change.")
            return
        if grants.exists():
            raise CommandError("This course already has an administrator; use its scoped grant workflow.")
        grant = CourseAdministration.objects.create(course=course, principal=principal)
        AuditEvent.objects.create(operator=options["operator"].strip(), course=course, action="course_admin.bootstrapped", target_type="CourseAdministration", target_id=str(grant.pk), reason=options["reason"].strip(), changes={"principal_id": principal.pk})
        self.stdout.write("Course administration assigned and audited.")
