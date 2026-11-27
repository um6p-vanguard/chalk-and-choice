from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from foundation.administration import eligible_principal
from foundation.models import AuditEvent, Curriculum, CurriculumAuthorGrant


class Command(BaseCommand):
    help="Explicit audited operator creation of a curriculum and initial publisher; no role inheritance."

    def add_arguments(self,parser):
        for name in ("key","title","operator","reason","confirm-service"):
            parser.add_argument("--"+name,required=True)
        parser.add_argument("--auth-user-id",type=int,required=True)

    @transaction.atomic
    def handle(self,*args,**options):
        if options["confirm_service"]!=settings.SERVICE_SLUG or not options["operator"].strip() or not options["reason"].strip():raise CommandError("Explicit service, operator and reason are required.")
        target=eligible_principal(options["auth_user_id"],staff=True)
        curriculum,_=Curriculum.objects.get_or_create(key=options["key"],defaults={"title":options["title"]})
        curriculum=Curriculum.objects.select_for_update().get(pk=curriculum.pk)
        curriculum.full_clean()
        grants=CurriculumAuthorGrant.objects.filter(curriculum=curriculum,revoked_at__isnull=True)
        if grants.filter(principal=target,role="publisher").exists():
            self.stdout.write("Publisher already assigned; no change.");return
        if grants.exists():raise CommandError("A publisher must manage subsequent grants.")
        grant=CurriculumAuthorGrant.objects.create(curriculum=curriculum,principal=target,role="publisher")
        AuditEvent.objects.create(operator=options["operator"].strip(),action="curriculum.bootstrapped",target_type="CurriculumAuthorGrant",target_id=str(grant.pk),reason=options["reason"].strip(),changes={"curriculum_id":str(curriculum.pk),"principal_id":target.pk})
        self.stdout.write("Curriculum and explicit initial publisher prepared and audited.")
