"""Opted-in deterministic native examples, preserving all WP03 publications."""
import json
import os
import uuid
from decimal import Decimal
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from foundation.authoring import author_command, replace_members, replace_parts
from foundation.models import AssessmentVersion, AuditEvent, CourseContentVersion, LearningOutcome, Principal
from .seed_authoring import stable as wp03_id


def stable(key):return uuid.uuid5(uuid.NAMESPACE_URL,"https://computorium.invalid/wp04/"+key)


class Command(BaseCommand):
    help="Add separate tagged synthetic v2 compositions and Newton rubric version; never backfill published WP03 rows."

    @transaction.atomic
    def handle(self,*args,**options):
        name=settings.DATABASES["default"]["NAME"]
        allowed=name.startswith("computorium") or (name.startswith("test_computorium") and os.environ.get("DJANGO_SETTINGS_MODULE")=="config.test_settings")
        if not settings.DEBUG or not settings.ALLOW_SYNTHETIC_DATA or not allowed or Principal.objects.exclude(normalized_email__endswith="@computorium.example").exists():raise CommandError("Use an explicitly opted-in disposable synthetic database.")
        if LearningOutcome.objects.exists() or AssessmentVersion.objects.filter(pk=stable("assessment")).exists():raise CommandError("Existing outcome/content history is preserved; use a fresh synthetic example database.")
        recipe=json.loads((Path(__file__).resolve().parents[2]/"fixtures"/"outcome_examples.json").read_text())
        actor=Principal.objects.get(pk=1005)
        original=AssessmentVersion.objects.get(pk=wp03_id("assessment"),status="published")
        curriculum=original.curriculum
        assessment=AssessmentVersion.objects.create(id=stable("assessment"),curriculum=curriculum,definition=original.definition,number=2,parent=original,title=original.title+" — local outcome criteria",instructions=original.instructions,max_score=original.max_score,rubric=original.rubric)
        parts=[]
        for p in original.parts.order_by("position"):
            parts.append({"question_version_id":p.question_version_id,"part_key":p.part_key,"max_score":p.max_score,"required":p.required,
                "rubric":{"schema_version":1,"criteria":recipe["newton_criteria"]} if p.part_key=="newton-root" else p.rubric})
        replace_parts(assessment,parts)
        AuditEvent.objects.create(actor=actor,action="content.create",target_type="AssessmentVersion",target_id=str(assessment.pk),request_id=stable("created-assessment"),reason="Explicit synthetic Newton criterion version",changes={"curriculum_id":str(curriculum.pk)})
        def perform(operation,obj,course,key,**fields):
            obj.refresh_from_db()
            return author_command(actor=actor,curriculum_id=curriculum.pk,kind="assessments" if obj==assessment else "compositions",resource_id=obj.pk,course_id=course.pk if course else None,
                operation=operation,data={"request_id":stable("request:"+key),"reason":"Explicit synthetic local outcome authoring","expected_revision":obj.revision,**fields})
        perform("publish",assessment,None,"publish-assessment")
        for code,data in recipe["courses"].items():
            old=CourseContentVersion.objects.get(pk=wp03_id("composition:"+code),status="published")
            content=CourseContentVersion.objects.create(id=stable("composition:"+code),course=old.course,curriculum=curriculum,number=2,parent=old)
            replace_members(content,{"assessment_ids":[assessment.pk],"resource_ids":list(old.resources.values_list("resource_id",flat=True))})
            AuditEvent.objects.create(actor=actor,course=old.course,action="content.create",target_type="CourseContentVersion",target_id=str(content.pk),request_id=stable("created:"+code),reason="Explicit new synthetic composition, no backfill",changes={"curriculum_id":str(curriculum.pk)})
            local={}
            for position,o in enumerate(data["outcomes"],1):
                result=perform("outcome.create",content,old.course,code+":"+o["code"],position=position,**o)
                local[o["code"]]=uuid.UUID(result["outcome_id"])
            for i,m in enumerate(data["mappings"]):
                part=assessment.parts.get(part_key=m["part_key"])
                perform("mapping.create",content,old.course,f"{code}:mapping:{i}",outcome_id=local[m["outcome_code"]],task_part_id=part.pk,criterion_key=m["criterion_key"])
            perform("publish",content,old.course,"publish:"+code)
        transaction.on_commit(lambda:self.stdout.write("Native local outcome examples published; original WP03 manifests and all academic scores/contracts preserved."))
