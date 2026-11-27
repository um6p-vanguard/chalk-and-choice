"""Deterministic local recipes, published through the real transaction services."""
import json
import os
import uuid
from decimal import Decimal
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from foundation.authoring import author_command, replace_members, replace_parts
from foundation.content_contracts import question, resource
from foundation.models import (AssessmentDefinition, AssessmentVersion, AuditEvent, Course, CourseContentVersion,
    Curriculum, CurriculumAuthorGrant, InstructionalResource, Principal, QuestionVersion)


def stable(key):return uuid.uuid5(uuid.NAMESPACE_URL,"https://computorium.invalid/wp03/"+key)


class Command(BaseCommand):
    help="Seed deterministic synthetic authoring recipes on an opted-in disposable academic fixture database."

    @transaction.atomic
    def handle(self,*args,**options):
        name=settings.DATABASES["default"]["NAME"]
        allowed=name.startswith("computorium") or (name.startswith("test_computorium") and os.environ.get("DJANGO_SETTINGS_MODULE")=="config.test_settings")
        if not settings.DEBUG or not settings.ALLOW_SYNTHETIC_DATA or not allowed:
            raise CommandError("Synthetic authoring requires DEBUG, explicit opt-in and a Computorium database.")
        if Curriculum.objects.filter(key="synthetic-computing").exists() or Principal.objects.exclude(normalized_email__endswith="@computorium.example").exists():
            raise CommandError("Use a fresh synthetic authoring database; existing content is preserved.")
        actor=Principal.objects.get(pk=1005)
        courses=list(Course.objects.filter(code__in=["COMP101","COMP201"]))
        if len(courses)!=2:raise CommandError("Load the WP02 academic fixtures first.")
        recipe=json.loads((Path(__file__).resolve().parents[2]/"fixtures"/"content_examples.json").read_text())
        curriculum=Curriculum.objects.create(id=stable("curriculum"),key="synthetic-computing",title="Synthetic computing library")
        grant=CurriculumAuthorGrant.objects.create(id=stable("publisher"),curriculum=curriculum,principal=actor,role="publisher")
        CurriculumAuthorGrant.objects.create(id=stable("author"),curriculum=curriculum,principal_id=1002,role="author")
        AuditEvent.objects.create(operator="synthetic-fixture",action="curriculum.bootstrapped",target_type="CurriculumAuthorGrant",target_id=str(grant.pk),reason="Explicit disposable authoring fixture",changes={"curriculum_id":str(curriculum.pk)})
        def perform(operation,kind=None,obj=None,course=None,**data):
            return author_command(actor=actor,curriculum_id=curriculum.pk,operation=operation,kind=kind,resource_id=obj.pk if obj else None,course_id=course.pk if course else None,
                data={"request_id":stable(f"request:{operation}:{kind}:{obj.pk if obj else course.pk}"),"reason":"Explicit deterministic synthetic authoring",**data})
        def created(obj):
            AuditEvent.objects.create(actor=actor,action="content.create",target_type=obj.__class__.__name__,target_id=str(obj.pk),reason="Deterministic synthetic draft",request_id=stable("created:"+str(obj.pk)),changes={"curriculum_id":str(curriculum.pk)})
        for course in courses:perform("approval.create",course=course)
        questions={}
        for d in recipe["questions"]:
            question(d["kind"],d["prompt"],d["response_schema"],d["public_content"],d["marking_contract"])
            q=QuestionVersion.objects.create(id=stable("question:"+d["stable_key"]),curriculum=curriculum,number=1,**d);created(q)
            perform("publish","questions",q,expected_revision=1);questions[d["stable_key"]]=q
        d=recipe["assessment"]
        definition=AssessmentDefinition.objects.create(id=stable("definition"),curriculum=curriculum,stable_key=d["stable_key"],title=d["title"])
        assessment=AssessmentVersion.objects.create(id=stable("assessment"),curriculum=curriculum,definition=definition,number=1,title=d["title"],instructions=d["instructions"],max_score=Decimal(d["max_score"]),rubric={"schema_version":1})
        parts=[{**{k:v for k,v in p.items() if k!="question_key"},"question_version_id":questions[p["question_key"]].pk,"max_score":Decimal(p["max_score"])} for p in d["parts"]]
        replace_parts(assessment,parts);created(assessment);perform("publish","assessments",assessment,expected_revision=1)
        d=recipe["resource"];resource(d["body"],d["safe_uri"])
        reading=InstructionalResource.objects.create(id=stable("resource"),curriculum=curriculum,number=1,**d);created(reading);perform("publish","resources",reading,expected_revision=1)
        for course in courses:
            content=CourseContentVersion.objects.create(id=stable("composition:"+course.code),course=course,curriculum=curriculum,number=1)
            replace_members(content,{"assessment_ids":[assessment.pk],"resource_ids":[reading.pk]});created(content)
            perform("publish","compositions",content,course,expected_revision=1)
        transaction.on_commit(lambda:self.stdout.write("Synthetic immutable content published. No releases, execution, enrollments or grades created."))
