"""Explicit typed authoring routes and public/private projection boundaries."""
import json
from django.db import IntegrityError, OperationalError
from django.db.models import Q
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.parsers import BaseParser
from rest_framework.views import APIView

from .admin_api import Input, StrictInteger, page
from .administration import missing
from .authoring import AuthorScope, MODELS, author_command, public_version
from .content_contracts import KINDS, bounded, decimal, key
from .errors import ServiceError
from .models import CourseCurriculum, CurriculumAuthorGrant
from .views import StrictBoolean


class AuthorJSONParser(BaseParser):
    media_type="application/json"

    def parse(self,stream,media_type=None,parser_context=None):
        raw=stream.read(65537)
        if len(raw)>65536:raise ServiceError("content_too_large","Authoring requests must fit within 64 KiB.",422)
        def unique(pairs):
            result={}
            for key,value in pairs:
                if key in result:raise ValueError("Duplicate JSON key")
                result[key]=value
            return result
        def constant(value):raise ValueError("Nonfinite JSON number")
        try:return json.loads(raw,object_pairs_hook=unique,parse_constant=constant)
        except (ValueError,TypeError,UnicodeError,RecursionError):raise ServiceError("invalid_json","Use bounded valid JSON without duplicate keys or nonfinite values.",422) from None


class AuthorAPIView(APIView):
    parser_classes=[AuthorJSONParser]


class Points(serializers.Field):
    def to_internal_value(self,data):return decimal(data)
    def to_representation(self,value):return str(value)


class StableKey(serializers.CharField):
    def to_internal_value(self,data):
        result=super().to_internal_value(data);key(result);return result


class StrictShape(serializers.Serializer):
    def to_internal_value(self,data):
        if not isinstance(data,dict) or set(data)-set(self.fields):raise serializers.ValidationError("Unknown fields.")
        return super().to_internal_value(data)


class PartInput(StrictShape):
    question_version_id=serializers.UUIDField()
    part_key=StableKey(max_length=64)
    max_score=Points()
    required=StrictBoolean()
    rubric=serializers.JSONField()


class QuestionInput(Input):
    stable_key=StableKey(max_length=64,required=False)
    kind=serializers.ChoiceField(choices=sorted(KINDS))
    prompt=serializers.CharField(max_length=16000)
    response_schema=serializers.JSONField()
    public_content=serializers.JSONField()
    marking_contract=serializers.JSONField()
    expected_revision=StrictInteger(min_value=1,required=False)


class AssessmentInput(Input):
    stable_key=StableKey(max_length=64,required=False)
    title=serializers.CharField(max_length=255)
    instructions=serializers.CharField(max_length=16000,allow_blank=True)
    max_score=Points()
    parts=PartInput(many=True,max_length=50,allow_empty=False)
    expected_revision=StrictInteger(min_value=1,required=False)


class ResourceInput(Input):
    stable_key=StableKey(max_length=64,required=False)
    title=serializers.CharField(max_length=255)
    kind=serializers.ChoiceField(choices=["reading","tutorial","video","worksheet","other"])
    body=serializers.CharField(max_length=16000,allow_blank=True)
    safe_uri=serializers.CharField(max_length=2048,allow_blank=True)
    expected_revision=StrictInteger(min_value=1,required=False)


class CompositionInput(Input):
    assessment_ids=serializers.ListField(child=serializers.UUIDField(),max_length=50)
    resource_ids=serializers.ListField(child=serializers.UUIDField(),max_length=50)
    expected_revision=StrictInteger(min_value=1,required=False)


class VersionAction(Input):
    expected_revision=StrictInteger(min_value=1)


class CompositionCloneInput(VersionAction):
    copy_outcomes=StrictBoolean(required=False,default=False)
    destination_course_id=serializers.UUIDField(required=False)


class GrantInput(Input):
    principal_id=StrictInteger(min_value=1,max_value=2**63-1)
    role=serializers.ChoiceField(choices=["author","publisher"])


def write(request,operation,curriculum_id,kind=None,resource_id=None,course_id=None,*,bound_fields=None):
    if operation.startswith(("outcome.","mapping.")):
        from .outcome_api import INPUTS
        shape=INPUTS[operation]
    elif operation=="clone" and kind=="compositions":shape=CompositionCloneInput
    else:shape=VersionAction if operation in ("publish","retire","clone","grant.revoke","approval.revoke") else GrantInput if operation=="grant.create" else Input if operation=="approval.create" else {"questions":QuestionInput,"assessments":AssessmentInput,"resources":ResourceInput,"compositions":CompositionInput}[kind]
    raw=request.data
    bounded(raw,65536)
    if bound_fields:
        if not isinstance(raw,dict) or any(raw.get(k) not in (None,v) for k,v in bound_fields.items()):raise ServiceError("invalid_parent","Use the child selected by the scoped path.",422)
        raw={**raw,**bound_fields}
    serializer=shape(data=raw)
    if not serializer.is_valid():raise ServiceError("invalid_content_input","Check the typed authoring fields, reason and request ID.",422)
    data=serializer.validated_data
    if operation=="create" and kind in ("questions","assessments","resources") and "stable_key" not in data:raise ServiceError("stable_key_required","A new source family needs a stable key.",422)
    if operation=="update":
        if "expected_revision" not in data:raise ServiceError("revision_required","Supply the expected revision.",422)
        if "stable_key" in data:raise ServiceError("immutable_identity","Source identity cannot change; clone its version.",422)
    try:result=author_command(actor=request.user,curriculum_id=curriculum_id,operation=operation,data=data,kind=kind,resource_id=resource_id,course_id=course_id)
    except (IntegrityError,OperationalError):raise ServiceError("content_conflict","The content changed or violates a publication constraint. Refresh and retry.",409) from None
    return Response(result)


class CurriculaView(AuthorAPIView):
    def get(self,request):
        scope=AuthorScope(request.user,request.auth.role)
        query=scope.curricula()
        q=request.query_params.get("q","").strip()
        if len(q)>128:raise ServiceError("invalid_search","Search is too long.",422)
        if q:query=query.filter(Q(key__icontains=q)|Q(title__icontains=q))
        return page(request,query,lambda c:{"id":str(c.pk),"key":c.key,"title":c.title,"status":c.status,"revision":c.revision,
            "can_publish":scope.grants.filter(curriculum=c,role="publisher").exists()})


class AuthorCoursesView(AuthorAPIView):
    def get(self,request):
        scope=AuthorScope(request.user,request.auth.role)
        return page(request,scope.courses(),lambda c:{"id":str(c.pk),"code":c.code,"title":c.title,
            "can_administer":scope.courses(admin=True).filter(pk=c.pk).exists(),
            "approved_curricula":[str(pk) for pk in CourseCurriculum.objects.filter(course=c,curriculum_id__in=scope.curricula().values("id"),revoked_at__isnull=True).values_list("curriculum_id",flat=True)]})


class VersionsView(AuthorAPIView):
    def get(self,request,curriculum_id,kind,course_id=None):
        scope=AuthorScope(request.user,request.auth.role)
        missing(scope.curricula(),pk=curriculum_id)
        query=scope.versions(kind,curriculum_id)
        if course_id:query=query.filter(course=missing(scope.courses(),pk=course_id))
        q=request.query_params.get("q","").strip()
        if len(q)>128:raise ServiceError("invalid_search","Search is too long.",422)
        if q:query=query.filter(**{("prompt__icontains" if kind=="questions" else "title__icontains" if kind in ("assessments","resources") else "course__code__icontains"):q})
        status=request.query_params.get("status")
        if status:
            if status not in ("draft","published","retired"):raise ServiceError("invalid_filter","Unknown content status.",422)
            query=query.filter(status=status)
        return page(request,query,lambda v:public_version(v,kind))

    def post(self,request,curriculum_id,kind,course_id=None):return write(request,"create",curriculum_id,kind,course_id=course_id)


class VersionView(AuthorAPIView):
    def get(self,request,curriculum_id,kind,resource_id,course_id=None):
        scope=AuthorScope(request.user,request.auth.role)
        query=scope.versions(kind,curriculum_id)
        if course_id:query=query.filter(course_id=course_id)
        return Response(public_version(missing(query,pk=resource_id),kind))

    def patch(self,request,curriculum_id,kind,resource_id,course_id=None):return write(request,"update",curriculum_id,kind,resource_id,course_id)


class VersionActionView(AuthorAPIView):
    def post(self,request,curriculum_id,kind,resource_id,operation,course_id=None):return write(request,operation,curriculum_id,kind,resource_id,course_id)


class MarkingView(AuthorAPIView):
    def get(self,request,curriculum_id,kind,resource_id,course_id):
        scope=AuthorScope(request.user,request.auth.role)
        course=missing(scope.courses(),pk=course_id)
        missing(CourseCurriculum.objects.filter(course=course,curriculum_id__in=scope.curricula().values("id"),curriculum_id=curriculum_id,revoked_at__isnull=True))
        obj=missing(scope.versions(kind,curriculum_id),pk=resource_id)
        if kind=="questions":return Response({"id":str(obj.pk),"marking_contract":obj.marking_contract,"digest":obj.digest})
        if kind=="assessments":return Response({"id":str(obj.pk),"digest":obj.digest,"parts":[{"part_key":p.part_key,"rubric":p.rubric,"marking_contract":p.question_version.marking_contract} for p in obj.parts.select_related("question_version").order_by("position")]})
        raise ServiceError("invalid_marking_view","This version has no marking projection.",422)


class GrantsView(AuthorAPIView):
    def get(self,request,curriculum_id):
        scope=AuthorScope(request.user,request.auth.role)
        missing(scope.curricula(),pk=curriculum_id)
        query=CurriculumAuthorGrant.objects.filter(curriculum_id=curriculum_id)
        if not scope.curricula(publish=True).filter(pk=curriculum_id).exists():query=query.filter(principal=request.user,revoked_at__isnull=True)
        return page(request,query,lambda g:{"id":str(g.pk),"principal_id":g.principal_id,"role":g.role,"revision":g.revision,"revoked_at":g.revoked_at})
    def post(self,request,curriculum_id):return write(request,"grant.create",curriculum_id)


class GrantRevokeView(AuthorAPIView):
    def post(self,request,curriculum_id,resource_id):return write(request,"grant.revoke",curriculum_id,resource_id=resource_id)


class ApprovalsView(AuthorAPIView):
    def get(self,request,curriculum_id,course_id):
        scope=AuthorScope(request.user,request.auth.role)
        missing(scope.curricula(),pk=curriculum_id);missing(scope.courses(admin=True),pk=course_id)
        return page(request,CourseCurriculum.objects.filter(curriculum_id=curriculum_id,course_id=course_id),lambda g:{"id":str(g.pk),"revision":g.revision,"revoked_at":g.revoked_at})
    def post(self,request,curriculum_id,course_id):return write(request,"approval.create",curriculum_id,course_id=course_id)


class ApprovalRevokeView(AuthorAPIView):
    def post(self,request,curriculum_id,course_id,resource_id):return write(request,"approval.revoke",curriculum_id,resource_id=resource_id,course_id=course_id)


class ValidateQuestionView(AuthorAPIView):
    def post(self,request,curriculum_id):
        from .content_contracts import question
        scope=AuthorScope(request.user,request.auth.role)
        missing(scope.curricula(),pk=curriculum_id)
        bounded(request.data,65536)
        serializer=QuestionInput(data=request.data)
        if not serializer.is_valid():raise ServiceError("invalid_content_input","Check the typed question fields.",422)
        d=serializer.validated_data
        question(d["kind"],d["prompt"],d["response_schema"],d["public_content"],d["marking_contract"])
        return Response({"valid":True,"automatic_code_publish_available":False})
