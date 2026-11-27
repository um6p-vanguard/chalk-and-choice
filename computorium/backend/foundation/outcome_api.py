"""Focused composition-local authoring and privacy-safe coverage endpoints."""
from django.db.models import Q
from rest_framework import serializers
from rest_framework.response import Response

from .admin_api import StrictInteger, page
from .administration import missing
from .author_api import AuthorAPIView, VersionAction, write
from .authoring import AuthorScope
from .errors import ServiceError
from .models import CourseCurriculum
from .outcomes import coverage, mapping_data, outcome_data, visible_mappings


class OutcomeInput(VersionAction):
    code=serializers.RegexField(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$",max_length=64)
    statement=serializers.CharField(max_length=2000)
    position=StrictInteger(min_value=1,max_value=100)


class OutcomeUpdate(OutcomeInput):
    outcome_id=serializers.UUIDField()


class OutcomeDelete(VersionAction):
    outcome_id=serializers.UUIDField()


class OutcomeReorder(VersionAction):
    outcome_ids=serializers.ListField(child=serializers.UUIDField(),max_length=100,allow_empty=True)


class MappingInput(VersionAction):
    outcome_id=serializers.UUIDField(required=False)
    outcome_ids=serializers.ListField(child=serializers.UUIDField(),min_length=1,max_length=100,required=False)
    task_part_id=serializers.UUIDField()
    criterion_key=serializers.RegexField(r"^(__part__|[a-z][a-z0-9_-]{0,63})$",max_length=128)

    def validate(self,attrs):
        if ("outcome_id" in attrs)==("outcome_ids" in attrs):raise serializers.ValidationError("Select one outcome_id or a nonempty outcome_ids list.")
        if "outcome_ids" in attrs and len(set(attrs["outcome_ids"]))!=len(attrs["outcome_ids"]):raise serializers.ValidationError("Select each outcome once.")
        return attrs


class MappingDelete(VersionAction):
    mapping_id=serializers.UUIDField()


INPUTS={"outcome.create":OutcomeInput,"outcome.update":OutcomeUpdate,"outcome.delete":OutcomeDelete,"outcome.reorder":OutcomeReorder,"mapping.create":MappingInput,"mapping.delete":MappingDelete}


def parent(request,curriculum_id,course_id,resource_id):
    scope=AuthorScope(request.user,request.auth.role)
    row=missing(scope.versions("compositions",curriculum_id).filter(course_id=course_id),pk=resource_id)
    projection=request.query_params.get("projection","public")
    if projection not in ("public","editor"):raise ServiceError("invalid_projection","Choose public or explicit editor projection.",422)
    can_edit=row.status=="draft" and scope.courses(admin=True).filter(pk=course_id).exists() and CourseCurriculum.objects.filter(course_id=course_id,curriculum_id=curriculum_id,revoked_at__isnull=True).exists()
    if projection=="editor" and not can_edit:raise ServiceError("editor_required","The editor projection requires current draft administration and reuse approval.",403)
    return row,can_edit,projection=="editor"


class OutcomeListView(AuthorAPIView):
    def get(self,request,curriculum_id,course_id,resource_id):
        row,can_edit,_=parent(request,curriculum_id,course_id,resource_id)
        query=row.outcomes.all()
        q=request.query_params.get("q","").strip()
        if len(q)>128:raise ServiceError("invalid_search","Search is too long.",422)
        if q:query=query.filter(Q(code__icontains=q)|Q(statement__icontains=q))
        return page(request,query,outcome_data)

    def post(self,request,curriculum_id,course_id,resource_id):
        return write(request,"outcome.create",curriculum_id,"compositions",resource_id,course_id)


class OutcomeDetailView(AuthorAPIView):
    def get(self,request,curriculum_id,course_id,resource_id,outcome_id):
        row,_,_=parent(request,curriculum_id,course_id,resource_id)
        return Response(outcome_data(missing(row.outcomes.all(),pk=outcome_id)))

    def patch(self,request,curriculum_id,course_id,resource_id,outcome_id):
        return write(request,"outcome.update",curriculum_id,"compositions",resource_id,course_id,bound_fields={"outcome_id":str(outcome_id)})


class OutcomeRemoveView(AuthorAPIView):
    def post(self,request,curriculum_id,course_id,resource_id):return write(request,"outcome.delete",curriculum_id,"compositions",resource_id,course_id)


class OutcomeReorderView(AuthorAPIView):
    def post(self,request,curriculum_id,course_id,resource_id):return write(request,"outcome.reorder",curriculum_id,"compositions",resource_id,course_id)


class MappingListView(AuthorAPIView):
    def get(self,request,curriculum_id,course_id,resource_id):
        row,_,editor=parent(request,curriculum_id,course_id,resource_id)
        return page(request,visible_mappings(row,editor=editor),mapping_data)

    def post(self,request,curriculum_id,course_id,resource_id):return write(request,"mapping.create",curriculum_id,"compositions",resource_id,course_id)


class MappingRemoveView(AuthorAPIView):
    def post(self,request,curriculum_id,course_id,resource_id):return write(request,"mapping.delete",curriculum_id,"compositions",resource_id,course_id)


class CoverageView(AuthorAPIView):
    def get(self,request,curriculum_id,course_id,resource_id):
        row,can_edit,editor=parent(request,curriculum_id,course_id,resource_id)
        return Response({**coverage(row,editor=editor),"can_edit":can_edit})
