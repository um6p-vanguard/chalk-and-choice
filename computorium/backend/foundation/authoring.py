"""Focused authoring commands and public projections, without delivery effects."""
import uuid
from decimal import Decimal

from django.db import transaction
from django.db.models import Max, Q
from django.utils import timezone

from .administration import eligible_principal, missing, revision
from .content_contracts import bounded, digest, invalid, question, resource, rubric
from .errors import ServiceError
from .models import (AssessmentDefinition, AssessmentVersion, AuditEvent, ContentAssessment, ContentResource,
    Course, CourseContentVersion, CourseCurriculum, Curriculum, CurriculumAuthorGrant, InstructionalResource,
    Principal, QuestionVersion, ServiceMembership, TaskPart)
from .scope import AcademicScope

MODELS={"questions":QuestionVersion,"assessments":AssessmentVersion,"resources":InstructionalResource,"compositions":CourseContentVersion}


class AuthorScope:
    def __init__(self,actor,role):
        self.actor=actor
        self.academic=AcademicScope(actor,role)
        self.grants=CurriculumAuthorGrant.objects.filter(principal=actor,revoked_at__isnull=True) if role in ("educator","service_admin") else CurriculumAuthorGrant.objects.none()

    def curricula(self,publish=False):
        grants=self.grants.filter(role="publisher") if publish else self.grants
        return Curriculum.objects.filter(pk__in=grants.values("curriculum_id"))

    def courses(self,admin=False):
        ids=self.academic.administration.values("course_id")
        query=Course.objects.filter(pk__in=ids)
        if not admin:
            query=Course.objects.filter(Q(pk__in=ids)|Q(offerings__id__in=self.academic.teaching.values("offering_id"))).distinct()
        return query

    def versions(self,kind,curriculum_id):
        query=MODELS[kind].objects.filter(curriculum_id__in=self.curricula().values("id"),curriculum_id=curriculum_id)
        if kind=="compositions":query=query.filter(course_id__in=self.courses().values("id"))
        return query


def question_public(row):
    value={"id":str(row.pk),"curriculum_id":str(row.curriculum_id),"stable_key":row.stable_key,"number":row.number,
        "status":row.status,"revision":row.revision,"kind":row.kind,"evaluation_intent":row.marking_contract["evaluation"],"prompt":row.prompt,"response_schema":row.response_schema,"public_content":row.public_content,
        "parent_id":str(row.parent_id) if row.parent_id else None,"published_at":row.published_at}
    # Never expose a hash over a small private answer space in an ordinary preview.
    value["public_digest"]=digest(public_payload(value))
    return value


def public_version(row,kind):
    if kind=="questions":return question_public(row)
    result={"id":str(row.pk),"curriculum_id":str(row.curriculum_id),"number":row.number,"revision":row.revision,"status":row.status,
        "parent_id":str(row.parent_id) if row.parent_id else None,"published_at":row.published_at}
    if kind=="assessments":
        result.update(title=row.title,instructions=row.instructions,max_score=str(row.max_score),definition_id=str(row.definition_id),
            parts=[{"id":str(p.pk),"part_key":p.part_key,"position":p.position,"max_score":str(p.max_score),"required":p.required,
                "criteria":[{k:c[k] for k in ("key","name","description","max_points","feedback","evaluation")} for c in p.rubric.get("criteria",[]) if c.get("feedback")!="private"],
                "question":question_public(p.question_version)} for p in row.parts.select_related("question_version").order_by("position")])
    elif kind=="resources":result.update(stable_key=row.stable_key,title=row.title,kind=row.kind,body=row.body,safe_uri=row.safe_uri)
    else:
        result.update(course_id=str(row.course_id),assessments=[{"id":str(m.assessment_version_id),"position":m.position} for m in row.assessments.order_by("position")],
            resources=[{"id":str(m.resource_id),"position":m.position,"purpose":m.purpose} for m in row.resources.order_by("position")])
        if row.manifest_version==2:
            from .outcomes import tag_manifest
            result.update(manifest_version=2,**tag_manifest(row,public=True))
    result["public_digest"]=digest(public_payload(result))
    return result


def manifest(row,kind):
    base={"schema_version":1,"kind":kind,"id":str(row.pk),"curriculum_id":str(row.curriculum_id),"number":row.number,"parent_id":str(row.parent_id) if row.parent_id else None}
    if kind=="questions":base.update(stable_key=row.stable_key,question_kind=row.kind,prompt=row.prompt,response_schema=row.response_schema,public_content=row.public_content,marking_contract=row.marking_contract)
    elif kind=="assessments":
        base.update(definition_id=str(row.definition_id),title=row.title,instructions=row.instructions,max_score=f"{row.max_score:.4f}",rubric=row.rubric,evaluator_contract_version=row.evaluator_contract_version,
            parts=[{"part_key":p.part_key,"position":p.position,"question_id":str(p.question_version_id),"question_digest":p.question_version.digest,"max_score":f"{p.max_score:.4f}","required":p.required,"rubric":p.rubric} for p in row.parts.select_related("question_version").order_by("position")])
    elif kind=="resources":base.update(stable_key=row.stable_key,title=row.title,resource_kind=row.kind,body=row.body,safe_uri=row.safe_uri)
    else:
        base.update(course_id=str(row.course_id),assessments=[{"id":str(m.assessment_version_id),"digest":m.assessment_version.digest,"position":m.position} for m in row.assessments.select_related("assessment_version").order_by("position")],
            resources=[{"id":str(m.resource_id),"digest":m.resource.digest,"position":m.position,"purpose":m.purpose} for m in row.resources.select_related("resource").order_by("position")])
        if row.manifest_version==2:
            from .outcomes import tag_manifest
            base.update(schema_version=2,**tag_manifest(row))
    return base


def replace_parts(row,parts):
    if not 1<=len(parts)<=50:invalid("An assessment needs 1–50 ordered parts.")
    seen=set(); total=Decimal(0); checked=[]
    for position,p in enumerate(parts,1):
        if p["part_key"] in seen:invalid("Part keys must be unique.")
        seen.add(p["part_key"])
        q=missing(QuestionVersion.objects.filter(curriculum=row.curriculum,status="published"),pk=p["question_version_id"])
        maximum=p["max_score"]
        rubric(p["rubric"],maximum)
        if q.marking_contract["evaluation"]=="manual" and any(c["evaluation"]!="manual" for c in p["rubric"]["criteria"]):invalid("Manual questions require manual part criteria.")
        if q.kind.startswith("code_") and set(c["key"] for c in p["rubric"]["criteria"])!=set(c["key"] for c in q.marking_contract["manual_rubric"]["criteria"]):invalid("Code part keys must match its published manual rubric.")
        total+=maximum; checked.append((position,p,q))
    if total!=row.max_score:invalid("Part maxima must sum exactly to the assessment maximum.")
    row.parts.all().delete()
    for position,p,q in checked:
        TaskPart.objects.create(id=uuid.uuid5(uuid.NAMESPACE_URL,f"computorium:part:{row.pk}:{p['part_key']}"),curriculum=row.curriculum,assessment_version=row,question_version=q,position=position,part_key=p["part_key"],max_score=p["max_score"],required=p["required"],rubric=p["rubric"])


def replace_members(row,data):
    assessments=data.get("assessment_ids",[]); resources=data.get("resource_ids",[])
    if not assessments and not resources:invalid("Select at least one published assessment or resource.")
    if len(set(assessments))!=len(assessments) or len(set(resources))!=len(resources):invalid("Composition members must be unique.")
    aq=[missing(AssessmentVersion.objects.filter(curriculum=row.curriculum,status="published"),pk=pk) for pk in assessments]
    rq=[missing(InstructionalResource.objects.filter(curriculum=row.curriculum,status="published"),pk=pk) for pk in resources]
    row.assessments.all().delete();row.resources.all().delete()
    for pos,a in enumerate(aq,1):ContentAssessment.objects.create(id=uuid.uuid5(uuid.NAMESPACE_URL,f"computorium:assessment:{row.pk}:{a.pk}"),content_version=row,curriculum=row.curriculum,assessment_version=a,position=pos)
    for pos,r in enumerate(rq,1):ContentResource.objects.create(id=uuid.uuid5(uuid.NAMESPACE_URL,f"computorium:resource:{row.pk}:{r.pk}"),content_version=row,curriculum=row.curriculum,resource=r,position=pos)


def validate_graph(row,kind):
    if kind=="questions":question(row.kind,row.prompt,row.response_schema,row.public_content,row.marking_contract,publishing=True)
    elif kind=="resources":resource(row.body,row.safe_uri)
    elif kind=="assessments":
        parts=list(row.parts.select_related("question_version").order_by("position"))
        if not parts or sum((p.max_score for p in parts),Decimal(0))!=row.max_score:invalid("Assessment maximum must equal its nonempty part graph.")
        for p in parts:
            if p.question_version.status!="published":invalid("Publish referenced question versions first.")
            rubric(p.rubric,p.max_score)
            question(p.question_version.kind,p.question_version.prompt,p.question_version.response_schema,p.question_version.public_content,p.question_version.marking_contract,publishing=True)
    else:
        if not row.assessments.exists() and not row.resources.exists():invalid("A composition cannot be empty.")
        if row.assessments.exclude(assessment_version__status="published").exists() or row.resources.exclude(resource__status="published").exists():invalid("Composition members must be published exact versions.")
        from .outcomes import validate_tags
        validate_tags(row)


@transaction.atomic
def author_command(*,actor,curriculum_id,operation,data,kind=None,resource_id=None,course_id=None):
    principal=missing(Principal.objects.select_for_update(),pk=actor.pk,local_active=True)
    member=missing(ServiceMembership.objects.select_for_update(),principal=principal,status="active")
    scope=AuthorScope(principal,member.role)
    publisher=operation in ("publish","retire","grant.create","grant.revoke")
    curriculum=missing(scope.curricula(publish=publisher).select_for_update(),pk=curriculum_id)
    # A grant may have been revoked while this statement waited for the root lock.
    # Recheck with a fresh snapshot and lock the actual authorizing grant.
    scope=AuthorScope(principal,member.role)
    grants=scope.grants.filter(curriculum=curriculum)
    if publisher:grants=grants.filter(role="publisher")
    missing(grants.select_for_update())
    if curriculum.status!="active":raise ServiceError("retired_library","This curriculum is retired.",409)
    course=None
    if kind=="compositions" or operation.startswith("approval."):
        course=missing(scope.courses(admin=True).select_for_update(),pk=course_id)
        missing(AuthorScope(principal,member.role).academic.administration.filter(course=course).select_for_update())
        if not operation.startswith("approval.") and operation!="retire":
            missing(CourseCurriculum.objects.select_for_update().filter(course=course,curriculum=curriculum,revoked_at__isnull=True))
    fingerprint=digest({"operation":operation,"kind":kind,"curriculum":str(curriculum_id),"resource":str(resource_id),"course":str(course_id),"data":normal(data)})
    previous=AuditEvent.objects.filter(actor=principal,request_id=data["request_id"]).first()
    if previous:
        if previous.changes.get("fingerprint")!=fingerprint:raise ServiceError("request_conflict","The request ID has different content.",409)
        return previous.changes["result"]
    now=timezone.now();action="content."+operation; obj=None
    values={k:v for k,v in data.items() if k not in ("reason","request_id","expected_revision")}
    extras={}
    if operation.startswith(("outcome.","mapping.")):
        obj=missing(scope.versions("compositions",curriculum.pk).filter(course=course).select_for_update(),pk=resource_id)
        revision(obj,data["expected_revision"])
        if obj.status!="draft":raise ServiceError("immutable_content","Clone a new draft to revise outcomes or associations.",409)
        from .outcomes import apply_tag_command
        extras=apply_tag_command(obj,principal,operation,data)
    elif operation=="grant.create":
        target=eligible_principal(values["principal_id"],staff=True)
        if target.pk==principal.pk:raise ServiceError("self_grant","Another publisher must authorize this grant.",403)
        obj=CurriculumAuthorGrant.objects.create(curriculum=curriculum,principal=target,role=values["role"])
    elif operation in ("grant.revoke","approval.revoke"):
        query=CurriculumAuthorGrant.objects.filter(curriculum=curriculum) if operation=="grant.revoke" else CourseCurriculum.objects.filter(curriculum=curriculum,course=course)
        obj=missing(query.select_for_update(),pk=resource_id);revision(obj,data["expected_revision"])
        if obj.revoked_at:raise ServiceError("grant_closed","This grant is already revoked.",409)
        obj.revoked_at=now;obj.revision+=1;obj.save(update_fields=["revoked_at","revision","updated_at"])
    elif operation=="approval.create":obj=CourseCurriculum.objects.create(curriculum=curriculum,course=course,approved_by=principal)
    elif operation=="create":
        if kind=="assessments":
            definition,_=AssessmentDefinition.objects.get_or_create(curriculum=curriculum,stable_key=values["stable_key"],defaults={"title":values["title"]})
            if AssessmentVersion.objects.filter(definition=definition).exists():raise ServiceError("family_exists","Clone an existing version for this assessment.",409)
            obj=AssessmentVersion.objects.create(curriculum=curriculum,definition=definition,number=1,title=values["title"],instructions=values["instructions"],max_score=values["max_score"],rubric={"schema_version":1})
            replace_parts(obj,values["parts"])
        elif kind=="compositions":
            number=(CourseContentVersion.objects.filter(course=course,curriculum=curriculum).aggregate(n=Max("number"))["n"] or 0)+1
            obj=CourseContentVersion.objects.create(curriculum=curriculum,course=course,number=number)
            replace_members(obj,values)
        else:
            if MODELS[kind].objects.filter(curriculum=curriculum,stable_key=values["stable_key"]).exists():raise ServiceError("family_exists","Clone the existing source family.",409)
            if kind=="questions":question(values["kind"],values["prompt"],values["response_schema"],values["public_content"],values["marking_contract"])
            else:resource(values["body"],values["safe_uri"])
            obj=MODELS[kind].objects.create(curriculum=curriculum,number=1,**values)
    else:
        query=scope.versions(kind,curriculum.pk)
        if course:query=query.filter(course=course)
        source=missing(query.select_for_update(),pk=resource_id)
        revision(source,data["expected_revision"])
        if operation=="clone":
            if source.status!="published":raise ServiceError("not_published","Clone a published version.",409)
            target_course=course
            if kind=="compositions" and values.get("destination_course_id") and values["destination_course_id"]!=course.pk:
                target_course=missing(scope.courses(admin=True).select_for_update(),pk=values["destination_course_id"])
                missing(AuthorScope(principal,member.role).academic.administration.filter(course=target_course).select_for_update())
                missing(CourseCurriculum.objects.select_for_update().filter(course=target_course,curriculum=curriculum,revoked_at__isnull=True))
                if values.get("copy_outcomes"):invalid("Cross-course reuse never copies local outcomes. Define destination outcomes explicitly.")
            model=MODELS[kind]
            family=model.objects.filter(curriculum=curriculum)
            if kind in ("questions","resources"):family=family.filter(stable_key=source.stable_key)
            elif kind=="assessments":family=family.filter(definition=source.definition)
            else:family=family.filter(course=target_course)
            number=(family.aggregate(n=Max("number"))["n"] or 0)+1
            copied={f.attname:getattr(source,f.attname) for f in source._meta.concrete_fields if f.name not in ("id","created_at","updated_at","revision","number","status","digest","published_at","published_by","parent")}
            if kind=="compositions":copied.update(course_id=target_course.pk,manifest_version=1)
            obj=model.objects.create(**copied,number=number,parent=source if target_course==course else None)
            if kind=="assessments":
                for p in source.parts.all():TaskPart.objects.create(id=uuid.uuid5(uuid.NAMESPACE_URL,f"computorium:part:{obj.pk}:{p.part_key}"),curriculum=curriculum,assessment_version=obj,question_version=p.question_version,part_key=p.part_key,position=p.position,max_score=p.max_score,required=p.required,rubric=p.rubric)
            elif kind=="compositions":
                replace_members(obj,{"assessment_ids":list(source.assessments.values_list("assessment_version_id",flat=True)),"resource_ids":list(source.resources.values_list("resource_id",flat=True))})
                if values.get("copy_outcomes"):
                    from .outcomes import clone_tags
                    clone_tags(source,obj,principal)
                course=target_course
        else:
            obj=source
            if operation=="update":
                if obj.status!="draft":raise ServiceError("immutable_content","Clone a new draft instead of editing published content.",409)
                if kind=="assessments":
                    for field in ("title","instructions","max_score"):setattr(obj,field,values[field])
                    replace_parts(obj,values["parts"])
                elif kind=="compositions":replace_members(obj,values)
                else:
                    for field,value in values.items():setattr(obj,field,value)
                    if kind=="questions":question(obj.kind,obj.prompt,obj.response_schema,obj.public_content,obj.marking_contract)
                    else:resource(obj.body,obj.safe_uri)
                obj.revision+=1;obj.save()
            elif operation=="publish":
                if obj.status!="draft":raise ServiceError("not_draft","Only a draft can be published.",409)
                if kind=="compositions" and obj.outcomes.exists():obj.manifest_version=2
                validate_graph(obj,kind)
                obj.digest=digest(manifest(obj,kind));obj.published_at=now;obj.published_by=principal;obj.status="published";obj.revision+=1;obj.save()
            elif operation=="retire":
                if obj.status!="published":raise ServiceError("not_published","Only a published version can be retired.",409)
                obj.status="retired";obj.revision+=1;obj.save(update_fields=["status","revision","updated_at"])
            else:invalid("Unknown authoring operation.")
    result={"id":str(obj.pk),"revision":obj.revision}
    result.update(extras)
    if kind:result.update(number=obj.number,status=obj.status)
    AuditEvent.objects.create(actor=principal,course=course,action=action,target_type=obj.__class__.__name__,target_id=str(obj.pk),reason=data["reason"],request_id=data["request_id"],
        changes={"fingerprint":fingerprint,"result":result,"curriculum_id":str(curriculum.pk)})
    return result


def normal(value):
    if isinstance(value,(uuid.UUID,Decimal)):return str(value)
    if isinstance(value,dict):return {k:normal(v) for k,v in value.items()}
    if isinstance(value,list):return [normal(v) for v in value]
    return value


def public_payload(value):
    if isinstance(value,dict):return {k:public_payload(v) for k,v in value.items() if k not in ("published_at","revision","status","public_digest")}
    if isinstance(value,list):return [public_payload(v) for v in value]
    return value
