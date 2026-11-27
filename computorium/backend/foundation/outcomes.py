"""Local composition tags and authoring coverage, never learner evidence."""
import uuid

from django.db import models
from django.db.models.expressions import RawSQL

from .administration import missing
from .content_contracts import invalid
from .models import LearningOutcome, OutcomeMapping, TaskPart


def visible_mappings(parent, *, editor=False):
    query=OutcomeMapping.objects.filter(content_version=parent)
    if editor:return query
    return query.filter(RawSQL("""(criterion_key='__part__' OR EXISTS(
      SELECT 1 FROM foundation_taskpart p, jsonb_array_elements(p.rubric->'criteria') c
      WHERE p.id=foundation_outcomemapping.task_part_id AND c->>'key'=foundation_outcomemapping.criterion_key
       AND c->>'feedback'<>'private'))""",[],output_field=models.BooleanField()))


def outcome_data(row):
    return {"id":str(row.pk),"code":row.code,"statement":row.statement,"position":row.position,"authored_by":row.authored_by_id,"revision":row.revision}


def mapping_data(row):
    return {"id":str(row.pk),"outcome_id":str(row.outcome_id),"task_part_id":str(row.task_part_id),"criterion_key":row.criterion_key,"authored_by":row.authored_by_id,"revision":row.revision}


def tag_manifest(parent, *, public=False):
    outcomes=[{k:v for k,v in outcome_data(row).items() if k!="revision"} for row in parent.outcomes.order_by("position","code","id")]
    query=visible_mappings(parent) if public else parent.outcome_mappings.all()
    mappings=[{k:v for k,v in mapping_data(row).items() if k!="revision"} for row in query.order_by("task_part_id","criterion_key","outcome_id","id")]
    return {"outcomes":outcomes,"outcome_mappings":mappings}


def validate_tags(parent):
    parts={p.pk:p for p in TaskPart.objects.filter(assessment_version_id__in=parent.assessments.values("assessment_version_id")).select_related("assessment_version")}
    for row in parent.outcome_mappings.select_related("outcome"):
        p=parts.get(row.task_part_id)
        if row.outcome.content_version_id!=parent.pk or p is None or p.assessment_version.status!="published":invalid("A mapping must select an included published part and local outcome.")
        if row.criterion_key!="__part__" and row.criterion_key not in {c["key"] for c in p.rubric["criteria"]}:invalid("The mapping criterion no longer belongs to the published rubric.")


def apply_tag_command(parent, actor, operation, data):
    result={}
    if operation=="outcome.create":
        if parent.outcomes.count()>=100:invalid("A composition supports at most 100 local outcomes.")
        row=LearningOutcome.objects.create(id=uuid.uuid5(uuid.NAMESPACE_URL,f"computorium:outcome:{parent.pk}:{actor.pk}:{data['request_id']}"),content_version=parent,authored_by=actor,code=data["code"],statement=data["statement"],position=data["position"])
        result["outcome_id"]=str(row.pk)
    elif operation in ("outcome.update","outcome.delete"):
        row=missing(parent.outcomes.select_for_update(),pk=data["outcome_id"])
        result["outcome_id"]=str(row.pk)
        if operation.endswith("delete"):
            row.mappings.all().delete();row.delete()
        else:
            for field in ("code","statement","position"):setattr(row,field,data[field])
            row.revision+=1;row.save()
    elif operation=="outcome.reorder":
        ordered=data["outcome_ids"]
        rows={r.pk:r for r in parent.outcomes.select_for_update()}
        if len(ordered)!=len(set(ordered)) or set(ordered)!=set(rows):invalid("Reorder every outcome exactly once.")
        for position,pk in enumerate(ordered,1):
            row=rows[pk];row.position=position;row.revision+=1;row.save(update_fields=["position","revision","updated_at"])
    elif operation=="mapping.create":
        ids=data.get("outcome_ids") or [data["outcome_id"]]
        if parent.outcome_mappings.count()+len(ids)>500:invalid("A composition supports at most 500 outcome associations.")
        targets=[missing(parent.outcomes.all(),pk=pk) for pk in ids]
        part=missing(TaskPart.objects.filter(assessment_version_id__in=parent.assessments.values("assessment_version_id"),assessment_version__status="published"),pk=data["task_part_id"])
        key=data["criterion_key"]
        if key!="__part__" and key not in {c["key"] for c in part.rubric["criteria"]}:invalid("Select an exact published criterion or __part__ for the whole part.")
        created=[]
        for outcome in targets:
            row=OutcomeMapping.objects.create(id=uuid.uuid5(uuid.NAMESPACE_URL,f"computorium:mapping:{parent.pk}:{actor.pk}:{data['request_id']}:{outcome.pk}"),content_version=parent,outcome=outcome,task_part=part,criterion_key=key,authored_by=actor)
            created.append(str(row.pk))
        result["mapping_ids"]=created
        if len(created)==1:result["mapping_id"]=created[0]
    elif operation=="mapping.delete":
        row=missing(parent.outcome_mappings.select_for_update(),pk=data["mapping_id"])
        result["mapping_id"]=str(row.pk);row.delete()
    else:invalid("Unknown outcome operation.")
    parent.manifest_version=2
    parent.revision+=1
    parent.save(update_fields=["manifest_version","revision","updated_at"])
    return result


def clone_tags(source,target,actor):
    outcomes={}
    for row in source.outcomes.order_by("position"):
        outcomes[row.pk]=LearningOutcome.objects.create(id=uuid.uuid5(uuid.NAMESPACE_URL,f"computorium:outcome:{target.pk}:{row.code}"),content_version=target,code=row.code,statement=row.statement,position=row.position,authored_by=actor)
    for row in source.outcome_mappings.all():
        outcome=outcomes[row.outcome_id]
        OutcomeMapping.objects.create(id=uuid.uuid5(uuid.NAMESPACE_URL,f"computorium:mapping:{target.pk}:{outcome.pk}:{row.task_part_id}:{row.criterion_key}"),content_version=target,outcome=outcome,task_part_id=row.task_part_id,criterion_key=row.criterion_key,authored_by=actor)
    if outcomes:
        target.manifest_version=2;target.save(update_fields=["manifest_version","updated_at"])


def coverage(parent, *, editor=False):
    rows=list(visible_mappings(parent,editor=editor).order_by("task_part_id","criterion_key","outcome_id"))
    links={(r.task_part_id,r.criterion_key) for r in rows}
    options=[]
    for member in parent.assessments.select_related("assessment_version").order_by("position"):
        for part in member.assessment_version.parts.order_by("position"):
            criteria=[{"key":c["key"],"name":c["name"] if c["feedback"]!="private" else "Private criterion", "private":c["feedback"]=="private"} for c in part.rubric["criteria"] if editor or c["feedback"]!="private"]
            options.append({"assessment_id":str(member.assessment_version_id),"assessment_title":member.assessment_version.title,"task_part_id":str(part.pk),"part_key":part.part_key,
                "criteria":[{"key":"__part__","name":"Whole task part","private":False},*criteria]})
    unmapped=[{"task_part_id":p["task_part_id"],"part_key":p["part_key"],"criterion_key":c["key"]} for p in options for c in p["criteria"] if c["key"]!="__part__" and (uuid.UUID(p["task_part_id"]),c["key"]) not in links and (uuid.UUID(p["task_part_id"]),"__part__") not in links]
    return {"content_version_id":str(parent.pk),"revision":parent.revision,"manifest_version":parent.manifest_version,"status":parent.status,
        "outcomes":[{**outcome_data(row),"associations":[mapping_data(m) for m in rows if m.outcome_id==row.pk]} for row in parent.outcomes.order_by("position","code")],
        "parts":options,"unmapped_criteria":unmapped,"unmapped_outcome_ids":[str(r.pk) for r in parent.outcomes.all() if not any(m.outcome_id==r.pk for m in rows)],"private_criteria_omitted":not editor}
