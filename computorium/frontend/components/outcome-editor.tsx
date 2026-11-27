"use client";
import { FormEvent, useEffect, useState } from "react";
import { ApiError, apiGet, loginUrl } from "../lib/api";
import type { Commit, Composition } from "./authoring";

type Mapping={id:string;outcome_id:string;task_part_id:string;criterion_key:string};
type Outcome={id:string;code:string;statement:string;position:number;associations:Mapping[]};
type Part={assessment_id:string;assessment_title:string;task_part_id:string;part_key:string;criteria:{key:string;name:string;private:boolean}[]};
type Coverage={content_version_id:string;revision:number;manifest_version:number;status:string;can_edit:boolean;outcomes:Outcome[];parts:Part[];unmapped_criteria:{task_part_id:string;part_key:string;criterion_key:string}[];unmapped_outcome_ids:string[];private_criteria_omitted:boolean};

function failure(error:unknown){
  if(error instanceof ApiError){
    if(error.status===401){location.assign(loginUrl);return "Sign in through Holon.";}
    if(error.status===403)return "Access denied for this outcome view.";
    if(error.status===404)return "This composition is unavailable or outside your scope.";
  }
  return "Temporarily unavailable. Refresh to verify your current access.";
}

export function OutcomeEditor({composition,root,canAdmin,approved,busy,commit,destinations,cloned}:{composition:Composition;root:string;canAdmin:boolean;approved:boolean;busy:boolean;commit:Commit;destinations:{id:string;code:string}[];cloned:(id:string)=>void}){
  const [safe,setSafe]=useState<Coverage|null>(null),[editor,setEditor]=useState<Coverage|null>(null),[error,setError]=useState("");
  const [destination,setDestination]=useState("");
  const base=`${root}compositions/${composition.id}/`;
  useEffect(()=>{const c=new AbortController();(async()=>{try{
    const value=await apiGet<Coverage>(base+"coverage/",c.signal);setSafe(value);
    if(value.can_edit&&canAdmin&&approved)setEditor(await apiGet<Coverage>(base+"coverage/?projection=editor",c.signal));
  }catch(e){if(!c.signal.aborted)setError(failure(e));}})();return()=>c.abort();},[base,canAdmin,approved]);
  const data=editor||safe;
  const canEdit=Boolean(editor?.can_edit&&composition.status==="draft");
  const expected=data?.revision||composition.revision;
  async function clone(copy:boolean,target?:string){const result=await commit(base+"clone/",{expected_revision:expected,copy_outcomes:copy,...(target?{destination_course_id:target}:{})});if(result&&!target)cloned(result.id);}
  return <section className="outcome-editor" aria-label="Learning outcome editor"><h3>Learning outcomes</h3><p>Composition v{composition.number} · {composition.status}. Codes and meaning belong to this catalog course and version.</p>
    {error&&<p role="alert">{error}</p>}{!data&&!error&&<p role="status">Loading local outcomes…</p>}
    {data&&<>
      {!canEdit&&<p>{composition.status==="draft"?"Current authoring, course administration and reuse approval are required to edit this draft.":"Read-only composition. Clone a published version to revise its local outcomes."}</p>}
      {composition.status==="published"&&canAdmin&&approved&&<div className="outcome-clone"><button className="button" disabled={busy} onClick={()=>clone(true)}>Clone to revise outcomes</button>
        {destinations.length>0&&<><label>Reuse content in another course<select aria-label="Reuse destination course" value={destination} onChange={(e)=>setDestination(e.target.value)}><option value="">Select destination…</option>{destinations.map((c)=><option key={c.id} value={c.id}>{c.code}</option>)}</select></label><p>Cross-course reuse starts with no local outcomes or associations.</p><button className="button" disabled={busy||!destination} onClick={()=>clone(false,destination)}>Reuse without local outcomes</button></>}
      </div>}
      {!data.outcomes.length&&<p>No local outcomes authored for this composition.</p>}
      {data.outcomes.map((outcome,i)=><div key={outcome.id} className="outcome-row"><h4>{outcome.position}. {outcome.code}</h4><p>{outcome.statement}</p>
        {canEdit&&<><OutcomeForm key={outcome.id} outcome={outcome} expected={expected} base={base} commit={commit} busy={busy}/><div className="version-actions"><button disabled={busy||i===0} onClick={()=>{const ids=data.outcomes.map((o)=>o.id);[ids[i-1],ids[i]]=[ids[i],ids[i-1]];commit(base+"outcome-order/",{expected_revision:expected,outcome_ids:ids});}}>Move {outcome.code} up</button><button disabled={busy||i===data.outcomes.length-1} onClick={()=>{const ids=data.outcomes.map((o)=>o.id);[ids[i],ids[i+1]]=[ids[i+1],ids[i]];commit(base+"outcome-order/",{expected_revision:expected,outcome_ids:ids});}}>Move {outcome.code} down</button></div>
          <form aria-label={`Remove outcome ${outcome.code}`} onSubmit={(e)=>{e.preventDefault();commit(base+"outcome-remove/",{expected_revision:expected,outcome_id:outcome.id});}}><label className="outcome-confirm"><input type="checkbox" required/> Remove this draft outcome and its associations</label><button disabled={busy} type="submit">Remove outcome {outcome.code}</button></form></>}
      </div>)}
      {canEdit&&<><OutcomeForm expected={expected} base={base} commit={commit} busy={busy} nextPosition={Math.max(0,...data.outcomes.map((o)=>o.position))+1}/><MappingForm data={data} base={base} expected={expected} commit={commit} busy={busy}/>
        <h4>Authorized draft associations</h4>{data.outcomes.flatMap((o)=>o.associations.map((m)=><form key={m.id} aria-label={`Remove association ${o.code} ${m.criterion_key}`} onSubmit={(e)=>{e.preventDefault();commit(base+"mapping-remove/",{expected_revision:expected,mapping_id:m.id});}}><label className="outcome-confirm"><input type="checkbox" required/> Remove {o.code} ↔ {m.criterion_key==="__part__"?"Whole task part":m.criterion_key}</label><button disabled={busy}>Remove association</button></form>))}
      </>}
      {safe&&<CoveragePreview data={safe}/>}
    </>}
  </section>;
}

function OutcomeForm({outcome,expected,base,commit,busy,nextPosition=1}:{outcome?:Outcome;expected:number;base:string;commit:Commit;busy:boolean;nextPosition?:number}){
  const [error,setError]=useState("");
  async function submit(event:FormEvent<HTMLFormElement>){event.preventDefault();const form=new FormData(event.currentTarget),position=Number(form.get("position"));if(!Number.isInteger(position)||position<1||position>100){setError("Use a positive position from 1 to 100.");return;}
    await commit(base+`outcomes/${outcome?`${outcome.id}/`:""}`,{expected_revision:expected,code:String(form.get("code")),statement:String(form.get("statement")),position},outcome?"PATCH":"POST");}
  const label=outcome?`Edit outcome ${outcome.code}`:"New learning outcome";
  return <details open={!outcome}><summary>{label}</summary><form aria-label={label} onSubmit={submit}><fieldset disabled={busy}><label>Local code<input aria-label="Outcome code" name="code" maxLength={64} pattern="[A-Za-z][A-Za-z0-9_-]{0,63}" defaultValue={outcome?.code} required/></label><label>Statement<textarea aria-label="Outcome statement" name="statement" maxLength={2000} defaultValue={outcome?.statement} required/></label><label>Order<input aria-label="Outcome position" name="position" type="number" min={1} max={100} defaultValue={outcome?.position||nextPosition} required/></label><button className="button">{outcome?"Save outcome":"Create outcome"}</button></fieldset>{error&&<p role="alert">{error}</p>}</form></details>;
}

function MappingForm({data,base,expected,commit,busy}:{data:Coverage;base:string;expected:number;commit:Commit;busy:boolean}){
  const [partId,setPart]=useState(data.parts[0]?.task_part_id||""),[criterion,setCriterion]=useState("__part__"),[error,setError]=useState("");
  const part=data.parts.find((p)=>p.task_part_id===partId);
  async function submit(event:FormEvent<HTMLFormElement>){event.preventDefault();const ids=new FormData(event.currentTarget).getAll("outcomes").map(String);if(!ids.length){setError("Select one or more local outcomes.");return;}await commit(base+"mappings/",{expected_revision:expected,outcome_ids:ids,task_part_id:partId,criterion_key:criterion});}
  return <form aria-label="Criterion outcome association" onSubmit={submit}><h4>Associate published rubric criteria</h4><fieldset disabled={busy||!data.outcomes.length||!part}>
    <label>Included assessment and part<select aria-label="Assessment part" value={partId} onChange={(e)=>{setPart(e.target.value);setCriterion("__part__");}}>{data.parts.map((p)=><option key={p.task_part_id} value={p.task_part_id}>{p.assessment_title} · {p.part_key}</option>)}</select></label>
    <label>Criterion or whole part<select aria-label="Criterion or whole part" value={criterion} onChange={(e)=>setCriterion(e.target.value)}>{part?.criteria.map((c)=><option key={c.key} value={c.key}>{c.key==="__part__"?"Whole task part (__part__)":`${c.name} (${c.key})${c.private?" — authorized private key":""}`}</option>)}</select></label>
    <fieldset><legend>Local outcomes</legend>{data.outcomes.map((o)=>{const exists=o.associations.some((m)=>m.task_part_id===partId&&m.criterion_key===criterion);return <label key={o.id} className="outcome-confirm"><input aria-label={`Associate ${o.code}`} type="checkbox" name="outcomes" value={o.id} disabled={exists}/>{o.code}{exists?" — already associated":""}</label>;})}</fieldset>
    <button className="button">Add association</button></fieldset>{error&&<p role="alert">{error}</p>}</form>;
}

function CoveragePreview({data}:{data:Coverage}){
  return <section className="coverage-preview" aria-label="Authoring coverage"><h4>Authoring coverage</h4><p>Associations describe content coverage. No learner activity is recorded here. Private criteria are omitted from this read-only preview.</p>
    <ul>{data.outcomes.map((o)=><li key={o.id}><strong>{o.code}</strong>: {o.associations.length?o.associations.map((m)=>{const part=data.parts.find((p)=>p.task_part_id===m.task_part_id);return `${part?.part_key||"part"} → ${m.criterion_key==="__part__"?"Whole task part":m.criterion_key}`;}).join("; "):"No visible association"}</li>)}</ul>
    <p>Outcomes without visible associations: {data.unmapped_outcome_ids.length}</p><details><summary>Unmapped visible criteria ({data.unmapped_criteria.length})</summary><ul>{data.unmapped_criteria.map((c)=><li key={`${c.task_part_id}:${c.criterion_key}`}>{c.part_key}: {c.criterion_key}</li>)}</ul></details>
  </section>;
}
