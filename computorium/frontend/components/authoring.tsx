"use client";
import { FormEvent, useEffect, useRef, useState } from "react";
import { ApiError, apiGet, apiRows, apiWrite, Context, loginUrl, serviceSlug } from "../lib/api";
import { ContentPreview } from "./content-preview";
import { OutcomeEditor } from "./outcome-editor";

export type Version={id:string;revision:number;number:number;status:string;parent_id:string|null;public_digest:string;published_at:string|null};
type Library={id:string;key:string;title:string;can_publish:boolean};
type Course={id:string;code:string;can_administer:boolean;approved_curricula:string[]};
type Question=Version & {stable_key:string;kind:string;prompt:string;response_schema:Record<string,unknown>;public_content:{schema_version:number;examples:string[];choices?:{id:string;text:string}[]};evaluation_intent:string};
type Criterion={key:string;name:string;description:string;max_points:string;feedback:string;evaluation:string};
type Rubric={schema_version:number;criteria:Criterion[]};
type Part={question_version_id:string;part_key:string;max_score:string;required:boolean;rubric:Rubric};
type Assessment=Version & {title:string;instructions:string;max_score:string;parts:{part_key:string;max_score:string;question:Question;criteria:Criterion[];required:boolean}[]};
type Resource=Version & {stable_key:string;title:string;kind:string;body:string;safe_uri:string};
export type Composition=Version & {course_id:string;assessments:{id:string;position:number}[];resources:{id:string;position:number}[]};
export type Commit=(path:string,data:Record<string,unknown>,method?:"POST"|"PATCH")=>Promise<Version|null>;
const kinds=["code_script","code_function","code_class","numeric","structured","mcq","multi_select","short_answer","plot_artifact","file_artifact"];
const criterion=(key="implementation",points="1.0000",evaluation="manual"):Criterion=>({key,name:key.replaceAll("_"," "),description:"Explain the criterion",max_points:points,feedback:"public",evaluation});
const rub=(criteria:Criterion[]):Rubric=>({schema_version:1,criteria});
const units=(value:string)=>/^(0|[1-9]\d*)(\.\d{1,4})?$/.test(value)?BigInt(value.split(".")[0])*10000n+BigInt((value.split(".")[1]||"").padEnd(4,"0")):null;
const decimal=(n:bigint)=>`${n/10000n}.${(n%10000n).toString().padStart(4,"0")}`;

function failure(error:unknown){
  const status=error instanceof ApiError?error.status:503;
  if(status===401){location.assign(loginUrl);return "Sign in through Holon.";}
  return status===404?"Content is unavailable or outside your authoring/course scope.":status===403?"Access denied for this authoring operation.":status===503?"Temporarily unavailable. Your access could not be verified.":status===409?"Content conflict. Refresh and check the version revision before retrying.":error instanceof Error?error.message:"Check the authoring contract.";
}

export function Authoring(){
  const [context,setContext]=useState<Context|null>(null),[libraries,setLibraries]=useState<Library[]>([]),[courses,setCourses]=useState<Course[]>([]);
  const [libraryId,setLibrary]=useState(""),[courseId,setCourse]=useState(""),[epoch,refresh]=useState(0),[ready,setReady]=useState("");
  const [questions,setQuestions]=useState<Question[]>([]),[assessments,setAssessments]=useState<Assessment[]>([]),[resources,setResources]=useState<Resource[]>([]),[compositions,setCompositions]=useState<Composition[]>([]);
  const [selected,setSelected]=useState(""),[notice,setNotice]=useState(""),[error,setError]=useState(""),[reason,setReason]=useState(""),[confirm,setConfirm]=useState(false),[busy,setBusy]=useState(false);
  const [assessmentDraft,setAssessmentDraft]=useState(""),[resourceDraft,setResourceDraft]=useState(""),[compositionDraft,setCompositionDraft]=useState("");
  const [outcomeComposition,setOutcomeComposition]=useState("");
  const retry=useRef<{fingerprint:string;id:string}|null>(null);
  const library=libraries.find((c)=>c.id===libraryId),course=courses.find((c)=>c.id===courseId);
  const loadKey=`${libraryId}:${courseId}:${epoch}`;
  const root=`authoring/curricula/${libraryId}/`,courseRoot=`authoring/courses/${courseId}/curricula/${libraryId}/`;
  const outcomeParent=compositions.find((c)=>c.id===outcomeComposition)||compositions.find((c)=>c.id===compositionDraft)||compositions[0];
  useEffect(()=>{const controller=new AbortController();(async()=>{
    try{
      const c=await apiGet<Context>("context/",controller.signal);
      const [ls,cs]=await Promise.all([apiRows<Library>("authoring/curricula/",controller.signal),apiRows<Course>("authoring/courses/",controller.signal)]);
      setContext(c);setLibraries(ls);setCourses(cs);
      setLibrary((old)=>old||new URLSearchParams(location.search).get("curriculum")||ls[0]?.id||"");
      setCourse((old)=>old||new URLSearchParams(location.search).get("course")||cs[0]?.id||"");
      setOutcomeComposition((old)=>old||new URLSearchParams(location.search).get("composition")||"");
    }catch(e){if(!controller.signal.aborted)setError(failure(e));}
  })();return()=>controller.abort();},[epoch]);
  useEffect(()=>{
    if(!libraryId||!context)return;
    const c=new AbortController();setReady("");setError("");
    (async()=>{try{
      const [qs,as,rs]=await Promise.all([apiRows<Question>(root+"questions/",c.signal),apiRows<Assessment>(root+"assessments/",c.signal),apiRows<Resource>(root+"resources/",c.signal)]);
      setQuestions(qs);setAssessments(as);setResources(rs);
      setCompositions(courseId?await apiRows<Composition>(courseRoot+"compositions/",c.signal):[]);
      setReady(loadKey);
    }catch(e){if(!c.signal.aborted)setError(failure(e));}})();return()=>c.abort();
  },[libraryId,courseId,context,epoch]);
  const commit:Commit=async(path,data,method="POST")=>{
    if(!context)return null;
    if(!reason.trim()||!confirm){setNotice("Provide a reason and confirm this change first.");return null;}
    const payload={...data,reason:reason.trim()},fingerprint=JSON.stringify([path,method,payload]);
    if(retry.current?.fingerprint!==fingerprint)retry.current={fingerprint,id:crypto.randomUUID()};
    setBusy(true);setNotice("");
    try{
      const result=await apiWrite<Version>(path,method,{...payload,request_id:retry.current.id},context.csrf_token);
      retry.current=null;setReason("");setConfirm(false);setNotice("Change saved and audited. Publication creates content only; no coursework was released.");refresh((v)=>v+1);return result;
    }catch(e){setNotice(failure(e));return null;}finally{setBusy(false);}
  };
  const action=(kind:string,row:Version,op:string)=>commit((kind==="compositions"?courseRoot:root)+`${kind}/${row.id}/${op}/`,{expected_revision:row.revision});
  function selection(values:Record<string,string>){const params=new URLSearchParams(location.search);for(const [key,value] of Object.entries(values)){if(value)params.set(key,value);else params.delete(key);}history.replaceState(null,"",`/${serviceSlug}/authoring?${params}`);}
  return <>
    <section className="intro"><p className="eyebrow">NATIVE CONTENT LIBRARY</p><h1>Content authoring</h1><p className="lede">Draft and publish reusable definitions. Published content is not released coursework.</p></section>
    {error&&<p role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}
    {!context&&!error&&<p>Verifying your Holon access…</p>}
    {context&&!libraries.length&&<section className="state"><h2>No authoring grants assigned</h2><p>A publisher must explicitly authorize your curriculum. A service or teaching role alone grants no library access.</p></section>}
    {context&&libraries.length>0&&<>
      <div className="author-selectors"><label>Curriculum<select aria-label="Curriculum" value={libraryId} onChange={(e)=>{setLibrary(e.target.value);setSelected("");setOutcomeComposition("");selection({curriculum:e.target.value,composition:""});}}>{libraries.map((c)=><option key={c.id} value={c.id}>{c.title}</option>)}</select></label>
        <label>Catalog course context<select aria-label="Catalog course context" value={courseId} onChange={(e)=>{setCourse(e.target.value);setOutcomeComposition("");selection({course:e.target.value,composition:""});}}><option value="">No academic course scope</option>{courses.map((c)=><option key={c.id} value={c.id}>{c.code}</option>)}</select></label></div>
      <fieldset className="author-confirm" disabled={busy}><legend>Confirm the next change</legend><label>Change reason<input aria-label="Change reason" value={reason} maxLength={2000} onChange={(e)=>setReason(e.target.value)} /></label><label><input aria-label="Confirm authoring change" type="checkbox" checked={confirm} onChange={(e)=>setConfirm(e.target.checked)} /> I confirm this version or grant change.</label></fieldset>
      {ready!==loadKey&&!error&&<p>Loading authorized content…</p>}
      {ready===loadKey&&!error&&<div className="author-columns" data-load-epoch={epoch}>
        <section className="admin-panel"><h2>Question versions</h2><label>Question<select aria-label="Question" value={selected} onChange={(e)=>setSelected(e.target.value)}><option value="">New question</option>{questions.map((q)=><option key={q.id} value={q.id}>{q.stable_key} · v{q.number} · {q.status}</option>)}</select></label>
          <QuestionEditor key={`${selected}:${epoch}`} question={questions.find((q)=>q.id===selected)} context={context} root={root} courseRoot={courseId?courseRoot:null} commit={commit} saved={setSelected}/>
          {questions.find((q)=>q.id===selected)&&<VersionActions row={questions.find((q)=>q.id===selected)!} canPublish={Boolean(library?.can_publish)} busy={busy} action={(op)=>action("questions",questions.find((q)=>q.id===selected)!,op).then((r)=>{if(op==="clone"&&r)setSelected(r.id);})}/>}
        </section>
        <section className="admin-panel"><h2>Assessment assembly</h2><label>Edit assessment draft<select aria-label="Edit assessment draft" value={assessmentDraft} onChange={(e)=>setAssessmentDraft(e.target.value)}><option value="">New assessment</option>{assessments.filter((a)=>a.status==="draft").map((a)=><option key={a.id} value={a.id}>{a.title} · v{a.number}</option>)}</select></label><AssessmentBuilder key={`${assessmentDraft}:${epoch}:${courseId}`} draft={assessments.find((a)=>a.id===assessmentDraft&&a.status==="draft")} courseRoot={courseId?courseRoot:null} questions={questions.filter((q)=>q.status==="published")} commit={commit} root={root}/>
          {assessments.map((a)=><div className="version-card" key={a.id}><h3>{a.title} · v{a.number} · {a.status}</h3><p>Maximum {a.max_score}</p><ContentPreview text={a.instructions}/>{a.parts.map((p)=><div key={p.part_key}><strong>{p.part_key} · {p.max_score} points</strong><ContentPreview text={p.question.prompt}/><ul>{p.criteria.map((c)=><li key={c.key}>{c.name}: {c.max_points}</li>)}</ul></div>)}<VersionActions row={a} canPublish={Boolean(library?.can_publish)} busy={busy} action={(op)=>action("assessments",a,op).then((r)=>{if(op==="clone"&&r)setAssessmentDraft(r.id);})}/></div>)}
        </section>
        <section className="admin-panel"><h2>Instructional resources</h2><label>Edit resource draft<select aria-label="Edit resource draft" value={resourceDraft} onChange={(e)=>setResourceDraft(e.target.value)}><option value="">New resource</option>{resources.filter((r)=>r.status==="draft").map((r)=><option key={r.id} value={r.id}>{r.title} · v{r.number}</option>)}</select></label><ResourceEditor key={`${resourceDraft}:${epoch}`} draft={resources.find((r)=>r.id===resourceDraft&&r.status==="draft")} root={root} commit={commit}/>{resources.map((r)=><div className="version-card" key={r.id}><h3>{r.title} · v{r.number} · {r.status}</h3><ContentPreview text={r.body}/>{r.safe_uri&&<a href={r.safe_uri} target="_blank" rel="noreferrer">Approved reading source</a>}<VersionActions row={r} canPublish={Boolean(library?.can_publish)} busy={busy} action={(op)=>action("resources",r,op).then((v)=>{if(op==="clone"&&v)setResourceDraft(v.id);})}/></div>)}</section>
        <section className="admin-panel"><h2>Course-owned compositions</h2><p>{course?.code||"Select a permitted course"}. Each course has its own immutable composition; offerings can reuse it later. Releases are not available.</p>
          {course?.can_administer&&<>{!course.approved_curricula.includes(libraryId)?<button className="button" disabled={busy} onClick={()=>commit(courseRoot+"approvals/",{})}>Approve curriculum reuse</button>:<><label>Edit composition draft<select aria-label="Edit composition draft" value={compositionDraft} onChange={(e)=>setCompositionDraft(e.target.value)}><option value="">New composition</option>{compositions.filter((c)=>c.status==="draft").map((c)=><option key={c.id} value={c.id}>Composition v{c.number}</option>)}</select></label><CompositionBuilder key={`${compositionDraft}:${epoch}:${courseId}`} draft={compositions.find((c)=>c.id===compositionDraft&&c.status==="draft")} assessments={assessments.filter((a)=>a.status==="published")} resources={resources.filter((r)=>r.status==="published")} root={courseRoot} commit={commit}/></>}<ApprovalHistory root={courseRoot} commit={commit} epoch={epoch}/></>}
          {compositions.map((c)=><div key={c.id} className="version-card"><h3>Composition v{c.number} · {c.status}</h3><p>{c.assessments.length} assessments; {c.resources.length} resources</p><VersionActions row={c} canPublish={Boolean(library?.can_publish&&course?.can_administer)} busy={busy} action={(op)=>action("compositions",c,op).then((r)=>{if(op==="clone"&&r)setCompositionDraft(r.id);})}/></div>)}
          {outcomeParent&&<><label>Composition for learning outcomes<select aria-label="Composition for learning outcomes" value={outcomeParent.id} onChange={(e)=>{setOutcomeComposition(e.target.value);selection({curriculum:libraryId,course:courseId,composition:e.target.value});}}>{compositions.map((c)=><option key={c.id} value={c.id}>Composition v{c.number} · {c.status}</option>)}</select></label><OutcomeEditor key={`${courseId}:${outcomeParent.id}:${epoch}`} composition={outcomeParent} root={courseRoot} canAdmin={Boolean(course?.can_administer)} approved={Boolean(course?.approved_curricula.includes(libraryId))} busy={busy} commit={commit}
            destinations={courses.filter((c)=>c.can_administer&&c.id!==courseId&&c.approved_curricula.includes(libraryId))} cloned={(id)=>{setOutcomeComposition(id);setCompositionDraft(id);selection({curriculum:libraryId,course:courseId,composition:id});}} /></>}
        </section>
        {library?.can_publish&&<section className="admin-panel"><h2>Curriculum permissions</h2><GrantEditor root={root} commit={commit} epoch={epoch}/></section>}
      </div>}
    </>}
  </>;
}

function VersionActions({row,canPublish,busy,action}:{row:Version;canPublish:boolean;busy:boolean;action:(op:string)=>unknown}){
  return <div className="version-actions"><code>v{row.number} · {row.id}</code>{row.parent_id&&<small>Parent {row.parent_id}</small>}<small>Public checksum {row.public_digest}</small>
    {row.status==="draft"&&canPublish&&<button disabled={busy} onClick={()=>action("publish")} className="button">Publish version</button>}
    {row.status==="published"&&<button disabled={busy} onClick={()=>action("clone")} className="button">Clone new draft</button>}
    {row.status==="published"&&canPublish&&<button disabled={busy} onClick={()=>action("retire")} className="button">Retire version</button>}
  </div>;
}

function CriteriaEditor({criteria,changed}:{criteria:Criterion[];changed:(value:Criterion[])=>void}){
  return <div className="criteria-editor">{criteria.map((c,i)=><fieldset key={i}><legend>Criterion {i+1}</legend>{(["key","name","description","max_points"] as const).map((field)=><label key={field}>{field.replaceAll("_"," ")}<input aria-label={`Criterion ${i+1} ${field}`} value={c[field]} onChange={(e)=>changed(criteria.map((r,n)=>n===i?{...r,[field]:e.target.value}:r))}/></label>)}<label>Evaluation<select aria-label={`Criterion ${i+1} evaluation`} value={c.evaluation} onChange={(e)=>changed(criteria.map((r,n)=>n===i?{...r,evaluation:e.target.value}:r))}><option>manual</option><option>automatic</option></select></label><label>Feedback<select aria-label={`Criterion ${i+1} feedback`} value={c.feedback} onChange={(e)=>changed(criteria.map((r,n)=>n===i?{...r,feedback:e.target.value}:r))}>{["public","after_review","private"].map((v)=><option key={v}>{v}</option>)}</select></label><button type="button" onClick={()=>changed(criteria.filter((_,n)=>n!==i))}>Remove criterion</button></fieldset>)}<button type="button" onClick={()=>changed([...criteria,criterion(`criterion_${criteria.length+1}`,"0.0000")])}>Add criterion</button></div>;
}

function QuestionEditor({question:q,context,root,courseRoot,commit,saved}:{question?:Question;context:Context;root:string;courseRoot:string|null;commit:Commit;saved:(id:string)=>void}){
  const originalMethods=q?.response_schema.methods as {name:string;arguments:string[];result:string}[]|undefined;
  const sig=(q?.response_schema.signature as {name?:string;arguments?:{name:string;type:string}[];result?:string}|undefined)|| (originalMethods?.[0]?{name:originalMethods[0].name,arguments:originalMethods[0].arguments.map((type,i)=>({name:`arg_${i+1}`,type})),result:originalMethods[0].result}:undefined);
  const [kind,setKind]=useState(q?.kind||"code_script"),[stable,setStable]=useState(q?.stable_key||""),[prompt,setPrompt]=useState(q?.prompt||""),[language,setLanguage]=useState(String(q?.response_schema.language||"python"));
  const [evaluation,setEvaluation]=useState(q?.evaluation_intent||"manual"),[answer,setAnswer]=useState(""),[comparison,setComparison]=useState("tolerance"),[atol,setAtol]=useState("0.0001"),[rtol,setRtol]=useState("0"),[choices,setChoices]=useState(q?.public_content.choices?.map((c)=>`${c.id}|${c.text}`).join("\n")||"choice-a|First choice\nchoice-b|Second choice"),[correct,setCorrect]=useState("choice-a"),[partial,setPartial]=useState("all_or_nothing");
  const [examples,setExamples]=useState(q?.public_content.examples.join("\n")||""),[response,setResponse]=useState(JSON.stringify(q?.response_schema||{schema_version:1,shape:[2,2],rank:2,dtype:"float64",comparator:"exact",max_elements:4,max_bytes:4096,nonfinite:"reject"},null,2));
  const [manual,setManual]=useState<Criterion[]>([criterion()]),[notice,setNotice]=useState(""),[functionName,setFunctionName]=useState(sig?.name||"binary_search"),[args,setArgs]=useState(sig?.arguments?.map((a)=>`${a.name}:${a.type}`).join(",")||"values:array,target:integer"),[resultType,setResultType]=useState(sig?.result||"integer"),[className,setClassName]=useState(String(q?.response_schema.class_name||"SearchIndex"));
  const [markingLoaded,setMarkingLoaded]=useState(!q),[feedback,setFeedback]=useState("after_review");
  function contract(){
    let schema:Record<string,unknown>,marking:Record<string,unknown>={schema_version:1,evaluation,feedback};
    const pub:Record<string,unknown>={schema_version:1,examples:examples.split("\n").filter(Boolean)};
    if(kind.startsWith("code_")){
      schema={schema_version:1,language,runtime_capability:q?.response_schema.runtime_capability||"standard"};
      if(kind==="code_script")schema.io=q?.kind===kind?q.response_schema.io:{entry:"stdin",output:"text",max_output_bytes:4096};
      else if(kind==="code_function")schema.signature={name:functionName,arguments:args.split(",").filter(Boolean).map((s)=>{const [name,type]=s.trim().split(":");return {name,type};}),result:resultType};
      else schema={...schema,class_name:className,methods:[{name:functionName,arguments:args.split(",").filter(Boolean).map((s)=>s.trim().split(":")[1]),result:resultType},...(q?.kind===kind?originalMethods?.slice(1)||[]:[])],fixture_shape:"ordered_method_calls"};
      marking={...marking,...(evaluation==="manual"?{harness_ref:"manual-review",manual_rubric:rub(manual)}:{})};
    }else if(kind==="numeric"){
      schema={schema_version:1,format:q?.response_schema.format||"decimal",units:q?.response_schema.units||"",nonfinite:"reject"};
      if(evaluation==="automatic")marking={...marking,answer,comparison,...(comparison==="tolerance"?{atol,rtol}:{})};
    }else if(kind==="mcq"||kind==="multi_select"){
      const parsed=choices.split("\n").filter(Boolean).map((line)=>{const [id,...text]=line.split("|");return {id:id.trim(),text:text.join("|").trim()};});
      schema={schema_version:1,min_choices:1,max_choices:kind==="mcq"?1:parsed.length};pub.choices=parsed;
      marking={...marking,correct_ids:correct.split(",").map((s)=>s.trim()),partial_credit:partial};
    }else schema=JSON.parse(response);
    return {kind,prompt,response_schema:schema,public_content:pub,marking_contract:marking};
  }
  async function save(event:FormEvent){event.preventDefault();try{const data=contract();const row=await commit(root+`questions/${q?`${q.id}/`:""}`,{...data,...(q?{expected_revision:q.revision}:{stable_key:stable})},q?"PATCH":"POST");if(row)saved(row.id);}catch(e){setNotice(failure(e));}}
  async function validate(){try{await apiWrite(root+"validate-question/","POST",{...contract(),reason:"Validate draft contract",request_id:crypto.randomUUID()},context.csrf_token);setNotice("Draft contract is valid. Automatic code publication remains unavailable.");}catch(e){setNotice(failure(e));}}
  async function loadMarking(){if(!q||!courseRoot)return;try{const m=await apiGet<{marking_contract:Record<string,unknown>}>(courseRoot+`questions/${q.id}/marking/`,new AbortController().signal);const v=m.marking_contract;setEvaluation(String(v.evaluation));setFeedback(String(v.feedback));setPartial(String(v.partial_credit||"all_or_nothing"));setAnswer(String(v.answer||""));setComparison(String(v.comparison||"tolerance"));setAtol(String(v.atol||"0"));setRtol(String(v.rtol||"0"));setCorrect((v.correct_ids as string[]||[]).join(","));if(v.manual_rubric)setManual((v.manual_rubric as Rubric).criteria);setMarkingLoaded(true);setNotice("Marking loaded under explicit curriculum and course authorization.");}catch(e){setNotice(failure(e));}}
  return <><form aria-label="Question draft" onSubmit={save}><fieldset disabled={Boolean(q&&q.status!=="draft")}>
    <label>Stable key<input aria-label="Question stable key" required value={stable} disabled={Boolean(q)} onChange={(e)=>setStable(e.target.value)}/></label>
    <label>Kind<select aria-label="Question kind" value={kind} onChange={(e)=>{setKind(e.target.value);setEvaluation(["mcq","multi_select","numeric"].includes(e.target.value)?"automatic":"manual");}}>{kinds.map((k)=><option key={k}>{k}</option>)}</select></label>
    <label>Prompt (Markdown/math)<textarea aria-label="Question prompt" maxLength={16000} required value={prompt} onChange={(e)=>setPrompt(e.target.value)}/></label>
    <label>Public examples (one per line)<textarea aria-label="Public examples" value={examples} onChange={(e)=>setExamples(e.target.value)}/></label>
    <label>Evaluation intent<select aria-label="Evaluation intent" value={evaluation} onChange={(e)=>setEvaluation(e.target.value)}><option>manual</option><option>automatic</option></select></label>
    {kind.startsWith("code_")&&<><p>Code is never executed here. Only manual-review code can be published.</p><label>Language<select aria-label="Language" value={language} onChange={(e)=>setLanguage(e.target.value)}>{["python","c","cpp","java","javascript","julia","r"].map((v)=><option key={v}>{v}</option>)}</select></label>{kind!=="code_script"&&<><label>{kind==="code_class"?"Method name":"Function name"}<input aria-label="Function or method name" value={functionName} onChange={(e)=>setFunctionName(e.target.value)}/></label><label>Arguments (name:type)<input aria-label="Typed arguments" value={args} onChange={(e)=>setArgs(e.target.value)}/></label><label>Result type<select aria-label="Result type" value={resultType} onChange={(e)=>setResultType(e.target.value)}>{["integer","decimal","boolean","string","array","record"].map((v)=><option key={v}>{v}</option>)}</select></label>{kind==="code_class"&&<label>Class name<input value={className} onChange={(e)=>setClassName(e.target.value)}/></label>}</>}{evaluation==="manual"&&<><p>Question manual rubric is normalized to 1.0000; assessment parts choose their own point weights with the same criterion keys.</p><CriteriaEditor criteria={manual} changed={setManual}/></>}</>}
    {kind==="numeric"&&evaluation==="automatic"&&<><label>Private numeric answer<input aria-label="Private numeric answer" value={answer} onChange={(e)=>setAnswer(e.target.value)}/></label><label>Comparison<select aria-label="Numeric comparison" value={comparison} onChange={(e)=>setComparison(e.target.value)}>{["exact","decimal","tolerance"].map((v)=><option key={v}>{v}</option>)}</select></label>{comparison==="tolerance"&&<><label>Absolute tolerance<input aria-label="Absolute tolerance" value={atol} onChange={(e)=>setAtol(e.target.value)}/></label><label>Relative tolerance<input aria-label="Relative tolerance" value={rtol} onChange={(e)=>setRtol(e.target.value)}/></label></>}</>}
    {["mcq","multi_select"].includes(kind)&&<><label>Choices (opaque-id|text)<textarea aria-label="Choice definitions" value={choices} onChange={(e)=>setChoices(e.target.value)}/></label><label>Private correct IDs<input aria-label="Private correct IDs" value={correct} onChange={(e)=>setCorrect(e.target.value)}/></label><label>Partial credit<select aria-label="Partial credit" value={partial} onChange={(e)=>setPartial(e.target.value)}><option>all_or_nothing</option>{kind==="multi_select"&&<option>proportional_no_penalty</option>}</select></label></>}
    {!["code_script","code_function","code_class","numeric","mcq","multi_select"].includes(kind)&&<label>Versioned response schema<textarea aria-label="Response schema" value={response} onChange={(e)=>setResponse(e.target.value)}/><small>Validate the complete contract before saving; bounds, shape, dtype and policy are checked on the server.</small></label>}
    <button type="button" onClick={validate}>Validate contract</button><button className="button" disabled={!markingLoaded} type="submit">{q?"Save draft changes":"Create question draft"}</button>
  </fieldset></form>{q&&!markingLoaded&&<p>Existing private marking is not loaded. Select an approved course context and load it before editing this draft.</p>}{q&&courseRoot&&<button onClick={loadMarking}>Load authorized marking</button>}{notice&&<p role="status">{notice}</p>}<h3>Public preview</h3><ContentPreview text={prompt}/>{q?.public_content.choices&&<ul>{q.public_content.choices.map((c)=><li key={c.id}>{c.text}</li>)}</ul>}</>;
}

function AssessmentBuilder({questions,commit,root,draft,courseRoot}:{questions:Question[];commit:Commit;root:string;draft?:Assessment;courseRoot:string|null}){
  const [parts,setParts]=useState<Part[]>([]),[selected,pick]=useState(""),[error,setError]=useState("");
  const [loaded,setLoaded]=useState(!draft);
  useEffect(()=>{if(!draft)return;if(!courseRoot){setError("Choose an approved course context to load the full draft rubric.");return;}const c=new AbortController();apiGet<{parts:{part_key:string;rubric:Rubric}[]}>(courseRoot+`assessments/${draft.id}/marking/`,c.signal).then((value)=>{setParts(draft.parts.map((p)=>({question_version_id:p.question.id,part_key:p.part_key,max_score:p.max_score,required:p.required,rubric:value.parts.find((r)=>r.part_key===p.part_key)!.rubric})));setLoaded(true);}).catch((e)=>{if(!c.signal.aborted)setError(failure(e));});return()=>c.abort();},[draft,courseRoot]);
  const valid=parts.length>0&&parts.every((p)=>{const points=units(p.max_score);return points!==null&&p.rubric.criteria.length>0&&new Set(p.rubric.criteria.map((c)=>c.key)).size===p.rubric.criteria.length&&p.rubric.criteria.every((c)=>units(c.max_points)!==null)&&p.rubric.criteria.reduce((sum,c)=>sum+(units(c.max_points)||0n),0n)===points;});
  const total=decimal(parts.reduce((sum,p)=>sum+(units(p.max_score)||0n),0n));
  function add(){const q=questions.find((q)=>q.id===selected);if(q)setParts([...parts,{question_version_id:q.id,part_key:`part_${parts.length+1}`,max_score:"5.0000",required:true,rubric:rub([criterion("implementation","5.0000",q.evaluation_intent)])}]);}
  async function submit(e:FormEvent<HTMLFormElement>){e.preventDefault();const f=new FormData(e.currentTarget);if(!valid){setError("Criterion totals and part maxima must match exactly.");return;}await commit(root+`assessments/${draft?`${draft.id}/`:""}`,{...(draft?{expected_revision:draft.revision}:{stable_key:String(f.get("stable_key"))}),title:String(f.get("title")),instructions:String(f.get("instructions")),max_score:total,parts},draft?"PATCH":"POST");}
  return <form aria-label="Assessment draft" onSubmit={submit}>{!draft&&<label>Stable key<input aria-label="Assessment stable key" name="stable_key" required/></label>}<label>Title<input aria-label="Assessment title" name="title" defaultValue={draft?.title} required/></label><label>Instructions<textarea aria-label="Assessment instructions" name="instructions" defaultValue={draft?.instructions}/></label>
    <label>Published question<select aria-label="Published question" value={selected} onChange={(e)=>pick(e.target.value)}><option value="">Select published version…</option>{questions.map((q)=><option key={q.id} value={q.id}>{q.stable_key} · v{q.number}</option>)}</select></label><button type="button" onClick={add}>Add part</button>
    {parts.map((p,i)=><fieldset key={i}><legend>Part {i+1}</legend><label>Stable part key<input aria-label={`Part ${i+1} key`} value={p.part_key} onChange={(e)=>setParts(parts.map((row,n)=>n===i?{...row,part_key:e.target.value}:row))}/></label><label>Maximum points<input aria-label={`Part ${i+1} maximum`} value={p.max_score} onChange={(e)=>setParts(parts.map((row,n)=>n===i?{...row,max_score:e.target.value}:row))}/></label><CriteriaEditor criteria={p.rubric.criteria} changed={(criteria)=>setParts(parts.map((row,n)=>n===i?{...row,rubric:rub(criteria)}:row))}/><button type="button" disabled={i===0} onClick={()=>{const copy=[...parts];[copy[i-1],copy[i]]=[copy[i],copy[i-1]];setParts(copy);}}>Move part up</button><button type="button" onClick={()=>setParts(parts.filter((_,n)=>n!==i))}>Remove part</button></fieldset>)}
    <p>Calculated assessment maximum: {total}</p>{!valid&&parts.length>0&&<p role="alert">Criterion totals must match each part maximum; use unique stable keys and finite decimal strings.</p>}{error&&<p role="alert">{error}</p>}<button className="button" disabled={!valid||!loaded} type="submit">{draft?"Save assessment draft":"Create assessment draft"}</button></form>;
}

function ResourceEditor({root,commit,draft}:{root:string;commit:Commit;draft?:Resource}){
  async function submit(e:FormEvent<HTMLFormElement>){e.preventDefault();const form=new FormData(e.currentTarget);await commit(root+`resources/${draft?`${draft.id}/`:""}`,{...(draft?{expected_revision:draft.revision}:{stable_key:String(form.get("stable_key"))}),title:String(form.get("title")),kind:draft?.kind||"reading",body:String(form.get("body")),safe_uri:String(form.get("safe_uri"))},draft?"PATCH":"POST");}
  return <form aria-label="Resource draft" onSubmit={submit}>{!draft&&<label>Stable key<input aria-label="Resource stable key" name="stable_key" required/></label>}<label>Title<input aria-label="Resource title" name="title" defaultValue={draft?.title} required/></label><label>Safe Markdown<textarea aria-label="Resource body" name="body" defaultValue={draft?.body}/></label><label>Allowlisted HTTPS source<input aria-label="Resource URL" name="safe_uri" defaultValue={draft?.safe_uri} type="url"/></label><button className="button">{draft?"Save resource draft":"Create resource draft"}</button></form>;
}

function CompositionBuilder({assessments,resources,root,commit,draft}:{assessments:Assessment[];resources:Resource[];root:string;commit:Commit;draft?:Composition}){
  const [a,setA]=useState<string[]>(draft?.assessments.map((a)=>a.id)||[]),[r,setR]=useState<string[]>(draft?.resources.map((r)=>r.id)||[]);
  return <form aria-label="Course composition" onSubmit={(e)=>{e.preventDefault();commit(root+`compositions/${draft?`${draft.id}/`:""}`,{assessment_ids:a,resource_ids:r,...(draft?{expected_revision:draft.revision}:{})},draft?"PATCH":"POST");}}><p>Select exact published versions in their displayed order.</p>{assessments.map((row)=><label key={row.id}><input aria-label={`Include ${row.title} v${row.number}`} type="checkbox" checked={a.includes(row.id)} onChange={(e)=>setA(e.target.checked?[...a,row.id]:a.filter((id)=>id!==row.id))}/>{row.title} · v{row.number}</label>)}{resources.map((row)=><label key={row.id}><input aria-label={`Include resource ${row.title} v${row.number}`} type="checkbox" checked={r.includes(row.id)} onChange={(e)=>setR(e.target.checked?[...r,row.id]:r.filter((id)=>id!==row.id))}/>{row.title} · v{row.number}</label>)}<button className="button" disabled={!a.length&&!r.length}>{draft?"Save course composition":"Create course composition"}</button></form>;
}

function GrantEditor({root,commit,epoch}:{root:string;commit:Commit;epoch:number}){
  const [grants,setGrants]=useState<{id:string;principal_id:number;role:string;revision:number;revoked_at:string|null}[]>([]),[error,setError]=useState("");
  useEffect(()=>{const c=new AbortController();apiRows<typeof grants[number]>(root+"grants/",c.signal).then(setGrants).catch((e)=>{if(!c.signal.aborted)setError(failure(e));});return()=>c.abort();},[root,epoch]);
  return <><form aria-label="Curriculum grant" onSubmit={(e)=>{e.preventDefault();const f=new FormData(e.currentTarget),id=Number(f.get("principal_id"));if(!Number.isSafeInteger(id)||id<1){setError("Use an exact positive central ID.");return;}commit(root+"grants/",{principal_id:id,role:String(f.get("role"))});}}><label>Known staff central ID<input name="principal_id" required type="number" min={1}/></label><label>Curriculum role<select name="role"><option>author</option><option>publisher</option></select></label><button className="button">Grant curriculum permission</button></form>{error&&<p role="alert">{error}</p>}<ul>{grants.map((g)=><li key={g.id}>Principal {g.principal_id}: {g.role} · {g.revoked_at?"revoked":"current"}{!g.revoked_at&&<button onClick={()=>commit(root+`grants/${g.id}/revoke/`,{expected_revision:g.revision})}>Revoke curriculum grant {g.principal_id}</button>}</li>)}</ul></>;
}

function ApprovalHistory({root,commit,epoch}:{root:string;commit:Commit;epoch:number}){
  const [rows,put]=useState<{id:string;revision:number;revoked_at:string|null}[]>([]),[error,setError]=useState("");
  useEffect(()=>{const c=new AbortController();apiRows<typeof rows[number]>(root+"approvals/",c.signal).then(put).catch((e)=>{if(!c.signal.aborted)setError(failure(e));});return()=>c.abort();},[root,epoch]);
  return <div>{error&&<p role="alert">{error}</p>}{rows.map((r)=><p key={r.id}>Course reuse approval: {r.revoked_at?"revoked":"current"}{!r.revoked_at&&<button onClick={()=>commit(root+`approvals/${r.id}/revoke/`,{expected_revision:r.revision})}>Revoke course reuse</button>}</p>)}</div>;
}
