"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, apiGet, apiWrite, type Context, type Rows } from "../lib/api";
import { ArtifactAnswer, ArtifactLinks, type ArtifactProfile, type ArtifactSlots } from "./artifact-answer";
import { ContentPreview } from "./content-preview";
import { deliveryError, displayTime } from "./delivery";

type Part = {
  id: string; key: string; position: number; required: boolean; kind: string; prompt: string; supported: boolean;
  schema: { units?: string; max_length?: number; min_choices?: number; max_choices?: number; shape?: number[]; dtype?: string; fields?: Record<string,string> };
  choices: { id: string; text: string }[];
  artifact_profile?: ArtifactProfile;
};
type Summary = {
  id: string; number: number; state: string; deadline_at: string; submitted_at: string | null;
  deadline_finalized_at?: string; deadline_status?: "pending" | "delayed" | "finalized";
};
type PartSummary = Pick<Part,"id"|"key"|"position"|"required"|"kind"|"supported">;
type Outline<P = Part> = { title: string; instructions: string; course: string; timezone: string; parts: P[]; server_now: string };
type Take = Outline<PartSummary> & {
  eligibility: string; window: string; opens_at: string; effective_closes_at: string; retry_at: string | null;
  attempt_limit: number; attempts_used: number; latest: Summary | null;
};
type Answer = { task_part_id: string; value: unknown; revision: number; updated_at: string; artifacts?: ArtifactSlots };
type Attempt = Outline & Summary & {
  answers: Answer[]; revision: number; can_write: boolean; effective_state: string;
  evaluation_status: string | null; response_digest: string | null;
  evaluation_feedback?: {
    score: string | null; max_score: string | null;
    parts: {task_part_id: string; position: number; score: string | null; max_score: string;
      criteria: {key: string; name: string; outcome: string; score: string | null; max_score: string}[]}[];
  };
};
type Receipt = Pick<Attempt,"id"|"number"|"revision"|"state"|"deadline_at">;
type Commit = (path: string, fields: Record<string, unknown>, method?: "POST"|"PATCH") => Promise<Receipt | null>;

const eligibilityText: Record<string,string> = {
  upcoming:"This assessment is not yet open.", closed:"This release is closed to new attempts.",
  cancelled:"This release was cancelled. Your retained work is read-only.",
  archived:"This release was archived. Your retained work is read-only.",
  hidden:"This release has not reached its visibility time.",
  attempt_limit:"You have used all allowed attempts.", cooldown:"Wait until the cooldown ends before starting again.",
  unsupported:"This assessment includes an artifact question that is unavailable for submission.",
};

function attemptError(error: unknown) {
  if (error instanceof ApiError && error.status === 404) return "This assignment is unavailable. Access may have been revoked.";
  if (error instanceof ApiError && error.status === 409 && error.code === "revision_conflict") {
    return "Another tab changed this attempt. Reload saved work before retrying.";
  }
  return deliveryError(error);
}

export function AssessmentWorkspace({ releaseId }: { releaseId: string }) {
  const root = `assigned-releases/${encodeURIComponent(releaseId)}/`;
  const [attemptId, setAttemptId] = useState<string | null>(null);
  const [epoch, refresh] = useState(0);
  const [historyPage, setHistoryPage] = useState(1);
  const [csrf, setCsrf] = useState("");
  const [take, setTake] = useState<Take>();
  const [attempt, setAttempt] = useState<Attempt>();
  const [historyRows, setHistoryRows] = useState<Rows<Summary>>();
  const [clock, setClock] = useState({ server:0, local:0 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const locked = useRef(false);
  const retry = useRef<{ fingerprint: string; id: string }>(null);

  useEffect(() => setAttemptId(new URLSearchParams(location.search).get("attempt") || ""), []);
  useEffect(() => {
    const c = new AbortController();
    apiGet<Context>("context/", c.signal).then(result => setCsrf(result.csrf_token))
      .catch(e => { if (!c.signal.aborted) setError(attemptError(e)); });
    return () => c.abort();
  }, []);
  useEffect(() => {
    if (attemptId === null) return;
    const c = new AbortController();
    setLoading(true);
    setError("");
    const info = attemptId
      ? apiGet<Attempt>(root + `attempts/${encodeURIComponent(attemptId)}/`,c.signal).then(row => {
        setAttempt(row);
        setClock({ server:Date.parse(row.server_now), local:performance.now() });
      })
      : apiGet<Take>(root + "take/",c.signal).then(setTake);
    Promise.all([info, apiGet<Rows<Summary>>(`${root}attempts/?page=${historyPage}`,c.signal).then(setHistoryRows)])
      .catch(e => {
        if (!c.signal.aborted) {setTake(undefined);setAttempt(undefined);setHistoryRows(undefined);setError(attemptError(e));}
      }).finally(() => { if (!c.signal.aborted) setLoading(false); });
    return () => c.abort();
  }, [root, attemptId, epoch, historyPage]);

  function open(id: string) {
    setNotice("");
    setError("");
    setAttemptId(id);
    history.replaceState(null, "", id ? "?" + new URLSearchParams({attempt:id}) : location.pathname);
  }
  const commit: Commit = async (path, fields, method = "POST") => {
    if (locked.current || !csrf) return null;
    const fingerprint = JSON.stringify([path, method, fields]);
    if (retry.current?.fingerprint !== fingerprint) retry.current = {fingerprint, id:crypto.randomUUID()};
    locked.current = true;
    setBusy(true);setError("");setNotice("");
    try {
      const result = await apiWrite<Receipt>(root + path, method, {...fields,request_id:retry.current.id},csrf);
      retry.current = null;
      if (path.endsWith("/responses/")) setNotice(`Saved revision ${result.revision}.`);
      if (path.endsWith("/submit/")) setNotice("Submission received.");
      return result;
    } catch (e) {
      if (e instanceof ApiError && [401,403,404].includes(e.status)) {
        setTake(undefined);setAttempt(undefined);setHistoryRows(undefined);
      }
      setError(attemptError(e));return null;
    } finally {locked.current = false; setBusy(false);}
  };
  const detail = attempt?.id === attemptId ? attempt : undefined;
  const outline = attemptId ? detail : take;
  return <>
    <section className="intro"><p className="eyebrow">{outline?.course || "ASSIGNED ASSESSMENT"}</p>
      <h1>{outline?.title || "Assessment workspace"}</h1>
      <Link href="/releases">My releases</Link>
    </section>
    {error && <p role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {loading && <p role="status">Checking saved assessment state…</p>}
    {attemptId && <button disabled={busy} onClick={()=>open("")}>Release summary</button>}
    {(!loading && !attemptId && take) && <>
      <div className="admin-panel">
        <ContentPreview text={take.instructions}/>
        <p>Opens {displayTime(take.opens_at,take.timezone)} · closes {displayTime(take.effective_closes_at,take.timezone)} ({take.timezone})</p>
        <p>{take.attempts_used} of {take.attempt_limit} attempts started.</p>
        {take.eligibility === "start" && <button className="button" disabled={busy||!csrf} onClick={async()=>{
          const result = await commit("attempts/start/",{});
          if (result) open(result.id);
        }}>Start attempt</button>}
        {take.eligibility === "resume" && take.latest && <button className="button" onClick={()=>open(take.latest!.id)}>Resume attempt {take.latest.number}</button>}
        {eligibilityText[take.eligibility] && <p>{eligibilityText[take.eligibility]}</p>}
        {take.retry_at && <p>Next start {displayTime(take.retry_at,take.timezone)}.</p>}
        {take.eligibility !== "start" && take.eligibility !== "resume" && <button onClick={()=>refresh(x=>x+1)}>Check availability</button>}
        <h2>Assessment outline</h2><ul>{take.parts.map(part=><li key={part.id}>{part.position}. {part.kind.replaceAll("_"," ")} · {part.required ? "Required" : "Optional"}{!part.supported && " · Unavailable until artifact submission is supported"}</li>)}</ul>
      </div>
      {historyRows && <section className="admin-panel"><h2>Attempt history</h2>
        {!historyRows.count && <p>No attempts started.</p>}
        <ul>{historyRows.results.map(row=><li key={row.id}><button onClick={()=>open(row.id)}>Attempt {row.number} · {row.deadline_finalized_at ? "deadline finalized" : row.state}</button></li>)}</ul>
        {historyRows.previous && <button onClick={()=>setHistoryPage(x=>x-1)}>Previous attempts</button>}
        {historyRows.next && <button onClick={()=>setHistoryPage(x=>x+1)}>More attempts</button>}
      </section>}
    </>}
    {detail && <AttemptEditor key={detail.id} attempt={detail} clock={clock} commit={commit} releaseRoot={root} csrf={csrf}
      busy={busy||loading||!csrf} reload={()=>refresh(x=>x+1)} />}
  </>;
}

function AttemptEditor({ attempt, clock, commit, busy, reload, releaseRoot, csrf }: {
  attempt: Attempt; clock: {server:number;local:number}; commit:Commit; busy:boolean; reload:()=>void; releaseRoot:string; csrf:string;
}) {
  const [partIndex,setPartIndex] = useState(0);
  const [review,setReview] = useState(false);
  const [confirmed,setConfirmed] = useState(false);
  const [dirty,setDirty] = useState(false);
  const [remaining,setRemaining] = useState(0);
  const root = `attempts/${attempt.id}/`;
  const artifactRoot = releaseRoot+root+"artifacts/";
  useEffect(() => setDirty(false), [attempt.server_now]);
  useEffect(()=>{
    function tick() {
      const time = clock.server + Math.max(0,performance.now()-clock.local);
      setRemaining(Math.max(0,Math.ceil((Date.parse(attempt.deadline_at)-time)/1000)));
    }
    tick();const timer=setInterval(tick,1000);
    return ()=>clearInterval(timer);
  },[attempt.deadline_at,clock]);
  const part = attempt.parts[partIndex];
  const answers = new Map(attempt.answers.map(answer=>[answer.task_part_id,answer]));
  const answer = answers.get(part.id);
  const missing = attempt.parts.filter(item=>{
    const value = answers.get(item.id)?.value;
    return item.required && (value === undefined || (item.kind==="short_answer" && typeof value==="string" && !value.trim()));
  });
  const readonly = !attempt.can_write;
  async function saveAnswer(payload:Record<string,unknown>){
    if(await commit(root+"responses/",{expected_revision:attempt.revision,schema_version:1,answers:[{task_part_id:part.id,...payload}]},"PATCH")){
      setDirty(false);reload();
    }
  }
  return <section className="admin-panel attempt-panel">
    <h2>Attempt {attempt.number}</h2>
    <p>Saved revision {attempt.revision} · {attempt.effective_state}</p>
    <p>Captured deadline {displayTime(attempt.deadline_at,attempt.timezone)} ({attempt.timezone})</p>
    {!readonly && <p>Time remaining {Math.floor(remaining/60)}m {remaining%60}s</p>}
    {attempt.effective_state==="expired" && <p>The captured deadline passed. Your saved work is read-only.</p>}
    {attempt.deadline_status==="pending" && <p role="status">Deadline finalization pending.</p>}
    {attempt.deadline_status==="delayed" && <p role="status">Deadline finalization is delayed. Your saved work is still available.</p>}
    {["cancelled","archived"].includes(attempt.effective_state) && <p>{eligibilityText[attempt.effective_state]}</p>}
    {attempt.evaluation_status && <>
      <p role="status">{({
        not_started: "Awaiting evaluation", needs_review: "Needs manual review",
        operational_failure: "Evaluation delayed", complete: "Evaluated",
      } as Record<string,string>)[attempt.evaluation_status]}</p>
      {attempt.deadline_finalized_at && <p>Finalized after the deadline {displayTime(attempt.deadline_finalized_at,attempt.timezone)}.</p>}
      {attempt.submitted_at && <p>Submitted {displayTime(attempt.submitted_at,attempt.timezone)}.</p>}
      <details><summary>Submission receipt</summary><code>{attempt.response_digest}</code></details>
    </>}
    {attempt.evaluation_feedback && <section aria-label="Evaluation feedback">
      <h3>Evaluation feedback</h3>
      {attempt.evaluation_feedback.score !== null && <p>Score {attempt.evaluation_feedback.score} / {attempt.evaluation_feedback.max_score}</p>}
      <ul>{attempt.evaluation_feedback.parts.map(result => <li key={result.task_part_id}>
        <strong>Question {result.position}</strong>{result.score !== null && <> · {result.score} / {result.max_score}</>}
        <ul>{result.criteria.map(item => <li key={item.key}>{item.name} · {item.score === null ? "Unscored" : `${item.score} / ${item.max_score}`}</li>)}</ul>
      </li>)}</ul>
    </section>}
    <button disabled={busy} onClick={reload}>Reload saved work</button>
    <nav aria-label="Assessment questions" className="attempt-nav">
      {attempt.parts.map((item,index)=><button key={item.id} aria-current={!review&&partIndex===index?"step":undefined}
        disabled={busy||dirty} onClick={()=>{setReview(false);setPartIndex(index);}}>
        Question {item.position}{answers.has(item.id)?" · saved":""}
      </button>)}
      <button disabled={busy||dirty} onClick={()=>setReview(true)}>Review responses</button>
    </nav>
    {review ? <section>
      <h3>Review responses</h3>
      <ol>{attempt.parts.map(item=><li key={item.id}>
        <strong>Question {item.position}{item.required?" · required":""}</strong>
        {item.artifact_profile ? <ArtifactLinks root={artifactRoot} slots={answers.get(item.id)?.artifacts}/> : <p className="attempt-answer">{formatAnswer(item,answers.get(item.id))}</p>}
      </li>)}</ol>
      {!readonly && <>
        {!!missing.length && <p>Answer required questions {missing.map(x=>x.position).join(", ")} before submission.</p>}
        <label><input type="checkbox" checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/> Confirm final submission</label>
        <button className="button" disabled={busy||!confirmed||!!missing.length} onClick={async()=>{
          if (await commit(root+"submit/",{expected_revision:attempt.revision})) {setConfirmed(false);reload();}
        }}>Submit attempt</button>
      </>}
    </section> : <section>
      <h3>Question {part.position} · {part.required ? "Required" : "Optional"}</h3>
      <ContentPreview text={part.prompt}/>
      {part.artifact_profile ? (
        readonly ? <ArtifactLinks root={artifactRoot} slots={answer?.artifacts}/>
          : <ArtifactAnswer key={`${part.id}:${attempt.revision}:${attempt.server_now}`} root={artifactRoot}
              partId={part.id} kind={part.kind} profile={part.artifact_profile}
              saved={answer?.artifacts} csrf={csrf} busy={busy} changed={setDirty} save={saveAnswer}/>
      ) : readonly ? <p className="attempt-answer">{formatAnswer(part,answer)}</p>
        : <AnswerForm key={`${part.id}:${attempt.revision}:${attempt.server_now}`} part={part} answer={answer}
            busy={busy} changed={setDirty} save={saveAnswer}/>}
    </section>}
  </section>;
}

function formatAnswer(part: Part, answer?: Answer) {
  if (!answer) return "Unanswered";
  if (part.kind==="mcq"||part.kind==="multi_select") return part.choices.filter(choice=>(answer.value as string[]).includes(choice.id)).map(choice=>choice.text).join(", ");
  if (answer.value==="") return "Saved blank response";
  return part.kind==="structured" ? JSON.stringify(answer.value) : String(answer.value);
}

function AnswerForm({ part, answer, busy, changed, save }: {
  part:Part; answer?:Answer; busy:boolean; changed:(value:boolean)=>void; save:(payload:Record<string,unknown>)=>Promise<void>;
}) {
  const initial = part.kind==="structured" && answer ? JSON.stringify(answer.value) : typeof answer?.value==="string" ? answer.value : "";
  const initialChoices = Array.isArray(answer?.value) ? answer.value as string[] : [];
  const [text,setText] = useState(initial);
  const [choices,setChoices] = useState(initialChoices);
  const [dirty,setDirty] = useState(false);
  const [error,setError] = useState("");
  const choice = part.kind==="mcq"||part.kind==="multi_select";
  function mark(value:boolean) {setDirty(value);changed(value);}
  function reset() {setText(initial);setChoices(initialChoices);mark(false);setError("");}
  async function submit(event:FormEvent) {
    event.preventDefault();setError("");
    let value:unknown = choice ? choices : text;
    if (part.kind==="structured") {
      try {value=JSON.parse(text);}
      catch {setError("Enter valid JSON in the published shape.");return;}
    }
    await save({value});
  }
  if (!part.supported) return <p>This artifact question is unavailable for submission.</p>;
  return <form aria-label="Save question response" onSubmit={submit}>
    <fieldset disabled={busy}><legend>Response</legend>
      {choice && <>
        <p>Select {part.schema.min_choices===part.schema.max_choices ? part.schema.max_choices : `${part.schema.min_choices}–${part.schema.max_choices}`}.</p>
        {part.choices.map(item=><label key={item.id}>
          <input type={part.kind==="mcq"?"radio":"checkbox"} name="choices" checked={choices.includes(item.id)} onChange={e=>{
            const selected = part.kind==="mcq" ? [item.id] : e.target.checked ? [...choices,item.id] : choices.filter(x=>x!==item.id);
            setChoices(selected);mark(true);
          }}/>{item.text}
        </label>)}
      </>}
      {part.kind==="numeric" && <label>Numeric response {part.schema.units && `(${part.schema.units})`}<input aria-label="Numeric response" inputMode="decimal" maxLength={24} value={text} onChange={e=>{setText(e.target.value);mark(true);}}/></label>}
      {part.kind==="short_answer" && <label>Text response<textarea maxLength={part.schema.max_length} value={text} onChange={e=>{setText(e.target.value);mark(true);}}/></label>}
      {part.kind==="structured" && <>
        <p>{part.schema.dtype==="record" ? `Fields ${Object.entries(part.schema.fields||{}).map(([k,v])=>`${k} (${v})`).join(", ")}` : `${part.schema.dtype} · shape [${part.schema.shape?.join(", ")}]`}. Quote integers beyond JavaScript's exact integer range.</p>
        <label>Structured response (JSON)<textarea value={text} onChange={e=>{setText(e.target.value);mark(true);}}/></label>
      </>}
      {error && <p role="alert">{error}</p>}
      <p>{dirty ? "Unsaved changes" : answer ? `Saved in revision ${answer.revision}` : "No saved response"}</p>
      <button className="button">Save response</button>
      {answer && <button type="button" onClick={()=>save({clear:true})}>Clear saved response</button>}
      {dirty && <button type="button" onClick={reset}>Discard unsaved edit</button>}
    </fieldset>
  </form>;
}
