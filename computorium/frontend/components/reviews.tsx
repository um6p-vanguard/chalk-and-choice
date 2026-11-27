"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, apiGet, apiText, apiUrl, apiWrite, loginUrl, type Context, type OfferingPage, type Rows } from "../lib/api";
import { deliveryError } from "./delivery";

type QueueRow = {
  id: string; evaluation_id: string; generation: number; attempt_number: number; course: string;
  section: string | null; assessment: string; task_position: number; outcome: string;
};
type Criterion = {key: string; name: string; score: string | null; max_score: string; outcome: string};
type Artifact = {id: string; display_name: string; media_type: string; purpose: string};
type Decision = {
  id: string; revision: number; action: string; criterion_key: string | null; score: string | null;
  reason: string | null; reviewer: {id: number; name: string}; reviewed_at: string; supersedes: string | null;
};
type Detail = QueueRow & {
  learner: string; assessment_version_id: string; content_version_id: string; release_revision_id: string;
  submitted_at: string | null; deadline_finalized_at: string | null; response_digest: string; rule_version: string;
  status: string; review_revision: number; score: string | null; max_score: string; original_score: string | null;
  question: {kind: string; prompt: string; choices: {id: string; text: string}[]};
  response: unknown; artifacts: Record<string, Artifact>; criteria: Criterion[]; decisions: Decision[];
  next_before: number | null; marking?: {contract: object; rubric: object};
  generations: {id: string; generation: number; state: string; part_id: string | null}[];
};

const stamp = (value: string) => new Date(value).toLocaleString();
const scoreLabel = (score: string | null, max: string) => score === null ? "Unscored" : `${score} / ${max}`;

export function Reviews() {
  const [context, setContext] = useState<Context>();
  const [offerings, setOfferings] = useState<OfferingPage>();
  const [queue, setQueue] = useState<Rows<QueueRow>>();
  const [state, setState] = useState("pending");
  const [offering, setOffering] = useState("");
  const [section, setSection] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState("");
  const [change, refresh] = useState(0);
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    const signal = controller.signal;
    apiGet<Context>("context/", signal).then(result => {
      if (signal.aborted) return;
      setContext(result);
      if (result.membership.role === "educator") {
        apiGet<OfferingPage>("offerings/?page_size=100", signal).then(setOfferings).catch(() => {});
      }
    }).catch(problem => { if (!signal.aborted) setError(deliveryError(problem)); });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (context?.membership.role !== "educator") return;
    const controller = new AbortController();
    const query = new URLSearchParams({state, page: String(page)});
    if (offering) query.set("offering", offering);
    if (section) query.set("section", section);
    if (search) query.set("search", search);
    apiGet<Rows<QueueRow>>(`reviews/?${query}`, controller.signal).then(result => {
      if (!controller.signal.aborted) { setQueue(result); setError(""); }
    }).catch(problem => { if (!controller.signal.aborted) { setQueue(undefined); setError(deliveryError(problem)); } });
    return () => controller.abort();
  }, [context, state, page, offering, section, search, change]);

  const sections = offerings?.results.find(row => row.id === offering)?.sections || [];
  return <>
    <h1>Assessment review</h1>
    {error && <p role="alert">{error} {!context && <a href={loginUrl}>Sign in to Holon</a>}</p>}
    {context && context.membership.role !== "educator" && <p>An educator review role is required.</p>}
    {context?.membership.role === "educator" && <>
      <section className="admin-panel">
        <form className="admin-form" onSubmit={event => event.preventDefault()}>
          <label>Queue <select value={state} onChange={event => {setState(event.target.value);setPage(1);}}>
            <option value="pending">Needs review</option><option value="all">All current results</option>
          </select></label>
          <label>Offering <select value={offering} onChange={event => {setOffering(event.target.value);setSection("");setPage(1);}}>
            <option value="">All authorized offerings</option>
            {offerings?.results.map(row => <option key={row.id} value={row.id}>{row.course.code} · {row.term}</option>)}
          </select></label>
          {sections.length > 0 && <label>Section <select value={section} onChange={event => {setSection(event.target.value);setPage(1);}}>
            <option value="">All authorized sections</option>
            {sections.map(row => <option key={row.id} value={row.id}>{row.code}</option>)}
          </select></label>}
          <label>Assessment title <input value={search} onChange={event => {setSearch(event.target.value);setPage(1);}} maxLength={120}/></label>
        </form>
        {!queue && !error && <p role="status">Loading review queue…</p>}
        {queue && <>
          {queue.count === 0 ? <p>No results in your review scope.</p> : <ul>
            {queue.results.map(row => <li key={row.id}>
              <button onClick={() => setSelected(row.id)} aria-pressed={row.id === selected}>
                {row.course} · {row.assessment} · Attempt {row.attempt_number} · Question {row.task_position}
              </button>
            </li>)}
          </ul>}
          {queue.previous && <button onClick={() => setPage(page - 1)}>Previous reviews</button>}
          {queue.next && <button onClick={() => setPage(page + 1)}>More reviews</button>}
        </>}
      </section>
      {selected && <ReviewEditor key={selected} id={selected} csrf={context.csrf_token}
        onChange={() => refresh(value => value + 1)} onSelect={setSelected} />}
    </>}
  </>;
}

function ReviewEditor({id, csrf, onChange, onSelect}: {
  id: string; csrf: string; onChange: () => void; onSelect: (id: string) => void;
}) {
  const [detail, setDetail] = useState<Detail>();
  const [marking, setMarking] = useState(false);
  const [before, setBefore] = useState<number>();
  const [revision, reload] = useState(0);
  const [criterion, setCriterion] = useState("");
  const [action, setAction] = useState("accept");
  const [amount, setAmount] = useState("");
  const [reason, setReason] = useState("");
  const [regradeReason, setRegradeReason] = useState("");
  const [source, setSource] = useState<string>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef<{wire: string; id: string} | undefined>(undefined);
  const root = `reviews/parts/${id}/`;

  useEffect(() => {
    const controller = new AbortController();
    const query = new URLSearchParams(marking ? {marking: "1"} : {});
    if (before) query.set("before", String(before));
    apiGet<Detail>(`${root}?${query}`, controller.signal).then(result => {
      if (!controller.signal.aborted) {setDetail(result);setError("");}
    }).catch(problem => { if (!controller.signal.aborted) setError(deliveryError(problem)); });
    return () => controller.abort();
  }, [root, marking, before, revision]);

  async function submit(event: FormEvent, regrade = false) {
    event.preventDefault();
    if (!detail) return;
    const path = regrade ? `reviews/evaluations/${detail.evaluation_id}/regrade/` : root;
    const data = regrade ? {reason: regradeReason, expected_generation: detail.generation} : {
      criterion_key: criterion || null, action, reason, expected_revision: detail.review_revision,
      ...(action === "adjust" ? {score: amount} : {}),
    };
    const wire = JSON.stringify([path, data]);
    if (pending.current?.wire !== wire) pending.current = {wire, id: crypto.randomUUID()};
    setBusy(true);
    setError("");
    try {
      await apiWrite(path, "POST", {...data, request_id: pending.current.id}, csrf);
      pending.current = undefined;
      setNotice(regrade ? "New evaluation generation requested." : "Review decision recorded.");
      setReason(""); setRegradeReason(""); setBefore(undefined);
      reload(value => value + 1); onChange();
    } catch (problem) {
      setError(problem instanceof ApiError ? problem.message : deliveryError(problem));
    } finally { setBusy(false); }
  }

  async function preview(path: string) {
    try {
      setSource(await apiText(path, AbortSignal.timeout(15000)));
    } catch (problem) { setError(deliveryError(problem)); }
  }

  if (!detail) return <section className="admin-panel">{error ? <p role="alert">{error}</p> : <p>Loading question…</p>}</section>;
  const isCurrent = detail.generations[0]?.id === detail.evaluation_id;
  return <section className="admin-panel">
    <h2>{detail.assessment} · Question {detail.task_position}</h2>
    <p>{detail.course}{detail.section ? ` · Section ${detail.section}` : ""} · {detail.learner} · Attempt {detail.attempt_number}</p>
    {detail.deadline_finalized_at && <p>Deadline-finalized {stamp(detail.deadline_finalized_at)}</p>}
    {detail.submitted_at && <p>Submitted {stamp(detail.submitted_at)}</p>}
    <p>Evaluation {detail.generation} · {detail.status === "complete" ? "Evaluated" : "Needs manual review"} · {scoreLabel(detail.score, detail.max_score)}</p>
    {detail.generations.length > 1 && <label>Evaluation generation <select value={detail.id}
      onChange={event => onSelect(event.target.value)}>
      {detail.generations.map(item => <option key={item.id} value={item.part_id || item.id} disabled={!item.part_id}>
        Generation {item.generation}{item.id === detail.generations[0].id ? " · current" : ""}{item.part_id ? "" : " · pending"}
      </option>)}
    </select></label>}
    <details><summary>Evaluation provenance</summary>
      <p>Assessment version <code>{detail.assessment_version_id}</code></p>
      <p>Content version <code>{detail.content_version_id}</code></p>
      <p>Release revision <code>{detail.release_revision_id}</code></p>
      <p>Response digest <code>{detail.response_digest}</code></p>
      <p>Evaluator {detail.rule_version} · Original score {scoreLabel(detail.original_score, detail.max_score)}</p>
    </details>
    <h3>Question</h3><p className="attempt-answer">{detail.question.prompt}</p>
    {detail.question.choices.length > 0 && <ul>{detail.question.choices.map(choice =>
      <li key={choice.id}>{choice.text} <small>({choice.id})</small></li>)}</ul>}
    <h3>Saved answer</h3>
    {detail.response === null ? <p>No response saved.</p> : detail.response === "" ? <p>Saved blank response.</p> :
      !Object.keys(detail.artifacts).length && <pre className="attempt-answer">{typeof detail.response === "string" ? detail.response : JSON.stringify(detail.response, null, 2)}</pre>}
    {Object.values(detail.artifacts).map(artifact => {
      const path = `${root}artifacts/${artifact.id}/download/`;
      return <p key={artifact.id}><a href={apiUrl(path)}>{artifact.display_name}</a>
        {artifact.purpose === "source" && <button onClick={() => preview(path)}>Read source</button>}
        {artifact.media_type === "image/png" && <a href={apiUrl(path + "?preview=1")} target="_blank" rel="noreferrer">View PNG</a>}
      </p>;
    })}
    {source !== undefined && <pre className="attempt-answer">{source}</pre>}
    <h3>Criteria</h3>
    <ul>{detail.criteria.map(item => <li key={item.key}>{item.name} · {scoreLabel(item.score, item.max_score)}</li>)}</ul>
    {!marking && <button onClick={() => {setMarking(true);setBefore(undefined);}}>Load private marking</button>}
    {marking && <button onClick={() => {setMarking(false);setCriterion("");setBefore(undefined);
      setDetail({...detail, marking:undefined, criteria:[], decisions:[]});}}>Hide private marking</button>}
    {marking && detail.marking && <pre className="attempt-answer">{JSON.stringify(detail.marking, null, 2)}</pre>}
    {error && <p role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {isCurrent && <form className="admin-form" onSubmit={submit}>
      <h3>Record decision</h3>
      <label>Scope <select value={criterion} onChange={event => setCriterion(event.target.value)}>
        <option value="">Whole part</option>
        {detail.criteria.map(item => <option key={item.key} value={item.key}>{item.name}</option>)}
      </select></label>
      <label>Decision <select value={action} onChange={event => setAction(event.target.value)}>
        <option value="accept">Accept</option><option value="reject">Reject</option><option value="adjust">Adjust score</option><option value="void">Void score</option>
      </select></label>
      {action === "adjust" && <label>Score <input inputMode="decimal" required value={amount} onChange={event => setAmount(event.target.value)}/></label>}
      <label>Reason <textarea required maxLength={1000} value={reason} onChange={event => setReason(event.target.value)}/></label>
      <button className="button" disabled={busy || !reason.trim()}>Record decision</button>
    </form>}
    <h3>Decision history</h3>
    {detail.decisions.length === 0 && <p>No visible decisions.</p>}
    <ol>{detail.decisions.map(entry => <li key={entry.id}>
      <strong>Revision {entry.revision} · {entry.action}</strong> · {entry.criterion_key || "Whole part"} · {entry.reviewer.name} · {stamp(entry.reviewed_at)}
      {entry.supersedes && <> · supersedes <code>{entry.supersedes}</code></>}
      {entry.reason && <p>{entry.reason}</p>}
    </li>)}</ol>
    {before && <button onClick={() => setBefore(undefined)}>Latest decisions</button>}
    {detail.next_before && <button onClick={() => setBefore(detail.next_before!)}>Earlier decisions</button>}
    {isCurrent && marking && detail.marking && <details>
      <summary>Request a new evaluation generation</summary>
      <form className="admin-form" onSubmit={event => submit(event, true)}>
        <label>Reason for regrade <textarea required maxLength={1000} value={regradeReason} onChange={event => setRegradeReason(event.target.value)}/></label>
        <button disabled={busy || !regradeReason.trim()}>Request regrade</button>
      </form>
    </details>}
  </section>;
}
