"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, apiGet, apiRows, apiWrite, loginUrl, type Context, type Rows } from "../lib/api";

export type Offering = { id: string; code: string; term: string; year: number; timezone: string; delivery_key: string };
type Composition = { id: string; number: number; manifest_version: number };
type Binding = { id: string; revision: number; content: Composition; retired_at: string | null };
type Assessment = { id: string; title: string; number: number };
type Target = { kind: "whole" | "section" | "group" | "learner_set"; id?: string };
type Audience = { id: string; name: string; revision: number; frozen_at: string | null; targets: Target[] };
type Policy = {
  visible_from: string; opens_at: string; closes_at: string; feedback_at: string | null;
  duration_seconds: number | null; attempt_limit: number; cooldown_seconds: number; grade_policy: string;
};
type Release = Policy & {
  id: string; key: string; revision: number; status: string; window: string; audience_id: string;
  binding_id: string; assessment: Assessment; content: Composition; recipient_count?: number;
};
type Recipient = {
  id: string; name: string; assigned_section: string | null; assigned_revision: number; revoked_at: string | null;
  effective_policy?: Pick<Policy,"closes_at"|"duration_seconds"|"attempt_limit"> & { window: string };
  accommodation?: { id: string; extra_seconds: number; deadline_extension_seconds: number; extra_attempts: number } | null;
};
type Choice = { id: string; name: string };
type Receipt = { id: string; revision: number; added_count?: number };
type Commit = (path: string, fields: Record<string, unknown>, method?: "POST" | "PATCH") => Promise<Receipt | null>;

export function deliveryError(error: unknown) {
  const status = error instanceof ApiError ? error.status : 503;
  if (status === 401) { location.assign(loginUrl); return "Sign in through Holon."; }
  if (status === 403) return "Access denied. Verify your current course permissions.";
  if (status === 404) return "This record is unavailable in your current scope.";
  if (status === 503) return "Temporarily unavailable. Try again in a moment.";
  return error instanceof Error ? error.message : "Check the release settings.";
}

export function displayTime(value: string, zone: string) {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short", timeZone: zone }).format(new Date(value));
}

export function Delivery() {
  const [context, setContext] = useState<Context>();
  const [offerings, setOfferings] = useState<Offering[]>();
  const [offeringId, setOffering] = useState("");
  const [unavailable, setUnavailable] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    Promise.all([apiGet<Context>("context/", controller.signal), apiRows<Offering>("delivery/offerings/", controller.signal)])
      .then(([account, rows]) => {
        setContext(account); setOfferings(rows);
        const requested = new URLSearchParams(location.search).get("offering");
        if (requested && !rows.some(row => row.id === requested)) setUnavailable("This offering is unavailable in your current delivery scope.");
        setOffering(requested || rows[0]?.id || "");
      }).catch(error => { if (!controller.signal.aborted) setUnavailable(deliveryError(error)); });
    return () => controller.abort();
  }, []);
  const offering = offerings?.find(row => row.id === offeringId);
  return <>
    <section className="intro"><h1>Assessment delivery</h1><p>Choose published content and assign it to a course audience.</p></section>
    {unavailable && <p role="alert">{unavailable}</p>}
    {!offerings && !unavailable && <p role="status">Checking your delivery access…</p>}
    {offerings?.length === 0 && !unavailable && <p>No offerings with a current instructor or course administration grant.</p>}
    {!!offerings?.length && <label className="delivery-picker">Delivery offering<select aria-label="Delivery offering" value={offeringId} onChange={event => {
      setOffering(event.target.value); setUnavailable("");
      history.replaceState(null, "", "?" + new URLSearchParams({ offering: event.target.value }));
    }}><option value="">Select an offering</option>{offerings.map(row => <option key={row.id} value={row.id}>{row.code} · {row.term} {row.year} · {row.delivery_key}</option>)}</select></label>}
    {offering && context && <OfferingDelivery key={offering.id} offering={offering} csrf={context.csrf_token}/>}
  </>;
}

function OfferingDelivery({ offering, csrf }: { offering: Offering; csrf: string }) {
  const root = `offerings/${offering.id}/delivery/`;
  const [epoch, refresh] = useState(0);
  const [data, setData] = useState<{ bindings: Binding[]; audiences: Audience[]; releases: Release[]; compositions: Composition[]; choices: { target: Target; name: string }[] }>();
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [reason, setReason] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [releaseId, setRelease] = useState("");
  const [audienceId, setAudience] = useState("");
  const retry = useRef<{ body: string; id: string }>(null);
  const lock = useRef(false);
  useEffect(() => {
    setRelease(new URLSearchParams(location.search).get("release") || "");
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    setData(undefined);
    Promise.all([
      apiRows<Binding>(root + "bindings/", signal), apiRows<Audience>(root + "audiences/", signal),
      apiRows<Release>(root + "releases/", signal), apiRows<Composition>(root + "compositions/", signal),
      apiGet<{whole_offering:boolean}>(root + "options/", signal), apiRows<Choice>(root + "sections/", signal),
      apiRows<Choice>(root + "groups/", signal), apiRows<Choice>(root + "sets/", signal),
    ]).then(([bindings, audiences, releases, compositions, options, sections, groups, sets]) => {
      const choices: {target:Target;name:string}[] = [];
      if (options.whole_offering) choices.push({target:{kind:"whole"},name:"Whole offering"});
      for (const [kind, list] of [["section", sections], ["group", groups], ["learner_set", sets]] as const) {
        choices.push(...list.map(row => ({target:{kind,id:row.id},name:`${kind.replace("_"," ")} · ${row.name}`})));
      }
      setData({bindings, audiences, releases, compositions, choices});
    }).catch(e => {if (!signal.aborted) setError(deliveryError(e));});
    return () => controller.abort();
  }, [root, epoch]);
  function selectRelease(id: string) {
    setRelease(id);
    const params = new URLSearchParams({offering:offering.id});
    if (id) params.set("release", id);
    history.replaceState(null, "", "?" + params);
  }
  const commit: Commit = async (path, fields, method = "POST") => {
    if (lock.current) return null;
    if (!reason.trim() || !confirmed) {setError("Enter a change reason and confirm the delivery change."); return null;}
    const body = {...fields, reason: reason.trim()};
    const key = JSON.stringify([path,method,body]);
    if (!retry.current || retry.current.body !== key) retry.current = {body:key,id:crypto.randomUUID()};
    lock.current = true; setBusy(true); setError(""); setMessage("");
    try {
      const result = await apiWrite<Receipt>(root + path, method, {...body, request_id:retry.current.id}, csrf);
      retry.current = null; setReason(""); setConfirmed(false);
      setMessage(result.added_count === undefined ? "Delivery change saved." : `Assigned ${result.added_count} eligible recipients.`);
      refresh(value => value + 1);
      return result;
    } catch (e) {
      setError(deliveryError(e)); return null;
    } finally {lock.current = false; setBusy(false);}
  };
  const audience = data?.audiences.find(row => row.id === audienceId);
  const release = data?.releases.find(row => row.id === releaseId);
  return <>
    <p>Offering timezone <strong>{offering.timezone}</strong>. Enter ISO 8601 timestamps with an offset, such as 2026-12-01T09:00:00Z.</p>
    {error && <p role="alert">{error}</p>}{message && <p role="status">{message}</p>}
    <fieldset className="author-confirm" disabled={busy}><legend>Confirm delivery change</legend>
      <label>Delivery change reason<input value={reason} maxLength={2000} onChange={e => setReason(e.target.value)}/></label>
      <label><input type="checkbox" checked={confirmed} onChange={e => setConfirmed(e.target.checked)}/> Confirm this delivery change</label>
    </fieldset>
    {!data && !error && <p role="status">Loading delivery settings…</p>}
    {data && <div className="delivery-grid" data-delivery-epoch={epoch}>
      <section className="admin-panel"><h2>Published content</h2>
        <form onSubmit={e => {
          e.preventDefault();
          const id = new FormData(e.currentTarget).get("composition");
          void commit("bindings/", {content_version_id:id});
        }}><label>Published composition<select aria-label="Published composition" name="composition" required><option value="">Select a composition</option>
          {data.compositions.map(row => <option key={row.id} value={row.id}>Composition v{row.number} · manifest {row.manifest_version}</option>)}
        </select></label><button className="button" disabled={busy}>Bind composition</button></form>
        <ul>{data.bindings.map(row => <li key={row.id}>Composition v{row.content.number} · {row.retired_at ? "retired" : "bound"}
          {!row.retired_at && data.choices.some(choice => choice.target.kind === "whole") && <button disabled={busy} onClick={() => commit(`bindings/${row.id}/retire/`,{expected_revision:row.revision})}>Retire binding</button>}
        </li>)}</ul>
      </section>
      <section className="admin-panel"><h2>Audiences</h2>
        <label>Audience to inspect<select aria-label="Audience to inspect" value={audienceId} onChange={e=>setAudience(e.target.value)}><option value="">New audience</option>
          {data.audiences.map(row => <option key={row.id} value={row.id}>{row.name}{row.frozen_at ? " · frozen" : ""}</option>)}
        </select></label>
        <AudienceEditor key={audienceId} audience={audience} choices={data.choices} root={root} commit={commit} busy={busy} select={setAudience}/>
      </section>
      <section className="admin-panel"><h2>Release drafts</h2>
        <ReleaseDraft root={root} bindings={data.bindings.filter(row=>!row.retired_at)} audiences={data.audiences} commit={commit} busy={busy} open={selectRelease}/>
      </section>
      <section className="admin-panel"><h2>Manage releases</h2>
        <label>Release to manage<select aria-label="Release to manage" value={releaseId} onChange={e=>selectRelease(e.target.value)}><option value="">Select a release</option>
          {data.releases.map(row => <option key={row.id} value={row.id}>{row.key} · {row.status}</option>)}
        </select></label>
        {!!releaseId && !release && <p role="alert">This release is unavailable in your current scope.</p>}
        {release && <ReleaseEditor key={release.id} root={root} release={release} audience={data.audiences.find(row=>row.id===release.audience_id)!} zone={offering.timezone} commit={commit} busy={busy}/>}
      </section>
    </div>}
  </>;
}

function AudienceEditor({ audience, choices, root, commit, busy, select }: {
  audience?: Audience; choices: {target:Target;name:string}[]; root:string; commit:Commit; busy:boolean; select:(id:string)=>void;
}) {
  const [preview, setPreview] = useState<{count:number;revision:number}>();
  const [error, setError] = useState("");
  const targetKey = (target: Target) => target.kind + ":" + (target.id || "");
  const existing = audience?.targets.map(target => ({target,name:choices.find(row=>targetKey(row.target)===targetKey(target))?.name || target.kind})) || [];
  const combined = [...choices, ...existing.filter(row=>!choices.some(choice=>targetKey(choice.target)===targetKey(row.target)))];
  async function save(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const targets = fields.getAll("target").map(key => combined.find(row=>targetKey(row.target)===key)!.target);
    if (!targets.length) {setError("Select at least one audience target.");return;}
    const body = {name:fields.get("name"),targets,...(audience ? {expected_revision:audience.revision} : {})};
    const result = await commit(audience ? `audiences/${audience.id}/` : "audiences/",body,audience ? "PATCH" : "POST");
    if (result) select(result.id);
  }
  return <>
    {error && <p role="alert">{error}</p>}
    {audience?.frozen_at ? <p>Frozen selectors · {existing.map(row=>row.name).join(", ")}</p> :
      <form aria-label="Audience settings" onSubmit={save}><label>Audience name<input name="name" maxLength={255} defaultValue={audience?.name} required/></label>
        <fieldset><legend>Audience selectors</legend>{combined.map(row => <label key={targetKey(row.target)}>
          <input type="checkbox" name="target" value={targetKey(row.target)} defaultChecked={existing.some(item=>targetKey(item.target)===targetKey(row.target))}/> {row.name}
        </label>)}</fieldset><button className="button" disabled={busy}>{audience ? "Save audience" : "Create audience"}</button>
      </form>}
    {audience && <div className="version-actions">
      <button onClick={async()=>{
        try {setPreview(await apiGet(`${root}audiences/${audience.id}/preview/`,new AbortController().signal));setError("");}
        catch (e) {setError(deliveryError(e));}
      }}>Preview eligible recipients</button>
      {preview && <p role="status">{preview.count} eligible recipients</p>}
      {!audience.frozen_at && <button disabled={busy} onClick={()=>commit(`audiences/${audience.id}/freeze/`,{expected_revision:audience.revision})}>Freeze audience</button>}
      {!audience.frozen_at && choices.some(choice=>choice.target.kind==="whole") && <button disabled={busy} onClick={async()=>{
        if (await commit(`audiences/${audience.id}/remove/`,{expected_revision:audience.revision})) select("");
      }}>Remove draft audience</button>}
    </div>}
  </>;
}

function policyBody(form:FormData) {
  return {
    visible_from:form.get("visible_from"), opens_at:form.get("opens_at"), closes_at:form.get("closes_at"),
    feedback_at:form.get("feedback_at") || null, duration_seconds:form.get("duration_seconds") ? Number(form.get("duration_seconds")) : null,
    attempt_limit:Number(form.get("attempt_limit")), cooldown_seconds:Number(form.get("cooldown_seconds")), grade_policy:form.get("grade_policy"),
  };
}

function PolicyFields({ policy }: { policy?: Policy }) {
  const defaultTime = (offset:number) => new Date(Date.now()+offset).toISOString().slice(0,19)+"Z";
  return <>
    <label>Visible from<input name="visible_from" required defaultValue={policy?.visible_from || defaultTime(-60000)}/></label>
    <label>Opens at<input name="opens_at" required defaultValue={policy?.opens_at || defaultTime(0)}/></label>
    <label>Closes at<input name="closes_at" required defaultValue={policy?.closes_at || defaultTime(86400000)}/></label>
    <label>Duration in seconds (optional)<input name="duration_seconds" type="number" min="1" max="31536000" defaultValue={policy?.duration_seconds ?? ""}/></label>
    <label>Attempt limit<input name="attempt_limit" type="number" min="1" max="1000" defaultValue={policy?.attempt_limit ?? 1} required/></label>
    <label>Cooldown in seconds<input name="cooldown_seconds" type="number" min="0" max="31536000" defaultValue={policy?.cooldown_seconds ?? 0} required/></label>
    <label>Grade policy<select aria-label="Grade policy" name="grade_policy" defaultValue={policy?.grade_policy || "manual"}>{["manual","highest","latest","first"].map(value=><option key={value}>{value}</option>)}</select></label>
    <label>Feedback at (optional)<input name="feedback_at" defaultValue={policy?.feedback_at || ""}/></label>
  </>;
}

function ReleaseDraft({ root, bindings, audiences, busy, commit, open }: {
  root:string;bindings:Binding[];audiences:Audience[];busy:boolean;commit:Commit;open:(id:string)=>void;
}) {
  const [binding, setBinding] = useState("");
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [error, setError] = useState("");
  useEffect(()=>{
    if (!binding) return;
    const controller = new AbortController();
    apiRows<Assessment>(`${root}bindings/${binding}/assessments/`,controller.signal).then(setAssessments)
      .catch(e=>{if (!controller.signal.aborted) setError(deliveryError(e));});
    return ()=>controller.abort();
  },[root,binding]);
  return <>
    {error && <p role="alert">{error}</p>}
    <form aria-label="New release" onSubmit={async e=>{
      e.preventDefault();const fields=new FormData(e.currentTarget);
      const result=await commit("releases/",{...policyBody(fields),release_key:fields.get("release_key"),content_binding_id:binding,assessment_version_id:fields.get("assessment"),audience_id:fields.get("audience")});
      if(result) open(result.id);
    }}>
      <label>Release key<input name="release_key" pattern="[a-z][a-z0-9_\-]{0,127}" maxLength={128} required/></label>
      <label>Bound composition<select aria-label="Bound composition" required value={binding} onChange={e=>{setBinding(e.target.value);setAssessments([]);setError("");}}><option value="">Select a binding</option>
        {bindings.map(row=><option key={row.id} value={row.id}>Composition v{row.content.number} · manifest {row.content.manifest_version}</option>)}</select></label>
      <label>Included assessment<select aria-label="Included assessment" name="assessment" required><option value="">Select an assessment</option>{assessments.map(row=><option key={row.id} value={row.id}>{row.title} · v{row.number}</option>)}</select></label>
      <label>Release audience<select aria-label="Release audience" name="audience" required><option value="">Select an audience</option>{audiences.map(row=><option key={row.id} value={row.id}>{row.name}</option>)}</select></label>
      <PolicyFields/><button className="button" disabled={busy || !bindings.length || !audiences.length}>Create release draft</button>
    </form>
  </>;
}

function ReleaseEditor({ root, release, audience, zone, busy, commit }: {
  root:string;release:Release;audience:Audience;zone:string;busy:boolean;commit:Commit;
}) {
  const [detail,setDetail] = useState<Release>();
  const [preview,setPreview] = useState<{count:number;revision:number}>();
  const [recipients,setRecipients] = useState<Rows<Recipient>>();
  const [page,setPage] = useState(1);
  const [selected,setSelected] = useState("");
  const [error,setError] = useState("");
  const path = `releases/${release.id}/`;
  const live = ["scheduled","open"].includes(release.status);
  useEffect(()=>{
    const c = new AbortController();
    Promise.all([apiGet<Release>(root+path,c.signal),apiGet<Rows<Recipient>>(`${root}${path}recipients/?page=${page}`,c.signal)])
      .then(([row, rows])=>{setDetail(row);setRecipients(rows);})
      .catch(e=>{if(!c.signal.aborted)setError(deliveryError(e));});
    return ()=>c.abort();
  },[root,path,page]);
  const command = (action:string,extra:Record<string,unknown>={}) => commit(path+action+"/",{expected_revision:release.revision,...extra});
  return <>
    <h3>{release.key}</h3>
    <p>{release.assessment.title} · assessment v{release.assessment.number} · composition v{release.content.number} · manifest {release.content.manifest_version}</p>
    <p>Revision {release.revision} · {release.status} · window {release.window}</p>
    <p>Opens {displayTime(release.opens_at,zone)} · closes {displayTime(release.closes_at,zone)} ({zone})</p>
    {error && <p role="alert">{error}</p>}
    {(release.status==="draft" || live) && <details><summary>Revise delivery settings</summary>
      <form aria-label="Revise release schedule" onSubmit={e=>{e.preventDefault();void commit(path,{expected_revision:release.revision,...policyBody(new FormData(e.currentTarget))},"PATCH");}}>
        <PolicyFields policy={release}/><button disabled={busy}>Save schedule revision</button>
      </form></details>}
    <div className="version-actions">
      {release.status==="draft" && <>
        <button onClick={async()=>{
          try {setPreview(await apiGet(`${root}audiences/${audience.id}/preview/`,new AbortController().signal));}
          catch (e) {setError(deliveryError(e));}
        }}>Preview release audience</button>
        {preview && <p role="status">{preview.count} eligible recipients · audience revision {preview.revision}</p>}
        <button disabled={busy || !preview?.count} onClick={()=>command("distribute",{expected_audience_revision:preview!.revision})}>Distribute release</button>
      </>}
      {live && <><button disabled={busy} onClick={()=>command("add")}>Add eligible recipients</button>
        {release.status==="scheduled" && release.window==="open" && <button disabled={busy} onClick={()=>command("open")}>Mark open</button>}
        <button disabled={busy} onClick={()=>command("close")}>Close release</button></>}
      {(live || release.status==="draft") && <button disabled={busy} onClick={()=>command("cancel")}>Cancel release</button>}
      {["closed","cancelled"].includes(release.status) && <button disabled={busy} onClick={()=>command("archive")}>Archive release</button>}
    </div>
    <h4>Recipient snapshot</h4>
    {detail && <p>{detail.recipient_count} assigned records in scope</p>}
    {recipients?.results.map(row=><div key={row.id}>
      <button onClick={()=>setSelected(selected===row.id ? "" : row.id)}>{row.name} · {row.assigned_section || "No section"} · {row.revoked_at ? "revoked" : "assigned"}</button>
      {selected===row.id && <RecipientEditor root={root} path={path} id={row.id} release={release} zone={zone} busy={busy} commit={commit}/>}
    </div>)}
    <div className="version-actions">
      {recipients?.previous && <button onClick={()=>setPage(page-1)}>Previous recipients</button>}
      {recipients?.next && <button onClick={()=>setPage(page+1)}>Next recipients</button>}
    </div>
  </>;
}

function RecipientEditor({ root,path,id,release,zone,busy,commit }: {
  root:string;path:string;id:string;release:Release;zone:string;busy:boolean;commit:Commit;
}) {
  const [row,setRow] = useState<Recipient>();
  const [error,setError] = useState("");
  const target = path+`recipients/${id}/`;
  useEffect(()=>{
    const c=new AbortController();
    apiGet<Recipient>(root+target,c.signal).then(setRow).catch(e=>{if(!c.signal.aborted)setError(deliveryError(e));});
    return ()=>c.abort();
  },[root,target]);
  const current=row?.accommodation;
  return <>
    {error && <p role="alert">{error}</p>}
    {row?.effective_policy && <p>Effective deadline {displayTime(row.effective_policy.closes_at,zone)} · {row.effective_policy.attempt_limit} attempts · {row.effective_policy.duration_seconds ?? "unlimited"} seconds</p>}
    {row && !row.revoked_at && ["scheduled","open"].includes(release.status) &&
      <><form aria-label="Recipient accommodation" onSubmit={e=>{
        e.preventDefault();const form=new FormData(e.currentTarget);
        void commit(target+"accommodations/",{expected_revision:release.revision,supersedes_id:current?.id??null,extra_seconds:Number(form.get("extra_seconds")),deadline_extension_seconds:Number(form.get("deadline_extension_seconds")),extra_attempts:Number(form.get("extra_attempts")),reason_code:form.get("reason_code")});
      }}>
        <label>Extra duration seconds<input name="extra_seconds" type="number" min={current?.extra_seconds??0} max="31536000" defaultValue={current?.extra_seconds??0} required/></label>
        <label>Deadline extension seconds<input name="deadline_extension_seconds" type="number" min={current?.deadline_extension_seconds??0} max="31536000" defaultValue={current?.deadline_extension_seconds??0} required/></label>
        <label>Additional attempts<input name="extra_attempts" type="number" min={current?.extra_attempts??0} max="1000" defaultValue={current?.extra_attempts??0} required/></label>
        <label>Accommodation reason code<select aria-label="Accommodation reason code" name="reason_code"><option value="accessibility">Accessibility</option><option value="approved_extension">Approved extension</option><option value="technical_interruption">Technical interruption</option><option value="administrative">Administrative</option></select></label>
        <button disabled={busy}>{current ? "Supersede accommodation" : "Apply accommodation"}</button>
      </form><button disabled={busy} onClick={()=>commit(target+"revoke/",{expected_revision:release.revision})}>Revoke recipient access</button></>}
  </>;
}
