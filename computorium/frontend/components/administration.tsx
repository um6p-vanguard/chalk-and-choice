"use client";
import { FormEvent, useEffect, useRef, useState } from "react";
import { ApiError, apiGet, apiRows, apiWrite, Context, loginUrl, Offering, serviceSlug } from "../lib/api";

type Row = { id: string; revision: number };
type SectionRow = Row & { code: string; title: string; status: string };
type Learner = Row & { principal: { id: number; name: string }; section_id: string | null; status: string };
type Grant = Row & { principal_id: string; section_id?: string | null; role?: string; can_review?: boolean; revoked_at: string | null; valid_until: string | null };
type Group = Row & { code: string; title: string; section_id: string | null };
type Member = Row & { enrollment_id: string; principal: { id: number; name: string } };
type Audit = { id: string; action: string; reason: string; created_at: string; target_type: string };
type Population = Row & { name: string };
type Field = { name: string; label: string; type?: "number" | "datetime-local" | "checkbox"; options?: { value: string; label: string }[]; optional?: boolean; initial?: string };

function message(error: unknown) {
  const status = error instanceof ApiError ? error.status : 503;
  if (status === 401) { location.assign(loginUrl); return "Sign in through Holon."; }
  return status === 409 ? "Request conflict. Refresh the offering before retrying. Your request ID is retained for a safe retry."
    : status === 422 ? "Check the fields, eligibility and interval, then submit again."
    : status === 403 ? "Access denied. Your current account does not permit this action."
    : status === 404 ? "This resource is unavailable or outside your assigned scope."
    : "Temporarily unavailable. Access could not be verified; retry when the service is available.";
}

function ActionForm({ title, path, context, fields = [], extra = {}, method = "POST", changed }: {
  title: string; path: string; context: Context; fields?: Field[]; extra?: Record<string, unknown>; method?: "POST" | "PATCH"; changed: () => void;
}) {
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const retry = useRef<{ fingerprint: string; id: string } | null>(null);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const raw = new FormData(form);
    const data: Record<string, unknown> = { ...extra, reason: String(raw.get("reason") || "").trim() };
    for (const field of fields) {
      const value = raw.get(field.name);
      if (field.type === "checkbox") data[field.name] = value === "on";
      else if (field.type === "number") {
        const number = Number(value);
        if (!Number.isSafeInteger(number) || number < 1) { setNotice("Enter a positive central ID that the browser can represent exactly."); return; }
        data[field.name] = number;
      }
      else if (field.type === "datetime-local") { if (value) data[field.name] = new Date(String(value)).toISOString(); }
      else data[field.name] = value || (field.name === "section_id" ? null : "");
    }
    const fingerprint = JSON.stringify([path, method, data]);
    if (retry.current?.fingerprint !== fingerprint) retry.current = { fingerprint, id: crypto.randomUUID() };
    setBusy(true); setNotice("");
    try {
      await apiWrite<Row>(path, method, { ...data, request_id: retry.current.id }, context.csrf_token);
      retry.current = null;
      form.reset();
      setNotice("Change saved and audited."); changed();
    } catch (error) { setNotice(message(error)); }
    finally { setBusy(false); }
  }
  return <details className="admin-action"><summary>{title}</summary><form aria-label={title} onSubmit={submit}>
    {fields.map((field) => <label key={field.name}>{field.label}{field.options ? <select aria-label={field.label} name={field.name} required={!field.optional} defaultValue={field.initial || ""}>
      <option value="">{field.optional ? "Whole offering / no section" : "Select…"}</option>{field.options.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
    </select> : <input aria-label={field.label} name={field.name} type={field.type || "text"} min={field.type === "number" ? 1 : undefined} required={!field.optional && field.type !== "checkbox"} defaultValue={field.initial} />}</label>)}
    <label>Reason<input name="reason" required maxLength={2000} /></label><label className="confirm"><input type="checkbox" required /> I confirm this change in the selected offering or local directory.</label>
    <button className="button" disabled={busy} type="submit">{busy ? "Saving…" : "Confirm change"}</button><p role="status">{notice}</p>
  </form></details>;
}

export function Administration() {
  const [context, setContext] = useState<Context | null>(null);
  const [offerings, setOfferings] = useState<Offering[]>([]);
  const [selected, setSelected] = useState("");
  const [epoch, refresh] = useState(0);
  const [error, setError] = useState("");
  const [sections, setSections] = useState<SectionRow[]>([]);
  const [roster, setRoster] = useState<Learner[] | null>(null);
  const [staff, setStaff] = useState<Grant[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [audit, setAudit] = useState<Audit[]>([]);
  const [sets, setSets] = useState<Population[]>([]);
  const [cohorts, setCohorts] = useState<Population[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadedFor, setLoadedFor] = useState("");
  const offering = offerings.find((o) => o.id === selected);
  const admin = Boolean(offering?.access.course_administration);
  const base = `offerings/${selected}/`;
  const changed = () => refresh((v) => v+1);

  useEffect(() => {
    const controller = new AbortController();
    (async () => {
      try {
        const c = await apiGet<Context>("context/", controller.signal);
        const rows = await apiRows<Offering>("offerings/", controller.signal);
        setContext(c); setOfferings(rows);
        const requested = new URLSearchParams(location.search).get("offering");
        if (requested && !rows.some((row) => row.id === requested)) setError("This offering is unavailable or outside your assigned scope.");
        setSelected((current) => current || requested || rows[0]?.id || "");
        if (c.membership.role === "service_admin") setCohorts(await apiRows<Population>("cohorts/", controller.signal));
      } catch (e) { if (!controller.signal.aborted) setError(message(e)); }
      finally { if (!controller.signal.aborted) setLoading(false); }
    })();
    return () => controller.abort();
  }, [epoch]);

  useEffect(() => {
    if (!offering) return;
    const controller = new AbortController();
    setError(""); setLoading(true); setLoadedFor(""); setRoster(null); setGroups([]); setStaff([]); setAudit([]); setSets([]);
    (async () => {
      try {
        const [s,t,g] = await Promise.all([apiRows<SectionRow>(base+"sections/", controller.signal), apiRows<Grant>(base+"staff/", controller.signal), apiRows<Group>(base+"groups/", controller.signal)]);
        setSections(s); setStaff(t); setGroups(g);
        try { setRoster(await apiRows<Learner>(base+"roster/", controller.signal)); }
        catch (e) { if (!(e instanceof ApiError && e.status === 403)) throw e; }
        if (admin) {
          setAudit(await apiRows<Audit>(base+"audit/", controller.signal));
          setSets(await apiRows<Population>(base+"learner-sets/", controller.signal));
        }
        setLoadedFor(selected);
      } catch (e) { if (!controller.signal.aborted) setError(message(e)); }
      finally { if (!controller.signal.aborted) setLoading(false); }
    })();
    return () => controller.abort();
  }, [selected, admin, epoch, offerings]);

  const sectionOptions = sections.map((s) => ({ value:s.id, label:s.code }));
  const central: Field = { name:"principal_id", label:"Known central principal ID", type:"number" };
  const section: Field = { name:"section_id", label:"Section scope", options:sectionOptions, optional:true };
  const until: Field = { name:"valid_until", label:"Grant ends (local time, optional)", type:"datetime-local", optional:true };
  const common = context ? { context, changed } : null;
  return <>
    <section className="intro"><p className="eyebrow">ACADEMIC ADMINISTRATION</p><h1>Teaching teams & rosters</h1><p className="lede">Manage your authorized offering, or read your current teaching and mentor assignments.</p></section>
    {error && <p role="alert" className="state">{error}</p>}
    {!context && loading && <p role="status">Verifying your Holon access…</p>}
    {context && <>
      <label className="offering-selector">Authorized offering<select aria-label="Authorized offering" value={selected} onChange={(e) => { setSelected(e.target.value); history.replaceState(null,"",`/${serviceSlug}/administration?offering=${encodeURIComponent(e.target.value)}`); }}>
        {!offerings.length && <option value="">No courses assigned</option>}{offerings.map((o) => <option key={o.id} value={o.id}>{o.course.code} · {o.term} {o.academic_year}</option>)}
      </select></label>
      {!offerings.length && <section className="state"><h2>No courses assigned yet</h2><p>Your service role does not create course authority.</p></section>}
      {offering && !error && <>
        {loading && <p role="status">Loading current scope…</p>}
        {loadedFor === selected && <div className="admin-columns">
          <section className="admin-panel"><h2>Sections & offering</h2><p>{offering.course.code} · {offering.timezone}</p><ul>{sections.map((s) => <li key={s.id}>{s.code} — {s.title}{admin && common && <ActionForm {...common} title={`Edit section ${s.code}`} path={base+`sections/${s.id}/metadata/`} method="PATCH" extra={{expected_revision:s.revision}} fields={[{name:"title",label:"Section title",initial:s.title}]} />}</li>)}</ul>
            {admin && common && <><ActionForm {...common} title="Create section" path={base+"sections/"} fields={[{name:"code",label:"Section code"},{name:"title",label:"Section title"}]} />
            <ActionForm {...common} title="Edit offering" path={base+"metadata/"} method="PATCH" extra={{expected_revision:offering.revision}} fields={[{name:"term",label:"Term",initial:offering.term},{name:"timezone",label:"IANA timezone",initial:offering.timezone}]} /></>}
          </section>
          <section className="admin-panel"><h2>Current roster {roster ? `(${roster.length})` : ""}</h2>
            {roster === null ? <p>Roster access requires an explicit teaching or course administration grant. Mentors use their assigned groups below.</p> : !roster.length ? <p>No learners in your current roster scope.</p> : <ul>{roster.map((r) => <li key={r.id}><strong>{r.principal.name}</strong> · {r.status} · {sections.find((s) => s.id === r.section_id)?.code || "No section"}
              {admin && common && <ActionForm {...common} title={`Change enrollment for ${r.principal.name}`} path={base+`enrollments/${r.id}/`} extra={{expected_revision:r.revision}} fields={[{...section,initial:r.section_id || ""},{name:"status",label:"Enrollment status",initial:r.status,options:["active","suspended","withdrawn","completed"].map((value) => ({value,label:value}))}]} />}</li>)}</ul>}
            {admin && common && <ActionForm {...common} title="Enroll known principal" path={base+"roster/"} fields={[central,section]} />}
          </section>
          <section className="admin-panel"><h2>Teaching grants</h2><ul>{staff.map((s) => <li key={s.id}>Principal {s.principal_id} · {s.role} · {s.section_id ? sections.find((r) => r.id===s.section_id)?.code || "Scoped section" : "Whole offering"} · {s.revoked_at ? "revoked" : s.valid_until ? "bounded interval" : "current"}
            {admin && !s.revoked_at && common && <ActionForm {...common} title={`Revoke teaching grant ${s.principal_id}`} path={base+`staff/${s.id}/revoke/`} extra={{expected_revision:s.revision}} />}</li>)}</ul>
            {admin && common && <ActionForm {...common} title="Assign teaching grant" path={base+"staff/"} fields={[central,section,{name:"role",label:"Teaching role",options:["instructor","grader","teaching_assistant"].map((value) => ({value,label:value}))},until]} />}
          </section>
          <section className="admin-panel"><h2>Study groups</h2>{!groups.length && <p>No current groups in your scope.</p>}{groups.map((g) => <GroupPanel key={`${g.id}:${epoch}`} group={g} base={base} context={context} admin={admin} roster={roster || []} changed={changed} />)}
            {admin && common && <ActionForm {...common} title="Create study group" path={base+"groups/"} fields={[{name:"code",label:"Group code"},{name:"title",label:"Group title"},section]} />}
          </section>
          {admin && common && <section className="admin-panel"><h2>Learner sets</h2><ActionForm {...common} title="Create learner set" path={base+"learner-sets/"} fields={[{name:"name",label:"Learner set name"}]} />{sets.map((set) => <SetPanel key={`${set.id}:${epoch}`} set={set} base={base} context={context} roster={roster || []} changed={changed} />)}</section>}
          {admin && <section className="admin-panel"><h2>Audit history ({audit.length})</h2><ul>{audit.map((a) => <li key={a.id}><strong>{a.action}</strong> · {a.target_type}<p>{a.reason}</p><small>{new Date(a.created_at).toLocaleString()}</small></li>)}</ul></section>}
        </div>}
      </>}
      {context.membership.role === "service_admin" && common && <section className="admin-panel"><h2>Local cohorts</h2><p>Directory membership does not enroll anyone or grant service access.</p><ActionForm {...common} title="Create local cohort" path="cohorts/" fields={[{name:"name",label:"Cohort name"}]} />{cohorts.map((cohort) => <CohortPanel key={`${cohort.id}:${epoch}`} cohort={cohort} context={context} changed={changed} />)}</section>}
    </>}
  </>;
}

function GroupPanel({ group, base, context, admin, roster, changed }: {group:Group; base:string; context:Context; admin:boolean; roster:Learner[]; changed:()=>void}) {
  const [members,setMembers] = useState<Member[]>([]);
  const [mentors,setMentors] = useState<Grant[]>([]);
  const [error,setError] = useState("");
  const prefix = `${base}groups/${group.id}/`;
  useEffect(() => { const c=new AbortController(); Promise.all([apiRows<Member>(prefix+"members/",c.signal),apiRows<Grant>(prefix+"mentors/",c.signal)]).then(([m,t])=>{setMembers(m);setMentors(t);}).catch((e)=>{if(!c.signal.aborted)setError(message(e));}); return()=>c.abort(); },[prefix]);
  const eligible = roster.filter((r)=>r.status==="active" && (!group.section_id || r.section_id===group.section_id));
  return <div className="group-panel"><h3>{group.code} — {group.title}</h3>{error && <p role="alert">{error}</p>}<p>Current eligible members: {members.length}</p><ul>{members.map((m)=><li key={m.id}>{m.principal.name}{admin && <ActionForm title={`Remove ${m.principal.name} from ${group.code}`} path={prefix+`members/${m.id}/revoke/`} context={context} changed={changed} extra={{expected_revision:m.revision}} />}</li>)}</ul>
    <ul>{mentors.map((m)=><li key={m.id}>Mentor {m.principal_id} · {m.revoked_at ? "revoked" : "assigned"} · Review flag {m.can_review ? "enabled" : "disabled"}{admin && !m.revoked_at && <ActionForm title={`Revoke mentor ${m.principal_id}`} path={prefix+`mentors/${m.id}/revoke/`} context={context} changed={changed} extra={{expected_revision:m.revision}} />}</li>)}</ul>
    {admin && <><ActionForm title={`Add member to ${group.code}`} path={prefix+"members/"} context={context} changed={changed} fields={[{name:"enrollment_id",label:"Eligible enrollment",options:eligible.map((r)=>({value:r.id,label:r.principal.name}))}]} />
      <ActionForm title={`Assign mentor to ${group.code}`} path={prefix+"mentors/"} context={context} changed={changed} fields={[{name:"principal_id",label:"Known educator central ID",type:"number"},{name:"can_review",label:"Permit future review operations",type:"checkbox",optional:true}]} /></>}
  </div>;
}

function SetPanel({set,base,context,roster,changed}:{set:Population;base:string;context:Context;roster:Learner[];changed:()=>void}) {
  const [members,put]=useState<Row[]>([]);
  const [error,setError]=useState("");
  const path=base+`learner-sets/${set.id}/members/`;
  useEffect(()=>{const c=new AbortController();apiRows<Row>(path,c.signal).then(put).catch((e)=>{if(!c.signal.aborted)setError(message(e));});return()=>c.abort();},[path]);
  return <div><h3>{set.name} ({members.length})</h3>{error && <p role="alert">{error}</p>}<ActionForm title={`Select learner for ${set.name}`} path={path} context={context} changed={changed} fields={[{name:"enrollment_id",label:"Active enrollment",options:roster.filter((r)=>r.status==="active").map((r)=>({value:r.id,label:r.principal.name}))}]} /></div>;
}

function CohortPanel({cohort,context,changed}:{cohort:Population;context:Context;changed:()=>void}) {
  const [members,put]=useState<(Row & {principal_id:string;valid_until:string|null})[]>([]);
  const path=`cohorts/${cohort.id}/members/`;
  const [error,setError]=useState("");
  useEffect(()=>{const c=new AbortController();apiRows<Row & {principal_id:string;valid_until:string|null}>(path,c.signal).then(put).catch((e)=>{if(!c.signal.aborted)setError(message(e));});return()=>c.abort();},[path]);
  return <div><h3>{cohort.name}</h3>{error && <p role="alert">{error}</p>}<ul>{members.map((m)=><li key={m.id}>Principal {m.principal_id} · {m.valid_until ? "closed" : "current"}{!m.valid_until && <ActionForm title={`Close cohort membership ${m.principal_id}`} path={path+`${m.id}/close/`} context={context} changed={changed} extra={{expected_revision:m.revision}} />}</li>)}</ul><ActionForm title={`Add known principal to ${cohort.name}`} path={path} context={context} changed={changed} fields={[{name:"principal_id",label:"Known central principal ID",type:"number"}]} /></div>;
}
