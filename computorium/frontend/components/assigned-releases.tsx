"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { apiGet, type Rows } from "../lib/api";
import { ContentPreview } from "./content-preview";
import { deliveryError, displayTime, type Offering } from "./delivery";

type Assignment = {
  id:string; title:string; instructions:string; offering:Offering; assigned_section:string|null;
  window:string; opens_at:string; closes_at:string; duration_seconds:number|null; attempt_limit:number; available_to_take:boolean;
};
type MentorRelease = Pick<Assignment,"id"|"title"|"offering"|"window">;

export function AssignedReleases() {
  const [rows,setRows]=useState<Rows<Assignment>>();
  const [mentored,setMentored]=useState<Rows<MentorRelease>>();
  const [selected,setSelected]=useState<string|null>(null);
  const [detail,setDetail]=useState<Assignment>();
  const [page,setPage]=useState(1);
  const [mentorPage,setMentorPage]=useState(1);
  const [error,setError]=useState("");
  useEffect(()=>setSelected(new URLSearchParams(location.search).get("release")||""),[]);
  useEffect(()=>{
    if(selected===null)return;
    setDetail(undefined);setRows(undefined);setMentored(undefined);setError("");
    const c=new AbortController();
    const data=selected ? apiGet<Assignment>(`assigned-releases/${encodeURIComponent(selected)}/`,c.signal).then(setDetail)
      : Promise.all([apiGet<Rows<Assignment>>(`assigned-releases/?page=${page}`,c.signal),apiGet<Rows<MentorRelease>>(`mentor-releases/?page=${mentorPage}`,c.signal)])
        .then(([assigned,mentor])=>{setRows(assigned);setMentored(mentor);});
    data.catch(e=>{if(!c.signal.aborted)setError(deliveryError(e));});
    return ()=>c.abort();
  },[selected,page,mentorPage]);
  function open(id:string) {
    setSelected(id);history.replaceState(null,"",id ? "?"+new URLSearchParams({release:id}) : location.pathname);
  }
  return <>
    <section className="intro"><h1>My assessment releases</h1></section>
    {error && <p role="alert">{error}</p>}
    {!rows && !detail && !error && <p role="status">Checking assigned releases…</p>}
    {!!selected && <button onClick={()=>open("")}>Back to releases</button>}
    {!selected && rows?.results.length===0 && <p>No assigned releases are visible yet.</p>}
    {!selected && rows?.results.map(row=><article className="admin-panel" key={row.id}><h2>{row.title}</h2>
      <p>{row.offering.code} · {row.offering.term} {row.offering.year} · {row.window}</p>
      {!row.available_to_take && <p>Not yet available to take.</p>}
      <button className="button" onClick={()=>open(row.id)}>View {row.offering.code} release</button>
    </article>)}
    {!selected && rows?.previous && <button onClick={()=>setPage(page-1)}>Previous releases</button>}
    {!selected && rows?.next && <button onClick={()=>setPage(page+1)}>Next releases</button>}
    {!selected && !!mentored?.results.length && <section className="admin-panel"><h2>Releases for your mentor groups</h2>
      <ul>{mentored.results.map(row=><li key={row.id}>{row.offering.code} · {row.title} · {row.window}</li>)}</ul>
      {mentored.previous && <button onClick={()=>setMentorPage(mentorPage-1)}>Previous mentor releases</button>}
      {mentored.next && <button onClick={()=>setMentorPage(mentorPage+1)}>Next mentor releases</button>}
    </section>}
    {selected && detail?.id === selected && <article className="admin-panel"><h2>{detail.title}</h2>
      <p>{detail.offering.code} · {detail.offering.term} {detail.offering.year}{detail.assigned_section ? ` · assigned section ${detail.assigned_section}` : ""} · {detail.window}</p>
      <p>Opens {displayTime(detail.opens_at,detail.offering.timezone)} · closes {displayTime(detail.closes_at,detail.offering.timezone)} ({detail.offering.timezone})</p>
      {!detail.available_to_take && <p>Not yet available to take.</p>}
      <Link href={`/releases/${detail.id}`} className="button">Open assessment workspace</Link>
      <ContentPreview text={detail.instructions}/>
    </article>}
  </>;
}
