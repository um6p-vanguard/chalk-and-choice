"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { ApiError, apiGet, Context, loginUrl, Offering, OfferingPage } from "../lib/api";

type View = { kind: "loading" } | { kind: "error"; status: number } | { kind: "ready"; context: Context; offerings: Offering[]; count: number; hasNext: boolean };

function AccessState({ status }: { status: number }) {
  const message = status === 401
    ? ["Sign in through Holon", "Your central session is missing or has expired."]
    : status === 403
    ? ["Service access is required", "You are signed in, but your account has no active access to Computorium. Contact your service administrator."]
    : status === 404
    ? ["Offering unavailable", "This offering is unavailable or outside your assigned scope."]
    : ["Temporarily unavailable", "We could not verify your access. Your course information will appear when the service is available again."];
  return <section className="state" aria-live="polite"><span className="state-mark">{status === 503 ? "…" : "↗"}</span><h2>{message[0]}</h2><p>{message[1]}</p>{status === 401 ? <a className="button" href={loginUrl}>Go to Holon login</a> : <button className="button" onClick={() => location.reload()}>Try again</button>}</section>;
}

export function Foundation({ offeringId }: { offeringId?: string }) {
  const [view, setView] = useState<View>({ kind: "loading" });
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [pageNumber, setPageNumber] = useState(1);
  useEffect(() => {
    const controller = new AbortController();
    setView({ kind: "loading" });
    (async () => {
      try {
        const context = await apiGet<Context>("context/", controller.signal);
        if (offeringId) {
          const offering = await apiGet<Offering>(`offerings/${encodeURIComponent(offeringId)}/`, controller.signal);
          setView({ kind: "ready", context, offerings: [offering], count: 1, hasNext: false });
        } else {
          const page = await apiGet<OfferingPage>(`offerings/?q=${encodeURIComponent(query)}&page=${pageNumber}`, controller.signal);
          setView({ kind: "ready", context, offerings: page.results, count: page.count, hasNext: Boolean(page.next) });
        }
      } catch (error) {
        if (controller.signal.aborted) return;
        const status = error instanceof ApiError ? error.status : 503;
        setView({ kind: "error", status });
        if (status === 401) window.location.assign(loginUrl);
      }
    })();
    return () => controller.abort();
  }, [offeringId, query, pageNumber]);

  return <>
    <section className="intro"><p className="eyebrow">YOUR ACADEMIC SPACE</p><h1>{offeringId ? "Offering details" : "Courses & offerings"}</h1><p className="lede">Your teaching and learning, organized by course, term and section.</p></section>
    {offeringId && <Link className="back" href="/">← All assigned offerings</Link>}
    {view.kind === "loading" && <section className="state" aria-live="polite"><p>Verifying your Holon access…</p></section>}
    {view.kind === "error" && <AccessState status={view.status} />}
    {view.kind === "ready" && <>
      <div className="context-row"><div><span className="welcome">Welcome, {view.context.principal.name}</span><span className="role">{view.context.membership.role.replaceAll("_", " ")}</span></div><span className="count">{view.count} assigned {view.count === 1 ? "offering" : "offerings"}</span></div>
      {!offeringId && <form className="search" onSubmit={(event) => { event.preventDefault(); setPageNumber(1); setQuery(search.trim()); }}><label htmlFor="course-search">Find a course</label><div><input id="course-search" type="search" maxLength={128} placeholder="Course code or title" value={search} onChange={(event) => setSearch(event.target.value)} /><button type="submit" className="button">Search</button></div></form>}
      {!view.offerings.length && <section className="state"><span className="state-mark">∅</span><h2>{query ? "No matching offerings" : "No courses assigned yet"}</h2><p>{query ? "Try another course code or title." : "Your service access is active. A course administrator can enroll you or assign your teaching scope."}</p></section>}
      <div className="offering-grid">{view.offerings.map((offering) => <article className="offering" key={offering.id}>
        <div className="card-top"><span className="course-code">{offering.course.code}</span><span className="status">{offering.status}</span></div>
        <h2>{offering.course.title}</h2><p className="term">{offering.term} {offering.academic_year}</p>
        <div className="access-tags">{offering.access.enrolled && <span>Learning</span>}{offering.access.teaching && <span>Teaching</span>}{offering.access.course_administration && <span>Course administration</span>}</div>
        <dl><div><dt>Your sections</dt><dd>{offering.sections.map((section) => section.code).join(", ") || "No section assigned"}</dd></div><div><dt>Offering timezone</dt><dd>{offering.timezone}</dd></div></dl>
        {!offeringId && <Link href={`/offerings/${offering.id}`} className="offering-link">View offering <span aria-hidden="true">↗</span></Link>}
      </article>)}</div>
      {!offeringId && (pageNumber > 1 || view.hasNext) && <nav className="pagination" aria-label="Offering pages"><button className="button" disabled={pageNumber === 1} onClick={() => setPageNumber(pageNumber - 1)}>Previous page</button><span>Page {pageNumber}</span><button className="button" disabled={!view.hasNext} onClick={() => setPageNumber(pageNumber + 1)}>Next page</button></nav>}
    </>}
  </>;
}
