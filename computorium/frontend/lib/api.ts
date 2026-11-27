export const serviceSlug = process.env.NEXT_PUBLIC_SERVICE_SLUG || "computorium";
export const productName = process.env.NEXT_PUBLIC_PRODUCT_NAME || "Computorium";
export const loginUrl = `${process.env.NEXT_PUBLIC_PORTAL_ORIGIN || ""}/login`;
const base = `${process.env.NEXT_PUBLIC_API_ORIGIN || ""}/${serviceSlug}-api/api/v1`;

export type Context = { principal: { id: number; name: string }; membership: { role: "participant" | "educator" | "service_admin" }; service: string; csrf_token: string };
export type Section = { id: string; code: string; title: string; status: string };
export type Offering = { id: string; revision: number; course: { id: string; code: string; title: string }; academic_year: number; term: string; status: string; timezone: string; sections: Section[]; visible_section_count: number; access: { enrolled: boolean; teaching: boolean; course_administration: boolean } };
export type OfferingPage = { count: number; next: string | null; previous: string | null; results: Offering[] };

export class ApiError extends Error {
  constructor(public status: number, detail?: string, public code?: string) { super(detail || "The academic service request could not be completed."); }
}

export async function apiGet<T>(path: string, signal: AbortSignal): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${base}/${path}`, { credentials: "include", cache: "no-store", headers: { Accept: "application/json" }, signal });
  } catch (error) {
    if (signal.aborted) throw error;
    throw new ApiError(503);
  }
  if (!response.ok) throw new ApiError(response.status);
  try { return await response.json() as T; } catch { throw new ApiError(503); }
}

export async function apiWrite<T>(path: string, method: "POST" | "PATCH", data: Record<string, unknown>, csrfToken: string): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${base}/${path}`, { method, credentials: "include", cache: "no-store",
      headers: { Accept: "application/json", "Content-Type": "application/json", "X-CSRFToken": csrfToken }, body: JSON.stringify(data) });
  } catch { throw new ApiError(503); }
  if (!response.ok) {
    let detail: string | undefined, code: string | undefined;
    try { const body=await response.json(); if(typeof body?.error?.message==="string" && body.error.message.length<=500) detail=body.error.message; if(typeof body?.error?.code==="string") code=body.error.code; } catch {}
    throw new ApiError(response.status,detail,code);
  }
  try { return await response.json() as T; } catch { throw new ApiError(503); }
}

export type Rows<T> = { count: number; next: string | null; previous: string | null; results: T[] };
export async function apiRows<T>(path: string, signal: AbortSignal): Promise<T[]> {
  const result: T[] = [];
  for (let page = 1; ; page++) {
    const rows = await apiGet<Rows<T>>(`${path}${path.includes("?") ? "&" : "?"}page_size=100&page=${page}`, signal);
    result.push(...rows.results);
    if (!rows.next) return result;
  }
}

export function apiUrl(path: string) { return `${base}/${path}`; }

export async function apiText(path: string, signal: AbortSignal): Promise<string> {
  let response: Response;
  try {
    response = await fetch(apiUrl(path), {credentials:"include", cache:"no-store", signal});
  } catch (e) {
    if (signal.aborted) throw e;
    throw new ApiError(503);
  }
  if (!response.ok) throw new ApiError(response.status);
  return response.text();
}

export function apiUpload<T>(
  path: string, body: Blob, name: string, media: string, csrf: string, progress: (percent:number)=>void,
): Promise<T> {
  return new Promise((resolve,reject)=>{
    const request = new XMLHttpRequest();
    request.open("POST",apiUrl(path));
    request.withCredentials = true;
    request.timeout = 60_000;
    request.setRequestHeader("Content-Type","application/octet-stream");
    request.setRequestHeader("X-CSRFToken",csrf);
    request.setRequestHeader("X-Artifact-Name",encodeURIComponent(name));
    if (media) request.setRequestHeader("X-Artifact-Media-Type",media);
    request.upload.onprogress = event => {if (event.lengthComputable) progress(Math.round(event.loaded/event.total*100));};
    request.onerror = request.ontimeout = request.onabort = () => reject(new ApiError(503));
    request.onload = () => {
      let result;
      try {result=JSON.parse(request.responseText);} catch {}
      if (request.status >= 200 && request.status < 300 && result) resolve(result as T);
      else reject(new ApiError(request.status || 503, result?.error?.message, result?.error?.code));
    };
    request.send(body);
  });
}
