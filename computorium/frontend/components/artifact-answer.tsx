"use client";

import { useEffect, useRef, useState } from "react";
import { apiText, apiUpload, apiUrl } from "../lib/api";
import { deliveryError } from "./delivery";

export type ArtifactInfo = {
  id:string; state:string; purpose:string; display_name?:string; byte_size?:number; media_type?:string;
  sha256?:string; source_artifact_id?:string; source_sha256?:string;
};
export type ArtifactSlots = {source_artifact?:ArtifactInfo; artifact?:ArtifactInfo};
export type ArtifactProfile = {
  language?:string; source_suffix?:string; source_max_bytes?:number; max_bytes?:number; allowed_types?:string[];
};
type Upload = {purpose:string; content:Blob; identity:File|string; name:string; mime:string; source?:string};

function downloadPath(root:string, item:ArtifactInfo) {
  return root+item.id+"/download/";
}

export function ArtifactLinks({root, slots, preview=true}: {root:string; slots?:ArtifactSlots; preview?:boolean}) {
  if (!slots || (!slots.source_artifact && !slots.artifact)) return <p>Unanswered</p>;
  return <div className="attempt-artifacts">
    {Object.values(slots).filter((item):item is ArtifactInfo=>Boolean(item)).map(item=><div key={item.id}>
      <a href={apiUrl(downloadPath(root,item))}>Download {item.display_name || "artifact"}</a>
      <span> · {item.byte_size} bytes · {item.state}</span>
      {item.media_type==="image/png" && preview && (
        /* An authenticated same-origin image must bypass the Next image optimizer and its cache. */
        // eslint-disable-next-line @next/next/no-img-element
        <img src={apiUrl(downloadPath(root,item)+"?preview=1")} alt="Validated PNG preview"/>
      )}
    </div>)}
  </div>;
}

export function ArtifactAnswer({
  root, partId, kind, profile, saved, csrf, busy, changed, save,
}: {
  root:string;partId:string;kind:string;profile:ArtifactProfile;saved?:ArtifactSlots;csrf:string;busy:boolean;
  changed:(value:boolean)=>void;save:(body:Record<string,unknown>)=>Promise<void>;
}) {
  const [source,setSource] = useState(saved?.source_artifact);
  const [file,setFile] = useState(saved?.artifact);
  const [input,setInput] = useState<File>();
  const [text,setText] = useState("");
  const [savedText,setSavedText] = useState("");
  const [loaded,setLoaded] = useState(!saved?.source_artifact);
  const [error,setError] = useState("");
  const [notice,setNotice] = useState("");
  const [progress,setProgress] = useState<number>();
  const uploadLock = useRef(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const retry = useRef<{upload:Upload;id:string}>(null);

  useEffect(()=>{
    if (!saved?.source_artifact) return;
    const c=new AbortController();
    apiText(downloadPath(root,saved.source_artifact),c.signal).then(value=>{
      setText(value);setSavedText(value);setLoaded(true);
    }).catch(e=>{if(!c.signal.aborted){setError(deliveryError(e));setLoaded(true);}});
    return ()=>c.abort();
  },[root,saved?.source_artifact]);
  const plot = kind==="plot_artifact";
  const sourceKind = kind.startsWith("code_") || plot;
  const stale = plot && !!file && (file.source_artifact_id!==source?.id || text!==savedText);
  const disabled = busy || progress!==undefined || !csrf;
  const canSave = !stale && (sourceKind ? !!source && text===savedText : !!file) && (!plot || !!file);
  const unsaved = text!==savedText || source?.id!==saved?.source_artifact?.id || file?.id!==saved?.artifact?.id || !!input;

  async function stage(next:Upload) {
    if (uploadLock.current) return;
    const previous=retry.current?.upload;
    if (!previous || previous.identity!==next.identity || previous.purpose!==next.purpose || previous.source!==next.source) {
      retry.current={upload:next,id:crypto.randomUUID()};
    }
    uploadLock.current=true;
    const params=new URLSearchParams({task_part_id:partId,purpose:next.purpose,request_id:retry.current!.id});
    if (next.source) params.set("source_artifact_id",next.source);
    setProgress(0);setError("");setNotice("");
    try {
      const data=await apiUpload<ArtifactInfo>(root+"?"+params,next.content,next.name,next.mime,csrf,setProgress);
      retry.current=null;
      if(data.state!=="ready"){setError(`Artifact status: ${data.state}. It cannot be saved.`);return;}
      if(next.purpose==="source"){setSource(data);setSavedText(text);}
      else {setFile(data);setInput(undefined);if(inputRef.current)inputRef.current.value="";}
      changed(true);
      setNotice(`${data.display_name} uploaded. Save the response to bind it to the draft.`);
    } catch(e){setError(deliveryError(e));}
    finally {setProgress(undefined);uploadLock.current=false;}
  }

  function discard() {
    setSource(saved?.source_artifact);setFile(saved?.artifact);setInput(undefined);setError("");setNotice("");
    if(inputRef.current)inputRef.current.value="";
    const original=saved?.source_artifact;
    if(original) {
      setLoaded(false);
      apiText(downloadPath(root,original),new AbortController().signal)
        .then(value=>{setText(value);setSavedText(value);setLoaded(true);changed(false);})
        .catch(e=>{setError(deliveryError(e));setLoaded(true);});
    } else {setText("");setSavedText("");changed(false);}
  }

  return <fieldset disabled={disabled}><legend>Private artifact response</legend>
    {error && <p role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {progress!==undefined && <label>Upload progress<progress value={progress} max={100}>{progress}%</progress></label>}
    {sourceKind && <>
      <label>Source code<textarea spellCheck={false} disabled={!loaded} value={text} onChange={event=>{
        const next=event.target.value;setText(next);
        changed(next!==savedText || source?.id!==saved?.source_artifact?.id || file?.id!==saved?.artifact?.id || !!input);
      }}/></label>
      <p>{profile.language || "Source snapshot"} · UTF-8 · up to {profile.source_max_bytes} bytes</p>
      <button type="button" disabled={!loaded||!text.length} onClick={()=>stage({
        purpose:"source",content:new Blob([text]),identity:text,name:`source${profile.source_suffix}`,mime:"text/plain",
      })}>Upload source</button>
    </>}
    {stale && <p role="alert">This PNG belongs to an earlier source snapshot. Upload a matching PNG before saving.</p>}
    {(!sourceKind || plot) && <>
      <label>{plot?"PNG file":"Response file"}<input ref={inputRef} type="file" accept={profile.allowed_types?.join(",")}
        onChange={e=>{setInput(e.target.files?.[0]);changed(true);}}/></label>
      <p>Accepted types {profile.allowed_types?.join(", ")} · up to {profile.max_bytes} bytes</p>
      <button type="button" disabled={!input||(plot&&(!source||text!==savedText))} onClick={()=>{
        if(input)void stage({purpose:plot?"plot":"file_response",content:input,identity:input,name:input.name,mime:input.type,source:plot?source?.id:undefined});
      }}>{plot?"Upload PNG":"Upload file"}</button>
    </>}
    {(source || file) && <ArtifactLinks root={root} slots={{source_artifact:source,artifact:file}} preview={!stale}/>}
    <p>{unsaved ? "Unsaved artifact changes" : saved ? "Saved artifact response" : "No saved response"}</p>
    <button type="button" className="button" disabled={!canSave} onClick={()=>save({value:{
      ...(source?{source_artifact_id:source.id}:{}),...(file?{artifact_id:file.id}:{}),
    }})}>Save artifact response</button>
    {saved && <button type="button" onClick={()=>save({clear:true})}>Clear saved response</button>}
    {unsaved && <button type="button" onClick={discard}>Discard unsaved artifact changes</button>}
  </fieldset>;
}
