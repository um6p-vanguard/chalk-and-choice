"use client";
import Markdown from "react-markdown";
import remarkMath from "remark-math";
import rehypeKatex from "rehype-katex";
import "katex/dist/katex.min.css";

export function ContentPreview({text}:{text:string}) {
  return <div className="content-preview"><Markdown skipHtml remarkPlugins={[remarkMath]} rehypePlugins={[[rehypeKatex,{trust:false,strict:"error",maxExpand:1000,maxSize:10}]]}
    disallowedElements={["img","iframe","script","style"]} components={{a:({href,children})=><a href={href} rel="noreferrer noopener" target="_blank">{children}</a>}}>{text}</Markdown></div>;
}
