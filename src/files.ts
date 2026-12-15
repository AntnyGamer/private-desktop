import { lstat, open, opendir, realpath, mkdir, rename, unlink, link, type FileHandle } from "node:fs/promises";
import { dirname, join, relative, extname, basename, posix } from "node:path";
import { randomUUID, createHash } from "node:crypto";
import { replaceExact } from "../vendor/desktop-commander/replace.ts";
import { file, guard, root, policy, reject, env, Refusal, workspacePath, ordinaryHiddenDirectory } from "./local.ts";
import {spawn} from "node:child_process";
import {regexMatches,verifyRipgrep} from "./regex.ts";

const maxEdit = policy.editMiB * 1024 * 1024;
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");
async function checked(p: string) {
  const s = await lstat(p, { bigint: true });
  if(s.isDirectory() && basename(p).startsWith(".")&&!ordinaryHiddenDirectory(basename(p)))reject("Hidden directories are protected.");
  if (s.isSymbolicLink() || (!s.isDirectory() && (!s.isFile() || s.nlink !== 1n)) ||
      (await realpath(p)).toLowerCase() !== p.toLowerCase()) reject("Linked or special path refused.");
  return s;
}
async function bytes(p: string, offset: number, size: number, whole = false) {
  const s = await checked(p);
  if (!s.isFile() || (whole && s.size > BigInt(size))) reject("Expected a regular file within the editing limit.");
  const h = await open(p,"r");
  try {
    const now = await h.stat({ bigint: true });
    if (s.ino !== now.ino || s.dev !== now.dev || now.nlink !== 1n || !now.isFile() || s.size!==now.size || s.mtimeNs!==now.mtimeNs || s.ctimeNs!==now.ctimeNs || (whole && now.size>BigInt(size))) reject("File changed or linked.");
    const n = Number(now.size);
    const start = offset < 0 ? Math.max(0,n + offset) : Math.min(offset,n);
    const b = Buffer.alloc(Math.min(size,n - start));
    let bytesRead=0;
    while(bytesRead<b.length) {
      const part=await h.read(b,bytesRead,b.length-bytesRead,start+bytesRead);
      if(!part.bytesRead)break;
      bytesRead+=part.bytesRead;
    }
    const after=await h.stat({bigint:true});
    if(after.size!==now.size || after.mtimeNs!==now.mtimeNs || after.ctimeNs!==now.ctimeNs ||
        after.nlink!==1n || bytesRead!==b.length || (whole && (bytesRead!==n || n>size)))
      reject("File changed during read.");
    return { b: b.subarray(0,bytesRead), start, n, stamp: [now.dev,now.ino,now.size,now.mtimeNs,now.ctimeNs].join("-") };
  } finally { await h.close(); }
}
function decode(b: Buffer) {
  if (b.includes(0)) reject("Binary file. Only UTF-8 text is supported.");
  try{return new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(b);}catch{reject("Invalid UTF-8 text. Use a supported encoding or the binary tools.");}
}
export async function readText(path: string, offset: number, length: number, known?: string) {
  const p = file(path);
  return guard([dirname(p)], async () => {
    const { b, start, n, stamp } = await bytes(p, offset, length);
    if (known === stamp) return {path, unchanged:true, stamp};
    let a = 0, end = b.length;
    if (start > 0) while (a < end && (b[a]! & 192) === 128) a++;
    if (start + end < n && end) {
      let i = end - 1;
      while (i > a && (b[i]! & 192) === 128) i--;
      const c = b[i]!;
      if (end-i < (c>=240 ? 4 : c>=224 ? 3 : c>=192 ? 2 : 1)) end=i;
    }
    let text=decode(b.subarray(a,end));
    // Control characters can expand sixfold when serialized. Keep byte cursors
    // aligned with the actual returned UTF-8 prefix.
    const budget=Math.min(90000,length*2);
    while(JSON.stringify(text).length>budget && end-a>4){
      end=a+Math.floor((end-a)/2);
      while(end>a && (b[end]! & 192)===128)end--;
      text=decode(b.subarray(a,end));
    }
    return { path, stamp, size:n, next: start+end<n ? start+end : null, text,
      sha256:start===0 && end===n ? sha(b) : undefined };
  });
}
const lineScanLimit=256*1024*1024;
const stampOf=(s:{dev:bigint;ino:bigint;size:bigint;mtimeNs:bigint;ctimeNs:bigint})=>[s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs].join("-");
async function readAt(h:FileHandle,b:Buffer,pos:number,length:number){
  let count=0;
  while(count<length){
    const part=await h.read(b,count,length-count,pos+count);
    if(!part.bytesRead)reject("File changed during read.");
    count+=part.bytesRead;
  }
}
// Large files are scanned with bounded memory. Hashing and line counts are exact;
// negative offsets use a second scan only to locate the requested starting line.
async function largeLineRead(p:string,path:string,offset:number,limit:number,budget:number,signal?:AbortSignal){
  const original=await checked(p);
  if(!original.isFile()||original.size>BigInt(lineScanLimit))reject("Line scanning supports regular files up to 256 MiB; use byte pagination for larger files.");
  const h=await open(p,"r");
  try{
    const now=await h.stat({bigint:true});
    if(stampOf(now)!==stampOf(original)||now.nlink!==1n)reject("File changed or linked.");
    const n=Number(now.size),chunk=Buffer.alloc(65536),hash=createHash("sha256");
    const decoder=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
    let total=0,last=-1,startByte=offset===0?0:undefined as number|undefined;
    for(let pos=0;pos<n;){
      signal?.throwIfAborted();
      const size=Math.min(chunk.length,n-pos);
      await readAt(h,chunk,pos,size);
      const part=chunk.subarray(0,size);
      if(part.includes(0))reject("Binary file. Only UTF-8 text is supported.");
      try{decoder.decode(part,{stream:true});}catch{reject("Invalid UTF-8 text.");}
      hash.update(part);last=part[size-1]!;
      for(let i=part.indexOf(10);i!==-1;i=part.indexOf(10,i+1)){
        total++;
        if(total===offset)startByte=pos+i+1;
      }
      pos+=size;
    }
    try{decoder.decode();}catch{reject("Invalid UTF-8 text.");}
    if(n&&last!==10)total++;
    const start=offset<0?Math.max(0,total+offset):Math.min(offset,total);
    if(start===total)startByte=n;
    if(start===0)startByte=0;
    if(startByte===undefined){
      let line=0;
      for(let pos=0;pos<n&&startByte===undefined;){
        signal?.throwIfAborted();
        const size=Math.min(chunk.length,n-pos);
        await readAt(h,chunk,pos,size);
        const part=chunk.subarray(0,size);
        for(let i=part.indexOf(10);i!==-1;i=part.indexOf(10,i+1)){
          if(++line===start){startByte=pos+i+1;break;}
        }
        pos+=size;
      }
    }
    if(startByte===undefined)reject("File changed during line scan.");
    const selected=Buffer.alloc(Math.min(n-startByte,budget+1));
    await readAt(h,selected,startByte,selected.length);
    let end=start,used=0,pos=0;
    const parts:string[]=[];
    while(end<total&&end-start<limit&&pos<selected.length){
      const nl=selected.indexOf(10,pos);
      if(nl<0&&startByte+selected.length<n)break;
      const after=nl<0?selected.length:nl+1;
      const text=decode(selected.subarray(pos,after));
      const cost=Math.max(JSON.stringify(text).length,after-pos);
      if(used+cost>budget)break;
      used+=cost;parts.push(text);end++;pos=after;
    }
    if(start<total&&end===start)reject("A line exceeds the response budget. Use byte pagination.");
    signal?.throwIfAborted();
    const after=await h.stat({bigint:true});
    if(stampOf(after)!==stampOf(now)||after.nlink!==1n)reject("File changed during line scan.");
    return {path,stamp:stampOf(now),size:n,totalLines:total,startLine:start+1,lineCount:end-start,nextLine:end<total?end:null,text:parts.join(""),sha256:hash.digest("hex")};
  }finally{await h.close();}
}
export async function readLines(path:string,offset:number,limit:number,budget=90000,signal?:AbortSignal){
  const p=file(path);
  return guard([dirname(p)],async()=>{
    signal?.throwIfAborted();
    const stat=await checked(p);
    if(stat.size>BigInt(maxEdit))return largeLineRead(p,path,offset,limit,budget,signal);
    const {b,n,stamp}=await bytes(p,0,maxEdit,true);
    const text=decode(b);
    // Count lines without building an array of every line in a large file.
    let totalLines=0;
    for(let i=0;i<text.length;){const nl=text.indexOf("\n",i);totalLines++;if(nl<0)break;i=nl+1;}
    const start=offset<0?Math.max(0,totalLines+offset):Math.min(offset,totalLines);
    let pos=0;
    for(let i=0;i<start;i++){const nl=text.indexOf("\n",pos);pos=nl<0?text.length:nl+1;}
    const first=pos;
    let end=start,used=0;
    while(end<totalLines && end-start<limit){
      const nl=text.indexOf("\n",pos),after=nl<0?text.length:nl+1;
      // Count escaped content and UTF-8 bytes, not just characters.
      const size=Math.max(JSON.stringify(text.slice(pos,after)).length,Buffer.byteLength(text.slice(pos,after)));
      if(used+size>budget)break;
      used+=size;end++;pos=after;
    }
    if(start<totalLines && end===start)reject("A line exceeds the response budget. Read this file using byte pagination instead.");
    return {path,stamp,size:n,totalLines,startLine:start+1,lineCount:end-start,nextLine:end<totalLines?end:null,
      text:text.slice(first,pos),sha256:sha(b)};
  });
}
export async function info(path: string) {
  const p = file(path,true);
  return guard([p===root ? root : dirname(p)], async () => {
    const s=await checked(p);
    return { path, type:s.isDirectory() ? "directory" : "file", bytes:Number(s.size),
      modified:s.mtime.toISOString(), created:s.birthtime.toISOString() };
  });
}
async function missing(p: string) {
  try { await lstat(p); return false; }
  catch (e:any) { if (e.code === "ENOENT") return true; throw e; }
}
// Suggest only a line number and mismatch type; never auto-apply a fuzzy edit.
function nearMatch(content:string,needle:string){
  const first=needle.split(/\r?\n/).find(line=>line.trim().length>0)?.trim();
  if(!first||first.length>300)return "";
  let line=1,bestLine=0,best=4;
  // Bounded diagnostic only: never substitute fuzzy content.
  const distance=(a:string,b:string,max:number)=>{
    if(Math.abs(a.length-b.length)>=max)return max;
    let prev=Array.from({length:b.length+1},(_,i)=>i);
    for(let i=1;i<=a.length;i++){
      const row=[i];let min=i;
      for(let j=1;j<=b.length;j++){
        const v=Math.min(row[j-1]!+1,prev[j]!+1,prev[j-1]!+(a[i-1]===b[j-1]?0:1));
        row.push(v);min=Math.min(min,v);
      }
      if(min>=max)return max;
      prev=row;
    }
    return prev[b.length]!;
  };
  for(let i=0;i<content.length;){
    const end=content.indexOf("\n",i),stop=end<0?content.length:end;
    const candidate=content.slice(i,stop).trim();
    if(candidate===first)return " Similar first line at line "+line+"; re-read surrounding text to check whitespace or context.";
    if(line<=4000 && i<2*1024*1024 && first.length>=8 && first.length<=120 && candidate.length<=123){
      const d=distance(first,candidate,best);
      if(d<best){best=d;bestLine=line;}
    }
    if(end<0)break;i=end+1;line++;
  }
  return bestLine?" Possible near match at line "+bestLine+" ("+best+" character edits in the first line). Re-read it; no fuzzy replacement was applied.":"";
}
export async function change(path: string, op: "create"|"replace"|"append"|"edit", content: string,
  hash?:string, find?:string, expected=1, signal?:AbortSignal, edits?:{old_text:string;new_text:string;expected:number}[], preview=false) {
  const p=file(path);
  return guard([dirname(p)], async () => {
    let next=content;
    let originalHash:string|undefined;
    signal?.throwIfAborted();
    if (op !== "create") {
      const {b}=await bytes(p,0,maxEdit,true);
      originalHash=sha(b);
      if (hash && originalHash!==hash) reject("File changed. Read it again.");
      const old=decode(b);
      if (op==="replace" && !hash) reject("Supply sha256 from a full read to replace.");
      if (op==="append") next=old+content;
      if (op==="edit") {
        next=old;
        const blocks=edits??[{old_text:find??"",new_text:content,expected}];
        for(const [i,block] of blocks.entries()){
          if(!block.old_text)reject("Supply the exact text to replace.");
          const result=replaceExact(next,block.old_text,block.new_text,block.expected,maxEdit);
          if(result.next===undefined){
            const clue=result.count===0?nearMatch(next,block.old_text):"";
            reject("Edit "+(i+1)+": found "+result.count+" matches. Check expected count and editing limit; no edits were saved."+clue);
          }
          next=result.next;
        }
      }
    }
    const data=Buffer.from(next);
    if (data.length>maxEdit || data.includes(0)) reject("Content too large or binary.");
    if(preview)return {path,bytes:data.length,sha256:sha(data),preview:true,changed:sha(data)!==originalHash};
    const temp=join(dirname(p),".private-pc-"+randomUUID());
    const h=await open(temp,"wx");
    try {
      try { await h.writeFile(data); await h.sync(); } finally { await h.close(); }
      signal?.throwIfAborted();
      if (op==="create") await link(temp,p);
      else {
        const {b}=await bytes(p,0,maxEdit,true);
        if(sha(b)!==originalHash)reject("File changed during edit. Read it again.");
        signal?.throwIfAborted();
        await rename(temp,p);
      }
    } finally { await unlink(temp).catch(()=>{}); }
    return {path,bytes:data.length,sha256:sha(data)};
  });
}
// Windows .NET Move without an overwrite flag fails atomically if a destination
// appears after the precheck. Do not use Node rename here: it may replace it.
async function moveNoReplace(p:string,to:string,directory:boolean,signal?:AbortSignal) {
  const script='$ErrorActionPreference="Stop";[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);$v=[Console]::In.ReadToEnd()|ConvertFrom-Json;try{if($v.directory){[IO.Directory]::Move($v.source,$v.target)}else{[IO.File]::Move($v.source,$v.target,$false)};exit 0}catch [IO.IOException]{exit 3}catch{exit 2}';
  signal?.throwIfAborted();
  const code=await new Promise<number|null>((resolve,fail)=>{
    const child=spawn("C:\\Program Files\\PowerShell\\7\\pwsh.exe",["-NoProfile","-NonInteractive","-EncodedCommand",Buffer.from(script,"utf16le").toString("base64")],
      {env,windowsHide:true,signal:AbortSignal.any([...(signal?[signal]:[]),AbortSignal.timeout(10000)])});
    child.stdout.resume();child.stderr.resume();child.stdin.on("error",()=>{});
    child.once("error",fail);child.once("close",resolve);
    child.stdin.end(JSON.stringify({source:p,target:to,directory}));
  });
  if(code===3)reject("Move could not complete without overwriting. Check destination, locks and volume.");
  if(code!==0)reject("Windows could not move this item.");
}
export type FileEdits={path:string;sha256:string;edits:{old_text:string;new_text:string;expected:number}[]};
export async function editFiles(files:FileEdits[],apply:boolean,signal:AbortSignal){
  const names=files.map(item=>file(item.path).toLowerCase());
  if(new Set(names).size!==names.length)reject("Duplicate file in batch.");
  const previews=[];
  // Validate every expected hash and replacement count before writing any file.
  for(const item of files){
    signal.throwIfAborted();
    try{previews.push(await change(item.path,"edit","",item.sha256,undefined,1,signal,item.edits,true));}
    catch(e){
      if(signal.aborted)throw e;
      reject("Batch preflight failed at file "+(previews.length+1)+": "+(e instanceof Refusal?e.message:"File unavailable.")+" No files were changed.");
    }
  }
  if(!apply)return {status:"preview",files:previews,note:"No files changed. Apply with the original hashes to commit."};
  const committed=[];
  for(const [index,item] of files.entries()){
    try{
      signal.throwIfAborted();
      if(!previews[index]!.changed){
        const current=await change(item.path,"edit","",item.sha256,undefined,1,signal,item.edits,true);
        committed.push({...current,preview:false,status:"unchanged"});continue;
      }
      committed.push({...await change(item.path,"edit","",item.sha256,undefined,1,signal,item.edits),status:"committed"});
    }catch(e){
      // No automatic rollback: another application may already have changed a committed file.
      return {status:"partial_or_failed",committed,failedPath:item.path,remaining:files.slice(index+1).map(v=>v.path),
        reason:signal.aborted?"Cancelled or timed out.":e instanceof Refusal?e.message:"Local write failed.",
        note:"The failed file may have changed; inspect its current hash. Earlier commits are not rolled back."};
    }
  }
  return {status:"completed",committed};
}
export async function organize(path:string, destination?:string,signal?:AbortSignal) {
  const p=file(path);
  const to=destination ? file(destination) : null;
  if(!to && basename(p).startsWith(".")&&!ordinaryHiddenDirectory(basename(p)))reject("Hidden directory creation is protected.");
  return guard([dirname(p),...(to?[dirname(to)]:[])], async()=>{
    signal?.throwIfAborted();
    if (!to) { await mkdir(p); return {created:path}; }
    const s=await checked(p);
    if(s.isDirectory() && p.slice(0,2).toLowerCase()!==to.slice(0,2).toLowerCase())reject("Cross-drive directory moves are not supported. Use a reviewed operation.");
    if(s.isDirectory() && basename(to).startsWith(".")&&!ordinaryHiddenDirectory(basename(to)))reject("Hidden directory creation is protected.");
    if (!(await missing(to))) reject("Destination exists.");
    await moveNoReplace(p,to,s.isDirectory(),signal);
    return {moved:path,destination};
  });
}

export async function browse(path:string, query:string|undefined, contents:boolean, recursive:boolean,
  offset:number, limit:number, signal:AbortSignal,maxDepth?:number) {
  const initial=file(path,true);
  const dirs=[{dir:initial,depth:0}];
  let skipped=0, seen=0, scanned=0;
  const results:object[]=[];
  const needle=query?.toLowerCase();
  const deadline=Date.now()+18000;
  let responseCost=0, pageFull=false;
  const add=(row:object)=>{
    if(seen<offset){seen++;return;}
    const encoded=JSON.stringify(row),cost=Math.max(encoded.length,Buffer.byteLength(encoded))+1;
    if(responseCost+cost>90000 || results.length>=limit){pageFull=true;return;}
    responseCost+=cost;
    seen++;results.push(row);
    if(results.length>=limit)pageFull=true;
  };
  while (dirs.length) {
    const {dir,depth}=dirs.shift()!;
    const more=await guard([dir], async()=>{
      signal.throwIfAborted();
      await checked(dir);
      for await (const entry of await opendir(dir)) {
        signal.throwIfAborted();
        if (++scanned>50000 || Date.now()>deadline) reject("Narrow the search to a subdirectory.");
        try {
          const name=workspacePath(join(dir,entry.name));
          const p=file(name,true);
          const s=await checked(p);
          if ((recursive||maxDepth!==undefined) && depth+1<(maxDepth??Infinity) && s.isDirectory()) dirs.push({dir:p,depth:depth+1});
          if (!contents) {
            if (!needle || name.toLowerCase().includes(needle)) add({path:name,folder:s.isDirectory(),bytes:Number(s.size)});
          } else if (s.isFile() && needle) {
            const {b}=await bytes(p,0,maxEdit,true);
            const lines=decode(b).split(/\r?\n/);
            for (let i=0;i<lines.length;i++) {
              if (lines[i]!.toLowerCase().includes(needle)) add({path:name,line:i+1,text:lines[i]!.slice(0,350)});
              if (pageFull) break;
            }
          }
        } catch(e) { if(signal.aborted)throw e; skipped++; }
        if (pageFull) return true;
      }
      return false;
    }).catch(e=>{
      if(signal.aborted||dir===initial||!(e instanceof Refusal&&e.message==="Directory unavailable, linked, or could not be locked.")&& !["ENOENT","EACCES","EPERM","ENOTDIR","EBUSY"].includes(e?.code))throw e;
      skipped++;
      return false;
    });
    if (more) return {results,next:seen,skipped,scanned,complete:false};
  }
  return {results,next:null,skipped,scanned,complete:true};
}


// Binary operations use the same guarded path and handle validation as text.
export async function binary(path:string, offset:number, length:number, whole=false) {
  const p=file(path);
  return guard([dirname(p)],()=>bytes(p,offset,length,whole));
}
export async function digest(path:string,signal?:AbortSignal) {
  signal?.throwIfAborted();
  const p=file(path);
  return guard([dirname(p)],async()=>{
    const s=await checked(p);
    if(!s.isFile()) reject("Expected a regular file.");
    const h=await open(p,"r");
    try {
      const now=await h.stat({bigint:true});
      if(now.ino!==s.ino || now.dev!==s.dev || now.nlink!==1n) reject("File changed or linked.");
      const hash=createHash("sha256");
      const chunk=Buffer.alloc(65536);
      while(true){
        signal?.throwIfAborted();
        const {bytesRead}=await h.read(chunk,0,chunk.length,null);
        if(!bytesRead)break;
        hash.update(chunk.subarray(0,bytesRead));
      }
      signal?.throwIfAborted();
      const end=await h.stat({bigint:true});
      if(end.size!==now.size || end.mtimeNs!==now.mtimeNs || end.ctimeNs!==now.ctimeNs || end.nlink!==1n) reject("File changed during hashing.");
      return {path,bytes:Number(now.size),sha256:hash.digest("hex")};
    } finally {await h.close();}
  });
}
export async function putBinary(path:string,data:Buffer,expected?:string,signal?:AbortSignal) {
  const p=file(path);
  if(data.length>maxEdit) reject("File exceeds editing limit.");
  return guard([dirname(p)],async()=>{
    signal?.throwIfAborted();
    if(expected) {
      const {b}=await bytes(p,0,maxEdit,true);
      if(sha(b)!==expected) reject("File changed. Read it again.");
    } else if(!(await missing(p))) reject("Destination exists. Supply current SHA-256 to replace.");
    const temp=join(dirname(p),".private-pc-"+randomUUID());
    const h=await open(temp,"wx");
    try {
      try {await h.writeFile(data);await h.sync();} finally {await h.close();}
      signal?.throwIfAborted();
      if(expected) {
        const {b}=await bytes(p,0,maxEdit,true);
        if(sha(b)!==expected) reject("File changed during edit.");
        signal?.throwIfAborted();
        await rename(temp,p);
      } else await link(temp,p);
    } finally {await unlink(temp).catch(()=>{});}
    return {path,bytes:data.length,sha256:sha(data)};
  });
}
export async function copyRegular(path:string,destination:string,signal?:AbortSignal) {
  const source=file(path),target=file(destination);
  return guard([dirname(source),dirname(target)],async()=>{
    signal?.throwIfAborted();
    if(!(await missing(target)))reject("Destination exists.");
    const original=await checked(source);
    if(!original.isFile()||original.size>1024n*1024n*1024n)reject("Copy supports regular files up to 1 GiB.");
    const input=await open(source,"r");
    const temp=join(dirname(target),".private-pc-"+randomUUID());
    let output:FileHandle|undefined,created=false;
    try{
      const now=await input.stat({bigint:true});
      if(stampOf(now)!==stampOf(original)||now.nlink!==1n)reject("File changed or linked.");
      output=await open(temp,"wx");created=true;
      const buffer=Buffer.alloc(1024*1024),hash=createHash("sha256"),size=Number(now.size);
      for(let pos=0;pos<size;){
        signal?.throwIfAborted();
        const length=Math.min(buffer.length,size-pos);
        await readAt(input,buffer,pos,length);
        hash.update(buffer.subarray(0,length));
        let written=0;
        while(written<length){
          const part=await output.write(buffer,written,length-written,pos+written);
          if(!part.bytesWritten)reject("Copy could not write all bytes.");
          written+=part.bytesWritten;
        }
        pos+=length;
      }
      await output.sync();await output.close();output=undefined;
      const after=await input.stat({bigint:true});
      if(stampOf(after)!==stampOf(now)||after.nlink!==1n)reject("Source changed during copy.");
      signal?.throwIfAborted();
      await link(temp,target);
      return {path:destination,bytes:size,sha256:hash.digest("hex")};
    }finally{
      await output?.close().catch(()=>{});
      try{await input.close();}finally{if(created)await unlink(temp).catch(()=>{});}
    }
  });
}
export async function removeRegular(path:string,expected:string,signal?:AbortSignal) {
  const p=file(path);
  return guard([dirname(p)],async()=>{
    const {b}=await bytes(p,0,maxEdit,true);
    if(sha(b)!==expected) reject("File changed.");
    const {b:current}=await bytes(p,0,maxEdit,true);
    if(sha(current)!==expected)reject("File changed before deletion.");
    signal?.throwIfAborted();
    await unlink(p);
    return {removed:path};
  });
}
export type ScanStats={scanned:number;skipped:number;oversize:number;regexTruncated?:number;nativeRuns?:number;nativeBatches?:number};
type NativeRow={line:number;column:number};
type SearchFile={name:string;data:Buffer;text:string};
export async function scanMatches(path:string,query:string,contents:boolean,signal:AbortSignal,
  stats:ScanStats, filters:{extensions?:string[];excludeDirectories?:string[];caseSensitive?:boolean;alternatives?:string[];regex?:boolean;globs?:string[];contextLines?:number;maxFileMiB?:number;resultLimit?:number}, onMatch:(row:object)=>boolean) {
  const initial=file(path,true),dirs=[initial];
  const needles=[query,...(filters.alternatives??[])];
  const maxMatches=Math.min(3001,(filters.resultLimit??3000)+1);
  // File-wide anchors cannot safely be evaluated on a joined input stream.
  const isolated=needles.some(n=>/\\[Az]/.test(n));
  async function native(data:Buffer){
    stats.nativeRuns=(stats.nativeRuns??0)+1;
    return regexMatches(data,needles,!!filters.caseSensitive,signal,maxMatches);
  }
  if(filters.regex){
    if(!contents)reject("Native regex currently supports content searches only.");
    await verifyRipgrep();
    await native(Buffer.alloc(0));
  }
  const fileCap=(filters.maxFileMiB??16)*1024*1024;
  const context=filters.contextLines??0;
  const matchesGlob=(p:string)=>!filters.globs?.length || filters.globs.some(g=>posix.matchesGlob(relative(initial,p).replaceAll("\\","/"),g)||posix.matchesGlob(basename(p),g));
  const patterns=filters.caseSensitive?[]:needles.map(needle=>new RegExp(needle.replace(/[.*+?^${}()|[\]\\]/g,"\\$&"),"iu"));
  const matchAt=(value:string)=>{
    let at=-1;
    for(let i=0;i<needles.length;i++){
      const index=filters.caseSensitive?value.indexOf(needles[i]!):value.search(patterns[i]!);
      if(index>=0&&(at<0||index<at))at=index;
    }
    return at;
  };
  function publish(name:string,text:string,matches?:NativeRow[]){
    if(matches?.length===0)return true;
    let matchIndex=0,lineNumber=1;
    const before:string[]=[];
    for(let pos=0;pos<text.length;){
      if(lineNumber%256===0)signal.throwIfAborted();
      const nl=text.indexOf("\n",pos),end=nl<0?text.length:nl;
      const line=text.slice(pos,end).replace(/\r$/,"");
      const at=matches?(matches[matchIndex]?.line===lineNumber?matches[matchIndex++]!.column-1+(lineNumber===1&&text.startsWith("\ufeff")?1:0):-1):matchAt(line);
      if(at>=0){
        const start=Math.max(0,at-100),after:string[]=[];
        if(context&&nl>=0){
          for(let j=nl+1;j<text.length&&after.length<context;){
            const next=text.indexOf("\n",j),stop=next<0?text.length:next;
            after.push(text.slice(j,Math.min(stop,j+351)).replace(/\r$/,"").slice(0,350));
            if(next<0)break;
            j=next+1;
          }
        }
        if(!onMatch({path:name,line:lineNumber,column:at+1,text:line.slice(start,start+350),snippetStartColumn:start+1,
          ...(context?{before:[...before],after}:{})}))return false;
        if(matches&&matchIndex===matches.length)return true;
      }
      if(context){before.push(line.slice(0,350));if(before.length>context)before.shift();}
      if(nl<0)break;
      pos=nl+1;lineNumber++;
    }
    return true;
  }
  const batch:SearchFile[]=[];
  let batchBytes=0;
  const maxBatch=2*1024*1024;
  async function single(f:SearchFile){
    try{
      const result=await native(f.data);
      if(result.truncated)stats.regexTruncated=(stats.regexTruncated??0)+1;
      return publish(f.name,f.text,result.rows);
    }catch(e){if(signal.aborted)throw e;stats.skipped++;return true;}
  }
  async function flush(){
    if(!batch.length)return true;
    const files=batch.splice(0);batchBytes=0;
    if(files.length===1)return single(files[0]!);
    const chunks:Buffer[]=[];
    const ranges:{file:SearchFile;start:number;end:number;rows:NativeRow[]}[]=[];
    let next=1;
    for(const f of files){
      let count=0;
      for(let i=f.data.indexOf(10);i!==-1;i=f.data.indexOf(10,i+1))count++;
      chunks.push(f.data);
      if(f.data.at(-1)!==10){chunks.push(Buffer.from("\n"));count++;}
      ranges.push({file:f,start:next,end:next+count-1,rows:[]});
      next+=count;
    }
    stats.nativeBatches=(stats.nativeBatches??0)+1;
    let result:Awaited<ReturnType<typeof native>>;
    try{result=await native(Buffer.concat(chunks));}
    catch(e){
      if(signal.aborted)throw e;
      // A batch failure must not silently omit individually searchable files.
      for(const f of files)if(!await single(f))return false;
      return true;
    }
    if(result.truncated)stats.regexTruncated=(stats.regexTruncated??0)+1;
    let index=0;
    for(const row of result.rows){
      while(index<ranges.length&&row.line>ranges[index]!.end)index++;
      const range=ranges[index];
      if(range&&row.line>=range.start)range.rows.push({line:row.line-range.start+1,column:row.column});
    }
    for(const range of ranges)if(!publish(range.file.name,range.file.text,range.rows))return false;
    // Reaching the per-batch cap is not exhaustive if the caller accepted all
    // these rows. Never hide the fact that the engine stopped early.
    if(result.rows.length>=maxMatches)stats.regexTruncated=(stats.regexTruncated??0)+1;
    return true;
  }
  const extensions=new Set(filters.extensions?.map(v=>v.toLowerCase())??[]);
  const excluded=new Set(filters.excludeDirectories?.map(v=>v.toLowerCase())??[]);
  for(let di=0;di<dirs.length;di++){
    signal.throwIfAborted();
    const dir=dirs[di]!;
    const completed=await guard([dir],async()=>{
      signal.throwIfAborted();
      await checked(dir);
      for await(const entry of await opendir(dir)) {
        signal.throwIfAborted();
        if(++stats.scanned>250000) reject("Search scan limit reached. Narrow the path.");
        try {
          const name=workspacePath(join(dir,entry.name));
          const p=file(name,true), st=await checked(p);
          if(st.isDirectory() && !excluded.has(entry.name.toLowerCase())) dirs.push(p);
          if(st.isDirectory() && excluded.has(entry.name.toLowerCase()))continue;
          if(extensions.size && (st.isDirectory() || !extensions.has(extname(entry.name).toLowerCase())))continue;
          if(!contents && matchesGlob(p) && matchAt(name)>=0 && !onMatch({path:name,folder:st.isDirectory(),bytes:Number(st.size)}))return false;
          if(contents && st.isFile() && matchesGlob(p)) {
            if(st.size>BigInt(fileCap)){stats.oversize++;continue;}
            const {b}=await bytes(p,0,fileCap,true);
            const text=decode(b);
            if(!filters.regex){if(!publish(name,text))return false;continue;}
            if(!b.length)continue;
            const f={name,data:b,text};
            // BOMs, whole-file anchors and large inputs retain individual
            // ripgrep semantics. Small ordinary files share an input batch.
            if(isolated||text.startsWith("\ufeff")||b.length>maxBatch){
              if(!await flush()||!await single(f))return false;
            }else{
              if(batch.length>=64||batchBytes+b.length+1>maxBatch){
                if(!await flush())return false;
              }
              batch.push(f);batchBytes+=b.length+1;
            }
          }
        } catch(e) {if(signal.aborted) throw e;stats.skipped++;}
      }
      return true;
    }).catch(e=>{
      if(signal.aborted||dir===initial||!(e instanceof Refusal&&e.message==="Directory unavailable, linked, or could not be locked.")&& !["ENOENT","EACCES","EPERM","ENOTDIR","EBUSY"].includes(e?.code))throw e;
      stats.skipped++;
      return true;
    });
    if(!completed)return false;
  }
  return flush();
}
