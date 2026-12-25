import { lstat, stat, open, opendir, realpath, mkdir, rename, unlink, link, rmdir, rm, readdir, type FileHandle } from "node:fs/promises";
import { dirname, join, relative, extname, basename, posix } from "node:path";
import { randomUUID, createHash } from "node:crypto";
import { replaceExact } from "./vendor/desktop-commander/replace.ts";
import { env, file, guard, helper, root, policy, reject, Refusal, workspacePath, ordinaryDotFile, ordinaryHiddenDirectory, directoryReader, DirectoryUnavailable, isUnrestricted, renameWithRetry } from "./local.ts";
import { resolvePowerShell } from "./env.ts";
import {setImmediate as yieldIO} from "node:timers/promises";
import {spawn} from "node:child_process";
import {createInterface} from "node:readline";
import {regexMatches,verifyRipgrep} from "./regex.ts";
import {sha256Hex as sha} from "./runtime-config.ts";

const maxEdit = policy.editMiB * 1024 * 1024;
async function checked(p: string) {
  if (isUnrestricted()) return stat(p, { bigint: true });
  const s = await lstat(p, { bigint: true });
  if(s.isDirectory() && basename(p).startsWith(".")&&!ordinaryHiddenDirectory(basename(p)))reject("Hidden directories are protected.");
  if (s.isSymbolicLink() || (!s.isDirectory() && (!s.isFile() || s.nlink !== 1n)) ||
      (await realpath(p)).toLowerCase() !== p.toLowerCase()) reject("Linked or special path refused.");
  return s;
}
async function bytes(p: string, offset: number, size: number, whole = false, prior?:Awaited<ReturnType<typeof checked>>,signal?:AbortSignal,rejectBinaryPrefix=false,detectEncoding=false) {
  const s = prior??await checked(p);
  if (!s.isFile() || (whole && s.size > BigInt(size))) reject("Expected a regular file within the editing limit.");
  const h = await open(p,"r");
  const detect = async (buf: Buffer, readLen: number, readStart: number, fileSize: number): Promise<TextEncoding | undefined> => {
    if (!detectEncoding) return undefined;
    if (fileSize < 2) return "utf-8";
    if (readStart === 0 && readLen >= 2) return detectBomEncoding(buf.subarray(0, 2));
    const bom = Buffer.alloc(2);
    const { bytesRead: bomRead } = await h.read(bom, 0, 2, 0);
    return detectBomEncoding(bom.subarray(0, bomRead));
  };
  try {
    const now = await h.stat({ bigint: true });
    if (s.ino !== now.ino || s.dev !== now.dev || (!isUnrestricted() && now.nlink !== 1n) || !now.isFile() || s.size!==now.size || s.mtimeNs!==now.mtimeNs || s.ctimeNs!==now.ctimeNs || (whole && now.size>BigInt(size))) reject("File changed or linked.");
    const n = Number(now.size);
    const start = offset < 0 ? Math.max(0,n + offset) : Math.min(offset,n);
    const total = Math.min(size, n - start);
    const b = Buffer.alloc(total);
    let bytesRead = 0;
    if (rejectBinaryPrefix && start === 0 && n > 65536) {
      const probeLen = Math.min(8192, total);
      const { bytesRead: probed } = await h.read(b, 0, probeLen, 0);
      if (b.subarray(0, probed).includes(0)) reject("Binary file. Only UTF-8 text is supported.");
      bytesRead = probed;
    }
    while(bytesRead<b.length) {
      signal?.throwIfAborted();
      const part=await h.read(b,bytesRead,Math.min(1024*1024,b.length-bytesRead),start+bytesRead);
      if(!part.bytesRead)break;
      bytesRead+=part.bytesRead;
    }
    const encoding = await detect(b, bytesRead, start, n);
    const after=await h.stat({bigint:true});
    if(after.size!==now.size || after.mtimeNs!==now.mtimeNs || after.ctimeNs!==now.ctimeNs ||
        (!isUnrestricted() && after.nlink!==1n) || bytesRead!==b.length || (whole && (bytesRead!==n || n>size)))
      reject("File changed during read.");
    return { b: b.subarray(0,bytesRead), start, n, stamp: [now.dev,now.ino,now.size,now.mtimeNs,now.ctimeNs].join("-"), encoding };
  } finally { await h.close(); }
}
const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const utf16leDecoder = new TextDecoder("utf-16le", { fatal: true, ignoreBOM: true });
const utf16beDecoder = new TextDecoder("utf-16be", { fatal: true, ignoreBOM: true });
export type TextEncoding = "utf-8" | "utf-16le" | "utf-16be";
function detectBomEncoding(buf: Buffer): TextEncoding {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return "utf-16le";
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) return "utf-16be";
  return "utf-8";
}
function decode(b: Buffer, encoding?: TextEncoding) {
  const enc = encoding ?? detectBomEncoding(b);
  if (enc === "utf-16le") {
    try { return utf16leDecoder.decode(b.length >= 2 && b[0] === 0xff && b[1] === 0xfe ? b.subarray(2) : b); }
    catch { reject("Invalid UTF-16LE text. Use the binary tools."); }
  }
  if (enc === "utf-16be") {
    try { return utf16beDecoder.decode(b.length >= 2 && b[0] === 0xfe && b[1] === 0xff ? b.subarray(2) : b); }
    catch { reject("Invalid UTF-16BE text. Use the binary tools."); }
  }
  if (b.includes(0)) reject("Binary file. Only UTF-8 and UTF-16 BOM text are supported.");
  try{return utf8FatalDecoder.decode(b);}catch{reject("Invalid UTF-8 text. Use a supported encoding or the binary tools.");}
}
function encodeText(text: string, encoding: TextEncoding): Buffer {
  if (encoding === "utf-16le") {
    return Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]);
  }
  if (encoding === "utf-16be") {
    const le = Buffer.from(text, "utf16le");
    le.swap16();
    return Buffer.concat([Buffer.from([0xfe, 0xff]), le]);
  }
  return Buffer.from(text, "utf8");
}
export async function readText(path: string, offset: number, length: number, known?: string, signal?: AbortSignal) {
  const p = file(path);
  return guard([dirname(p)],()=>readGuarded(p,path,offset,length,known,signal),signal);
}
async function readGuarded(p:string,path:string,offset:number,length:number,known?:string,signal?:AbortSignal){
    const prior=known?await checked(p):undefined;
    if(prior?.isFile() && stampOf(prior)===known)return {path,unchanged:true,stamp:known,size:undefined as number|undefined,next:undefined as number|null|undefined,text:undefined as string|undefined,encoding:undefined as TextEncoding|undefined,sha256:undefined as string|undefined};
    const { b, start, n, stamp, encoding="utf-8" } = await bytes(p, offset, length, false, prior, signal, false, true);
    const isUtf16=encoding!=="utf-8";
    let a = 0, end = b.length;
    if (isUtf16) {
      if (start === 0 && end >= 2 && ((b[0] === 0xff && b[1] === 0xfe) || (b[0] === 0xfe && b[1] === 0xff))) a = 2;
      else if (start > 0 && (start + a) % 2 !== 0) a++;
      if (start + end < n && (end - a) % 2 !== 0) end--;
    } else {
      if (start > 0) while (a < end && (b[a]! & 192) === 128) a++;
      if (start + end < n && end) {
        let i = end - 1;
        while (i > a && (b[i]! & 192) === 128) i--;
        const c = b[i]!;
        if (end-i < (c>=240 ? 4 : c>=224 ? 3 : c>=192 ? 2 : 1)) end=i;
      }
    }
    let text=decode(b.subarray(a,end), encoding);
    // Control characters can expand sixfold when serialized. Keep byte cursors
    // aligned with the actual returned character prefix.
    const budget=Math.min(90000,length*2);
    while(JSON.stringify(text).length>budget && end-a>(isUtf16?4:4)){
      end=a+Math.floor((end-a)/2);
      if (isUtf16) {
        if ((end - a) % 2 !== 0) end--;
      } else {
        while(end>a && (b[end]! & 192)===128)end--;
      }
      text=decode(b.subarray(a,end), encoding);
    }
    const atStart = start === 0;
    return { path, unchanged: undefined as boolean | undefined, stamp, size:n, next: start+end<n ? start+end : null, text,
      ...(isUtf16?{encoding}:{}),
      sha256:atStart && end===n ? sha(b) : undefined };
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
// Reverse 8 KiB chunk scan for tail reads on huge UTF-8 files (O(tail bytes), no full decode/hash).
async function findLastLinesStartBytes(h: FileHandle, size: number, lineCount: number, signal?: AbortSignal): Promise<{ startByte: number; matched: number }> {
  if (lineCount <= 0 || size <= 0) return { startByte: size, matched: 0 };
  const chunk = Buffer.alloc(8192);
  let pos = size;
  let breaks = 0;
  let after = -1;
  while (pos > 0) {
    signal?.throwIfAborted();
    const take = Math.min(chunk.length, pos);
    pos -= take;
    await readAt(h, chunk, pos, take);
    for (let i = take - 1; i >= 0; i--) {
      const b = chunk[i]!;
      if (after !== -1 && (b === 10 || (b === 13 && after !== 10)) && ++breaks === lineCount) {
        return { startByte: pos + i + 1, matched: breaks };
      }
      after = b;
    }
  }
  return { startByte: 0, matched: breaks + (size > 0 && after !== 10 ? 1 : 0) };
}
// Raw-byte forward newline scan for deep offsets on huge UTF-8 files (skips UTF-8 decode & SHA-256).
async function findLineStartBytes(h: FileHandle, size: number, targetLine: number, signal?: AbortSignal): Promise<number> {
  if (targetLine <= 0) return 0;
  const chunk = Buffer.alloc(262144);
  let pos = 0;
  let breaks = 0;
  let prev = -1;
  while (pos < size) {
    signal?.throwIfAborted();
    const take = Math.min(chunk.length, size - pos);
    await readAt(h, chunk, pos, take);
    const part = chunk.subarray(0, take);
    if (part.includes(0)) reject("Binary file. Only UTF-8 and UTF-16 BOM text are supported.");
    if (prev !== 10 && prev !== 13 && part.indexOf(13) === -1) {
      // Fast SIMD path for LF-only chunks when no line break carries over from the prior chunk.
      for (let i = part.indexOf(10); i !== -1; i = part.indexOf(10, i + 1)) {
        if (++breaks === targetLine) return pos + i + 1;
      }
      prev = -1;
    } else {
      for (let i = 0; i < take; i++) {
        const b = part[i]!;
        if ((prev === 10 || (prev === 13 && b !== 10)) && ++breaks === targetLine) {
          return pos + i;
        }
        prev = b;
      }
    }
    pos += take;
  }
  return size;
}
// Large files use O(tail) reverse scanning for negative offsets and raw-byte
// seeking for deep positive offsets when includeSha256 is false.
async function largeLineRead(p:string,path:string,offset:number,limit:number,budget:number,signal?:AbortSignal,includeSha256=false){
  const original=await checked(p);
  if(!original.isFile()||original.size>BigInt(lineScanLimit))reject("Line scanning supports regular files up to 256 MiB; use byte pagination for larger files.");
  const h=await open(p,"r");
  try{
    const now=await h.stat({bigint:true});
    if(stampOf(now)!==stampOf(original)||(!isUnrestricted() && now.nlink!==1n))reject("File changed or linked.");
    const n=Number(now.size);
    const bom=Buffer.alloc(Math.min(2,n));
    if(bom.length>0)await readAt(h,bom,0,bom.length);
    const encoding=detectBomEncoding(bom);
    // Fast path for huge UTF-8 files when full hash & exact totalLines aren't requested.
    if(encoding==="utf-8" && !includeSha256 && (offset < 0 && Math.abs(offset) <= 2000 || offset >= 0)){
      const startByte = offset < 0
        ? (await findLastLinesStartBytes(h, n, Math.abs(offset), signal)).startByte
        : await findLineStartBytes(h, n, offset, signal);
      const selected=Buffer.alloc(Math.min(n-startByte,budget+1));
      if(selected.length>0)await readAt(h,selected,startByte,selected.length);
      let pos=0,used=0,linesRead=0;
      const parts:string[]=[];
      const maxLines=offset<0?Math.abs(offset):limit;
      while(linesRead<maxLines && pos<selected.length){
        const nl=selected.indexOf(10,pos);
        if(nl<0 && startByte+selected.length<n)break;
        const after=nl<0?selected.length:nl+1;
        const text=decode(selected.subarray(pos,after),"utf-8");
        const cost=Math.max(JSON.stringify(text).length,after-pos);
        if(used+cost>budget)break;
        used+=cost;parts.push(text);linesRead++;pos=after;
      }
      if(startByte<n && linesRead===0)reject("A line exceeds the response budget. Use byte pagination.");
      signal?.throwIfAborted();
      const after=await h.stat({bigint:true});
      if(stampOf(after)!==stampOf(now)||(!isUnrestricted() && after.nlink!==1n))reject("File changed during line scan.");
      const endByte=startByte+pos;
      return {path,stamp:stampOf(now),size:n,startLine:offset<0?undefined:offset+1,lineCount:linesRead,
        nextLine:offset<0?null:(endByte<n?offset+linesRead:null),text:parts.join(""),
        fastSeek:true,sha256:undefined as string|undefined};
    }
    const chunk=Buffer.alloc(1024*1024),hash=createHash("sha256");
    const decoder=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
    let total=0,last=-1,startByte=offset===0?0:undefined as number|undefined;
    if(encoding!=="utf-8"){
      // Bounded UTF-16 large-file fallback: reject > maxEdit for full-scan mode.
      reject("Large UTF-16 file exceeds the in-memory line limit; use byte pagination.");
    }
    for(let pos=0;pos<n;){
      signal?.throwIfAborted();
      const size=Math.min(chunk.length,n-pos);
      await readAt(h,chunk,pos,size);
      const part=chunk.subarray(0,size);
      if(part.includes(0))reject("Binary file. Only UTF-8 and UTF-16 BOM text are supported.");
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
      const text=decode(selected.subarray(pos,after),"utf-8");
      const cost=Math.max(JSON.stringify(text).length,after-pos);
      if(used+cost>budget)break;
      used+=cost;parts.push(text);end++;pos=after;
    }
    if(start<total&&end===start)reject("A line exceeds the response budget. Use byte pagination.");
    signal?.throwIfAborted();
    const after=await h.stat({bigint:true});
    if(stampOf(after)!==stampOf(now)||(!isUnrestricted() && after.nlink!==1n))reject("File changed during line scan.");
    return {path,stamp:stampOf(now),size:n,totalLines:total,startLine:start+1,lineCount:end-start,nextLine:end<total?end:null,text:parts.join(""),sha256:hash.digest("hex")};
  }finally{await h.close();}
}
function lineJsonBudgetCost(text:string,start:number,end:number):number{
  // Avoid per-line JSON.stringify and Buffer.byteLength allocations on printable ASCII lines.
  let escaped=2;
  for(let i=start;i<end;i++){
    const c=text.charCodeAt(i);
    if(c>=0x80){
      const slice=text.slice(start,end);
      return Math.max(JSON.stringify(slice).length,Buffer.byteLength(slice));
    }
    if(c===0x22||c===0x5c||c===0x0a||c===0x0d||c===0x09||c===0x08||c===0x0c)escaped+=2;
    else if(c<0x20)escaped+=6;
    else escaped+=1;
  }
  return Math.max(escaped,end-start);
}
async function readLinesGuarded(p:string,path:string,offset:number,limit:number,budget=90000,signal?:AbortSignal,includeSha256=false){
    signal?.throwIfAborted();
    const stat=await checked(p);
    if(stat.size>BigInt(maxEdit))return largeLineRead(p,path,offset,limit,budget,signal,includeSha256);
    const {b,n,stamp}=await bytes(p,0,maxEdit,true,stat,signal);
    const encoding=detectBomEncoding(b);
    const text=decode(b,encoding);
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
      const size=lineJsonBudgetCost(text,pos,after);
      if(used+size>budget)break;
      used+=size;end++;pos=after;
    }
    if(start<totalLines && end===start)reject("A line exceeds the response budget. Read this file using byte pagination instead.");
    return {path,stamp,size:n,totalLines,startLine:start+1,lineCount:end-start,nextLine:end<totalLines?end:null,
      text:text.slice(first,pos),...(encoding!=="utf-8"?{encoding}:{}),sha256:sha(b)};
}
export async function readLines(path:string,offset:number,limit:number,budget=90000,signal?:AbortSignal,includeSha256=false){
  const p=file(path);
  return guard([dirname(p)],()=>readLinesGuarded(p,path,offset,limit,budget,signal,includeSha256),signal);
}
// Reuse one directory guard across sections in the same folder while preserving request order.
export async function readLinesBatch(sections:{path:string;line_offset:number;line_limit:number}[],signal:AbortSignal,totalBudget=90000){
  const budget=Math.floor(totalBudget/sections.length);
  const results:object[]=new Array(sections.length);
  const groups=new Map<string,{p:string;section:{path:string;line_offset:number;line_limit:number};index:number}[]>();
  const fail=(index:number,path:string,e:unknown)=>{
    signal.throwIfAborted();
    results[index]={path,error:fileError(e)};
  };
  for(const [index,section] of sections.entries()){
    try{
      const p=file(section.path);
      const dir=dirname(p);
      const dirKey=dir.toLowerCase();
      const list=groups.get(dirKey)??[];
      list.push({p,section,index});
      groups.set(dirKey,list);
    }catch(e){fail(index,section.path,e);}
  }
  const reader=directoryReader(signal);
  try{
    for(const list of groups.values()){
      const dir=dirname(list[0]!.p);
      try{
        await reader.use(dir,async()=>{
          for(let i=0;i<list.length;i+=4){
            signal.throwIfAborted();
            const slice=list.slice(i,i+4);
            const batch=await Promise.allSettled(slice.map(item=>readLinesGuarded(item.p,item.section.path,item.section.line_offset,item.section.line_limit,budget,signal)));
            for(const [j,res] of batch.entries()){
              const item=slice[j]!;
              if(res.status==="fulfilled")results[item.index]=res.value;
              else fail(item.index,item.section.path,res.reason);
            }
          }
        });
      }catch(e){for(const item of list)if(!results[item.index])fail(item.index,item.section.path,e);}
    }
  }finally{reader.close();}
  return results;
}
export async function info(path: string, includeSha256=false, signal?:AbortSignal) {
  const p = file(path,true);
  return guard([p===root ? root : dirname(p)],()=>metadata(p,path,includeSha256,signal),signal);
}
async function metadata(p:string,path:string,includeSha256=false,signal?:AbortSignal){
    const s=await checked(p);
    const base={ path, type:s.isDirectory() ? "directory" : "file", bytes:Number(s.size),
      modified:s.mtime.toISOString(), created:s.birthtime.toISOString(),stamp:stampOf(s) };
    if(!includeSha256||!s.isFile())return base;
    const {sha256}=await hashRegular(p,path,s,signal);
    return {...base,sha256};
}
function fileError(e:unknown){
  if(e instanceof Refusal)return e.message;
  const messages:Record<string,string>={
    ENOENT:"File not found.", EACCES:"Access denied by Windows.", EPERM:"Operation not permitted by Windows.",
    ENOTDIR:"A path component is not a folder.", EEXIST:"Destination already exists.", EBUSY:"File in use. Close it and retry.",
    ENAMETOOLONG:"Path is too long. Shorten the name or use an alias.", ENOSPC:"Drive is full."
  };
  return messages[(e as NodeJS.ErrnoException)?.code??""]??"File operation failed. Check its path and permissions.";
}
// Group siblings under one lock, retain request order and dynamically share
// byte budget across multi-file reads so tiny files leave headroom for larger ones.
export async function readBatch(paths:string[],signal:AbortSignal,partial:boolean,read?:{offset:number;length:number;stamp?:string;totalBudget?:number},includeSha256=false){
  if(JSON.stringify(paths).length>60000)reject("Paths exceed the batch response budget. Split this request into smaller batches.");
  const entries=new Map<string,{p:string;path:string;i:number}[]>();
  const results:object[]=new Array(paths.length);
  const failure=(i:number,e:unknown)=>{
    signal.throwIfAborted();
    if(!partial)throw e;
    results[i]={path:paths[i],error:fileError(e)};
  };
  for(const [i,path] of paths.entries()){
    try{
      const p=file(path,!read);
      const dir=p===root?root:dirname(p);
      const group=entries.get(dir)??[];
      group.push({p,path,i});entries.set(dir,group);
    }catch(e){failure(i,e);}
  }
  const reader=directoryReader(signal);
  const budgets=new Array<number>(paths.length).fill(read?.length??0);
  if(read && paths.length>1){
    const totalBudget=read.totalBudget??48000;
    const sized:{i:number;need:number}[]=[];
    for(const [dir,group] of entries){
      try{
        await reader.use(dir,async()=>{
          const stats=await Promise.allSettled(group.map(item=>checked(item.p)));
          for(const [j,st] of stats.entries()){
            const item=group[j]!;
            if(st.status==="fulfilled"&&st.value.isFile()){
              sized.push({i:item.i,need:Math.min(read.length,Math.max(8,Number(st.value.size)))});
            }else{
              sized.push({i:item.i,need:read.length});
            }
          }
        });
      }catch{
        for(const item of group)sized.push({i:item.i,need:read.length});
      }
    }
    sized.sort((a,b)=>a.need-b.need);
    let rem=totalBudget;
    let left=sized.length;
    for(const item of sized){
      const share=left>0?Math.max(8,Math.floor(rem/left)):8;
      const alloc=Math.min(item.need,share);
      budgets[item.i]=alloc;
      rem=Math.max(0,rem-alloc);
      left--;
    }
  }
  try{
    for(const [dir,group] of entries){
      try{
        await reader.use(dir,async()=>{
          for(let i=0;i<group.length;i+=16){
            signal.throwIfAborted();
            const batch=group.slice(i,i+16);
            const pages=await Promise.allSettled(batch.map(({p,path,i:idx})=>read?
              readGuarded(p,path,read.offset,paths.length>1?budgets[idx]!:read.length,read.stamp,signal):metadata(p,path,includeSha256,signal)));
            for(const [j,page] of pages.entries()){
              const index=batch[j]!.i;
              if(page.status==="fulfilled")results[index]=page.value;
              else failure(index,page.reason);
            }
          }
        });
      }catch(e){for(const item of group)if(!results[item.i])failure(item.i,e);}
    }
  }finally{reader.close();}
  return results;
}
async function missing(p: string) {
  try { await lstat(p); return false; }
  catch (e:any) { if (e.code === "ENOENT") return true; throw e; }
}
function inlineCharDiff(expected:string,actual:string):string{
  let pre=0;
  const minLen=Math.min(expected.length,actual.length);
  while(pre<minLen&&expected[pre]===actual[pre])pre++;
  let suf=0;
  while(suf<minLen-pre&&expected[expected.length-1-suf]===actual[actual.length-1-suf])suf++;
  const eDiff=expected.slice(pre,expected.length-suf).slice(0,180);
  const aDiff=actual.slice(pre,actual.length-suf).slice(0,180);
  const lead=expected.slice(Math.max(0,pre-30),pre);
  const tail=expected.slice(expected.length-suf,Math.min(expected.length,expected.length-suf+30));
  return `${lead}{-${eDiff}-}{+${aDiff}+}${tail}`;
}
function boundedEditDistance(a:string,b:string,max:number):number{
  if(Math.abs(a.length-b.length)>=max)return max;
  let prev=new Int32Array(b.length+1);
  for(let j=0;j<=b.length;j++)prev[j]=j;
  let row=new Int32Array(b.length+1);
  for(let i=1;i<=a.length;i++){
    row[0]=i;let min=i;
    for(let j=1;j<=b.length;j++){
      const v=Math.min(row[j-1]!+1,prev[j]!+1,prev[j-1]!+(a[i-1]===b[j-1]?0:1));
      row[j]=v;if(v<min)min=v;
    }
    if(min>=max)return max;
    const tmp=prev;prev=row;row=tmp;
  }
  return prev[b.length]!;
}
// Suggest line number, similarity % and inline diff; never auto-apply a fuzzy edit.
function nearMatch(content:string,needle:string){
  const normNeedle=needle.replace(/\r\n/g,"\n");
  const needleLines=normNeedle.split("\n");
  const firstIdx=needleLines.findIndex(line=>line.trim().length>0);
  if(firstIdx<0)return "";
  const first=needleLines[firstIdx]!.trim();
  if(first.length>400)return "";
  const maxLines=50000,maxBytes=16*1024*1024;
  let line=1,bestLine=0,bestSim=0,bestActual="";
  const lines:string[]=[];
  for(let i=0;i<content.length&&line<=maxLines&&i<maxBytes;){
    const end=content.indexOf("\n",i),stop=end<0?content.length:end;
    lines.push(content.slice(i,stop).replace(/\r$/,""));
    if(end<0)break;
    i=end+1;line++;
  }
  const winLen=Math.min(needleLines.length,20);
  for(let i=0;i<lines.length;i++){
    const cand=lines[i]!.trim();
    if(cand===first){
      const start=Math.max(0,i-firstIdx);
      const actualBlock=lines.slice(start,start+winLen).join("\n");
      const diff=inlineCharDiff(normNeedle.slice(0,400),actualBlock.slice(0,400));
      return ` Similar block at line ${start+1}; diff: ${diff} (no fuzzy replacement was applied).`;
    }
    if(first.length>=6&&first.length<=240&&Math.abs(cand.length-first.length)<=Math.max(6,Math.floor(first.length*0.4))){
      const maxDist=Math.max(4,Math.floor(Math.max(first.length,cand.length)*0.35));
      const d=boundedEditDistance(first,cand,maxDist);
      if(d<maxDist){
        const sim=Math.round((1-d/Math.max(first.length,cand.length,1))*100);
        if(sim>bestSim){
          bestSim=sim;bestLine=Math.max(0,i-firstIdx)+1;
          bestActual=lines.slice(Math.max(0,i-firstIdx),Math.max(0,i-firstIdx)+winLen).join("\n");
        }
      }
    }
  }
  if(!bestLine)return "";
  const diff=inlineCharDiff(normNeedle.slice(0,400),bestActual.slice(0,400));
  return ` Closest match (${bestSim}% similarity on anchor line) near line ${bestLine}; diff: ${diff} Re-read surrounding lines; no fuzzy replacement was applied.`;
}
function editContextSnippet(oldContent:string,nextContent:string,needle:string,replacement:string,contextLines=4):string{
  const normOld=oldContent.replace(/\r\n/g,"\n");
  const normNext=nextContent.replace(/\r\n/g,"\n");
  const lines=normNext.split("\n");
  const normRep=replacement.replace(/\r\n/g,"\n");
  const normNeedle=needle.replace(/\r\n/g,"\n");
  const pos=normRep?normNext.indexOf(normRep):normOld.indexOf(normNeedle);
  const src=normRep?normNext:normOld;
  const startLine=pos>=0?src.slice(0,pos).split("\n").length-1:0;
  const repLines=Math.max(1,normRep?normRep.split("\n").length:1);
  const from=Math.max(0,startLine-contextLines);
  const to=Math.min(lines.length,startLine+repLines+contextLines);
  return lines.slice(from,to).map((l,i)=>`${from+i+1}: ${l}`).join("\n").slice(0,3000);
}
export async function change(path: string, op: "create"|"replace"|"append"|"edit", content: string,
  hash?:string, find?:string, expected=1, signal?:AbortSignal, edits?:{old_text:string;new_text:string;expected:number}[], preview=false, includeDiff=false) {
  const p=file(path);
  return guard([dirname(p)], async () => {
    let old="";
    let next=content;
    let encoding:TextEncoding="utf-8";
    let originalHash:string|undefined,originalStamp:string|undefined;
    let firstEdit:{old_text:string;new_text:string}|undefined;
    signal?.throwIfAborted();
    if (op !== "create") {
      const {b,stamp}=await bytes(p,0,maxEdit,true,undefined,signal);
      originalHash=sha(b);
      originalStamp=stamp;
      encoding=detectBomEncoding(b);
      if (hash && originalHash!==hash) reject("File changed. Read it again.");
      old=decode(b,encoding);
      if (op==="replace" && !hash) reject("Supply sha256 from a full read to replace.");
      if (op==="append") next=old+content;
      if (op==="edit") {
        next=old;
        const blocks=edits??[{old_text:find??"",new_text:content,expected}];
        firstEdit=blocks[0];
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
    const data=encodeText(next,encoding);
    if (data.length>maxEdit || (encoding==="utf-8" && data.includes(0))) reject("Content too large or binary.");
    if(preview){
      const changed=sha(data)!==originalHash;
      const diffResult=includeDiff&&changed&&op!=="create"?computeUnifiedDiff(old,next,path,path+" (proposed)",3,12000):undefined;
      return {path,bytes:data.length,sha256:sha(data),preview:true,changed,...(encoding!=="utf-8"?{encoding}:{}),...(diffResult?{added:diffResult.added,removed:diffResult.removed,diff:diffResult.diff,diffTruncated:diffResult.truncated}:{})};
    }
    const temp=join(dirname(p),".private-pc-"+randomUUID());
    const h=await open(temp,"wx");
    try {
      try { await h.writeFile(data); await h.sync(); } finally { await h.close(); }
      signal?.throwIfAborted();
      if (op==="create") await link(temp,p);
      else {
        if(stampOf(await checked(p))!==originalStamp)reject("File changed during edit. Read it again.");
        signal?.throwIfAborted();
        await renameWithRetry(temp,p);
      }
    } finally { await unlink(temp).catch(()=>{}); }
    return {path,bytes:data.length,sha256:sha(data),...(encoding!=="utf-8"?{encoding}:{}),...(op==="edit"&&firstEdit?{context:editContextSnippet(old,next,firstEdit.old_text,firstEdit.new_text)}:{})};
  },signal);
}
type Mover=(p:string,to:string,directory:boolean,signal?:AbortSignal)=>Promise<void>;
// .NET Framework File.Move/Directory.Move fail atomically with IOException if
// the destination already exists, avoiding PowerShell startup (~320 ms).
const encodeMoveLine=(p:string,to:string,directory:boolean)=>
  (directory?"1":"0")+"|"+Buffer.from(p,"utf8").toString("base64")+"|"+Buffer.from(to,"utf8").toString("base64")+"\n";
function batchMover(signal?:AbortSignal):{move:Mover;close:()=>void}{
  const child=spawn(helper,["move-stream"],{windowsHide:true,signal});
  const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  child.stderr.resume();child.stdin.on("error",()=>{});child.on("error",()=>{});
  return {
    move:async(p,to,directory,itemSignal)=>{
      itemSignal?.throwIfAborted();
      if(!child.stdin.writable)reject("Windows could not move this item.");
      const cancel=()=>child.kill();
      const timer=setTimeout(cancel,10000);
      itemSignal?.addEventListener("abort",cancel,{once:true});
      try{
        child.stdin.write(encodeMoveLine(p,to,directory));
        const reply=await lines.next();
        itemSignal?.throwIfAborted();
        if(reply.done)reject("Windows could not move this item.");
        const code=reply.value.trim();
        if(code==="3")reject("Move could not complete without overwriting. Check destination, locks and volume.");
        if(code!=="0")reject("Windows could not move this item.");
      }finally{clearTimeout(timer);itemSignal?.removeEventListener("abort",cancel);}
    },
    close:()=>{
      try{child.stdin.end();}catch{}
      try{if(child.exitCode===null&&child.signalCode===null&&!child.stdin.writable)child.kill();}catch{}
    }
  };
}
async function moveNoReplace(p:string,to:string,directory:boolean,signal?:AbortSignal) {
  const mover=batchMover(signal);
  try{await mover.move(p,to,directory,signal);}
  finally{mover.close();}
}
export type FileEdits={path:string;sha256:string;edits:{old_text:string;new_text:string;expected:number}[]};
export async function editFiles(files:FileEdits[],apply:boolean,signal:AbortSignal){
  const names=files.map(item=>file(item.path).toLowerCase());
  if(new Set(names).size!==names.length)reject("Duplicate file in batch.");
  const previews=[];
  // Validate every expected hash and replacement count before writing any file.
  for(const item of files){
    signal.throwIfAborted();
    try{previews.push(await change(item.path,"edit","",item.sha256,undefined,1,signal,item.edits,true,!apply));}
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
      if(!("changed" in previews[index]!)||!previews[index]!.changed){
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
export async function makeTree(path:string,signal:AbortSignal){
  const target=file(path.replace(/[\\/]+$/,""));
  const pending:string[]=[];
  let dir=target;
  while(await missing(dir)){
    signal.throwIfAborted();
    if(dirname(dir)===dir)reject("Destination drive unavailable.");
    if(!isUnrestricted() && basename(dir).startsWith(".")&&!ordinaryHiddenDirectory(basename(dir)))reject("Protected folder name.");
    pending.push(dir);dir=dirname(dir);
  }
  const reader=directoryReader(signal);
  try{
    let count=0;
    await reader.use(dir,async()=>{if(!(await checked(dir)).isDirectory())reject("A file blocks the folder path.");});
    for(const folder of pending.reverse()){
      await reader.use(dirname(folder),async()=>{
        signal.throwIfAborted();
        try{await mkdir(folder);count++;}
        catch(e:any){if(e.code!=="EEXIST"||!(await checked(folder)).isDirectory())throw e;}
      });
    }
    return {path,createdCount:count,alreadyExists:count===0};
  }finally{reader.close();}
}
export async function organize(path:string, destination?:string,signal?:AbortSignal,mover:Mover=moveNoReplace) {
  const p=file(path);
  const to=destination ? file(destination) : null;
  if(!to && !isUnrestricted() && basename(p).startsWith(".")&&!ordinaryHiddenDirectory(basename(p)))reject("Hidden directory creation is protected.");
  return guard([dirname(p),...(to?[dirname(to)]:[])], async()=>{
    signal?.throwIfAborted();
    if (!to) { await mkdir(p); return {created:path}; }
    const s=await checked(p);
    if(s.isDirectory() && p.slice(0,2).toLowerCase()!==to.slice(0,2).toLowerCase())reject("Cross-drive directory moves are not supported. Use a reviewed operation.");
    if(s.isDirectory() && !isUnrestricted() && basename(to).startsWith(".")&&!ordinaryHiddenDirectory(basename(to)))reject("Hidden directory creation is protected.");
    if (!(await missing(to))) reject("Destination exists.");
    await mover(p,to,s.isDirectory(),signal);
    return {moved:path,destination};
  },signal);
}

function canSkipDirectory(error:unknown){
  return error instanceof DirectoryUnavailable ||
    ["ENOENT","EACCES","EPERM","ENOTDIR","EBUSY"].includes((error as NodeJS.ErrnoException)?.code??"");
}

function formatBytesCompact(n:number){
  if(n<1024)return n+"B";
  if(n<1024*1024)return (n/1024).toFixed(1).replace(/\.0$/,"")+"KB";
  if(n<1024*1024*1024)return (n/(1024*1024)).toFixed(1).replace(/\.0$/,"")+"MB";
  return (n/(1024*1024*1024)).toFixed(1).replace(/\.0$/,"")+"GB";
}
export async function browse(path:string, query:string|undefined, contents:boolean, recursive:boolean,
  offset:number, limit:number, signal:AbortSignal,maxDepth?:number,excludeDirectories?:string[]) {
  const initial=file(path,true);
  const dirs=[{dir:initial,depth:0}];
  const excluded=new Set(excludeDirectories?.map(v=>v.toLowerCase())??[]);
  let skipped=0, seen=0, scanned=0;
  const results:object[]=[];
  const needle=query?.toLowerCase();
  const deadline=Date.now()+18000;
  let responseCost=0, pageFull=false, truncated=false;
  const add=(row:object)=>{
    if(seen<offset){seen++;return;}
    if(results.length>=limit){pageFull=true;return;}
    const encoded=JSON.stringify(row),cost=Math.max(encoded.length,Buffer.byteLength(encoded))+1;
    if(responseCost+cost>90000){pageFull=true;return;}
    responseCost+=cost;
    seen++;results.push(row);
  };
  const reader=directoryReader(signal);
  try{
    for(let index=0;index<dirs.length;index++){
      const {dir,depth}=dirs[index]!;
      const more=await reader.use(dir, async()=>{
        signal.throwIfAborted();
        await checked(dir);
        const entryQueue:{name:string;p:string}[]=[];
        const drainEntries=async()=>{
          if(!entryQueue.length)return false;
          const items=entryQueue.splice(0);
          const stats=await Promise.allSettled(items.map(item=>checked(item.p)));
          for(let i=0;i<stats.length;i++){
            signal.throwIfAborted();
            const res=stats[i]!;
            if(res.status==="rejected"){skipped++;continue;}
            const s=res.value;
            const {name,p}=items[i]!;
            if((recursive||maxDepth!==undefined)&&depth+1<(maxDepth??Infinity)&&s.isDirectory())dirs.push({dir:p,depth:depth+1});
            if(!needle||name.toLowerCase().includes(needle))add({path:name,folder:s.isDirectory(),bytes:Number(s.size),modified:s.mtime.toISOString()});
            if(pageFull)return true;
          }
          return false;
        };
        for await (const entry of await opendir(dir,{bufferSize:128})) {
          signal.throwIfAborted();
          if (++scanned>50000 || Date.now()>deadline) {truncated=true;return true;}
          if (entry.isSymbolicLink()) {skipped++;continue;}
          if (entry.isDirectory() && excluded.has(entry.name.toLowerCase())) continue;
          try {
            const name=workspacePath(join(dir,entry.name));
            // Skip stat/realpath for non-matching files during name-only queries.
            if (!contents && needle && entry.isFile() && !name.toLowerCase().includes(needle)) continue;
            const p=file(name,true);
            if (!contents) {
              entryQueue.push({name,p});
              if(entryQueue.length>=32 && await drainEntries())return true;
              continue;
            }
            const s=await checked(p);
            if ((recursive||maxDepth!==undefined) && depth+1<(maxDepth??Infinity) && s.isDirectory()) dirs.push({dir:p,depth:depth+1});
            if (s.isFile() && needle) {
              const {b}=await bytes(p,0,maxEdit,true,s,signal,true);
              const lines=decode(b).split(/\r?\n/);
              for (let i=0;i<lines.length;i++) {
                if (lines[i]!.toLowerCase().includes(needle)) add({path:name,line:i+1,text:lines[i]!.slice(0,350)});
                if (pageFull) break;
              }
            }
          } catch(e) { if(signal.aborted)throw e; skipped++; }
          if (pageFull) return true;
        }
        return drainEntries();
      }).catch(e=>{
        if(signal.aborted||dir===initial||!canSkipDirectory(e))throw e;
        skipped++;
        return false;
      });
      if (more) return {results,next:truncated&&seen===offset?null:seen,skipped,scanned,complete:false,...(truncated?{truncated:true,note:"Scan hit its limit before finishing. Narrow the path or use start_search for persistent large-tree searches."}:{})};
    }
    return {results,next:null,skipped,scanned,complete:true};
  }finally{reader.close();}
}
// Compact indented directory tree summary; skips excluded folders without statting their contents.
export async function directoryTree(path:string,maxDepth:number,maxEntries:number,excludeDirectories:string[]|undefined,signal:AbortSignal){
  const initial=file(path,true);
  const excluded=new Set((excludeDirectories??["node_modules",".git","dist","build","__pycache__"]).map(v=>v.toLowerCase()));
  const lines:string[]=[workspacePath(initial)];
  let skipped=0,scanned=0,truncated=false,cost=lines[0]!.length;
  const deadline=Date.now()+18000;
  const reader=directoryReader(signal);
  async function walk(dir:string,prefix:string,depth:number){
    if(depth>=maxDepth||truncated)return;
    const entries:{name:string;full:string;isDir:boolean;size:number}[]=[];
    await reader.use(dir,async()=>{
      signal.throwIfAborted();
      await checked(dir);
      const pending:{name:string;full:string}[]=[];
      const flush=async()=>{
        if(!pending.length)return;
        const batch=pending.splice(0);
        const stats=await Promise.allSettled(batch.map(item=>checked(item.full)));
        for(let i=0;i<stats.length;i++){
          const st=stats[i]!;
          if(st.status==="rejected"){skipped++;continue;}
          entries.push({name:batch[i]!.name,full:batch[i]!.full,isDir:st.value.isDirectory(),size:Number(st.value.size)});
        }
      };
      for await (const entry of await opendir(dir,{bufferSize:128})){
        signal.throwIfAborted();
        if(++scanned>50000||Date.now()>deadline){truncated=true;break;}
        if(entry.isSymbolicLink()){skipped++;continue;}
        if(entry.isDirectory()&&excluded.has(entry.name.toLowerCase()))continue;
        try{
          const full=file(workspacePath(join(dir,entry.name)),true);
          pending.push({name:entry.name,full});
          if(pending.length>=32)await flush();
        }catch{skipped++;}
      }
      await flush();
    }).catch(e=>{
      if(signal.aborted||dir===initial||!canSkipDirectory(e))throw e;
      skipped++;
    });
    entries.sort((a,b)=>(a.isDir===b.isDir?a.name.localeCompare(b.name):a.isDir?-1:1));
    for(const [i,item] of entries.entries()){
      if(lines.length>=maxEntries+1){truncated=true;break;}
      const last=i===entries.length-1;
      const line=prefix+(last?"└─ ":"├─ ")+item.name+(item.isDir?"/":" ("+formatBytesCompact(item.size)+")");
      if(cost+line.length+1>85000){truncated=true;break;}
      cost+=line.length+1;
      lines.push(line);
      if(item.isDir&&depth+1<maxDepth){
        await walk(item.full,prefix+(last?"   ":"│  "),depth+1);
        if(truncated)break;
      }
    }
  }
  try{await walk(initial,"",0);}finally{reader.close();}
  return {path:workspacePath(initial),tree:lines.join("\n"),entries:lines.length-1,scanned,skipped,truncated,
    excluded:[...excluded]};
}


// Binary operations use the same guarded path and handle validation as text.
export async function binary(path:string, offset:number, length:number, whole=false, signal?:AbortSignal) {
  const p=file(path);
  return guard([dirname(p)],()=>bytes(p,offset,length,whole,undefined,signal),signal);
}
async function hashRegular(p:string,path:string,prior?:Awaited<ReturnType<typeof checked>>,signal?:AbortSignal){
  const s=prior??await checked(p);
  if(!s.isFile()) reject("Expected a regular file.");
  const h=await open(p,"r");
  try {
    const now=await h.stat({bigint:true});
    if(now.ino!==s.ino || now.dev!==s.dev || (!isUnrestricted() && now.nlink!==1n)) reject("File changed or linked.");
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
    if(end.size!==now.size || end.mtimeNs!==now.mtimeNs || end.ctimeNs!==now.ctimeNs || (!isUnrestricted() && end.nlink!==1n)) reject("File changed during hashing.");
    return {path,bytes:Number(now.size),sha256:hash.digest("hex"),stamp:stampOf(end)};
  } finally {await h.close();}
}
export async function digest(path:string,signal?:AbortSignal) {
  signal?.throwIfAborted();
  const p=file(path);
  return guard([dirname(p)],()=>hashRegular(p,path,undefined,signal),signal);
}
export async function putBinary(path:string,data:Buffer,expected?:string,signal?:AbortSignal,maxBytes=maxEdit) {
  const p=file(path);
  if(data.length>maxBytes) reject("File exceeds editing limit.");
  return guard([dirname(p)],async()=>{
    signal?.throwIfAborted();
    let originalStamp:string|undefined;
    if(expected) {
      const current=await hashRegular(p,path,undefined,signal);
      if(current.sha256!==expected) reject("File changed. Read it again.");
      originalStamp=current.stamp;
    } else if(!(await missing(p))) reject("Destination exists. Supply current SHA-256 to replace.");
    const temp=join(dirname(p),".private-pc-"+randomUUID());
    const h=await open(temp,"wx");
    try {
      try {await h.writeFile(data);await h.sync();} finally {await h.close();}
      signal?.throwIfAborted();
      if(expected) {
        if(stampOf(await checked(p))!==originalStamp) reject("File changed during edit.");
        signal?.throwIfAborted();
        await renameWithRetry(temp,p);
      } else await link(temp,p);
    } finally {await unlink(temp).catch(()=>{});}
    return {path,bytes:data.length,sha256:sha(data)};
  },signal);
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
      if(stampOf(now)!==stampOf(original)||(!isUnrestricted() && now.nlink!==1n))reject("File changed or linked.");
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
      if(stampOf(after)!==stampOf(now)||(!isUnrestricted() && after.nlink!==1n))reject("Source changed during copy.");
      signal?.throwIfAborted();
      await link(temp,target);
      return {path:destination,bytes:size,sha256:hash.digest("hex")};
    }finally{
      await output?.close().catch(()=>{});
      try{await input.close();}finally{if(created)await unlink(temp).catch(()=>{});}
    }
  },signal);
}
async function sendToRecycleBin(absPaths:string[],isDirectory:boolean,signal?:AbortSignal){
  const script='$ErrorActionPreference="Stop"; Add-Type -AssemblyName Microsoft.VisualBasic; $data=[Console]::In.ReadToEnd()|ConvertFrom-Json; foreach($p in @($data.paths)){ if($data.dir){ [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($p,[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin) } else { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($p,[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin) } }; "ok"';
  await new Promise<void>((resolve,fail)=>{
    const child=spawn(resolvePowerShell(env),["-NoLogo","-NoProfile","-NonInteractive","-Command",script],{
      env,windowsHide:true,signal:signal?AbortSignal.any([signal,AbortSignal.timeout(20000)]):AbortSignal.timeout(20000)
    });
    let out="";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data",(s:string)=>{out+=s;if(out.length>4000){child.kill();fail(new Refusal("Recycle Bin helper returned unexpected output."));}});
    child.stderr.resume();
    child.stdin.on("error",()=>{});
    child.on("error",fail);
    child.on("close",code=>{if(code===0&&out.trim()==="ok")resolve();else fail(new Refusal("Could not move item to the Windows Recycle Bin."));});
    child.stdin.end(JSON.stringify({paths:absPaths,dir:isDirectory}));
  }).catch(e=>{
    signal?.throwIfAborted();
    if(e instanceof Refusal)throw e;
    reject("Could not move item to the Windows Recycle Bin.");
  });
}
export async function removeRegular(path:string,expected:string,signal?:AbortSignal,mode:"permanent"|"recycle"="permanent") {
  const p=file(path);
  return guard([dirname(p)],async()=>{
    const current=await hashRegular(p,path,undefined,signal);
    if(current.sha256!==expected) reject("File changed.");
    if(stampOf(await checked(p))!==current.stamp)reject("File changed before deletion.");
    signal?.throwIfAborted();
    if(mode==="recycle"){
      await sendToRecycleBin([p],false,signal);
      return {removed:path,mode:"recycle"};
    }
    await unlink(p);
    return {removed:path};
  },signal);
}
export async function removeBatch(items:{path:string;sha256:string}[],signal:AbortSignal,mode:"permanent"|"recycle"="permanent"){
  const seen=new Set<string>();
  for(const item of items){
    const key=file(item.path).toLowerCase();
    if(seen.has(key))reject("Duplicate file in deletion batch.");
    seen.add(key);
  }
  const completed:object[]=[];
  for(const [index,item] of items.entries()){
    signal.throwIfAborted();
    try{
      completed.push({index,...await removeRegular(item.path,item.sha256,signal,mode)});
    }catch(e){
      signal.throwIfAborted();
      return {status:"partial_or_failed",completed,failedIndex:index,failedPath:item.path,error:fileError(e),unattempted:items.length-index-1,
        note:mode==="recycle"?"Earlier items were moved to the Recycle Bin. Verify the failed file's hash before retrying.":"Earlier deletions are permanent. Verify the failed file's hash before retrying."};
    }
  }
  return {status:"completed",completed};
}
export async function removeDirectory(path:string,recursive:boolean,mode:"recycle"|"permanent",signal:AbortSignal){
  const trimmed=path.replace(/[\\/]+$/,"");
  if(!trimmed||trimmed==="."||/^[A-Za-z]:$/.test(trimmed))reject("Cannot remove workspace or drive roots.");
  const p=file(trimmed,true);
  if(p.toLowerCase()===root.toLowerCase()||dirname(p).toLowerCase()===p.toLowerCase())reject("Cannot remove workspace or drive roots.");
  if(!isUnrestricted()){
    const parent=file(trimmed,false);
    if(parent.toLowerCase()!==p.toLowerCase())reject("Cannot remove protected root folder.");
  }
  if(recursive&&mode==="permanent"&&!isUnrestricted())reject("Recursive directory removal must use mode=recycle outside Unrestricted mode.");
  return guard([dirname(p)],async()=>{
    const st=await checked(p);
    if(!st.isDirectory())reject("Expected a directory.");
    const entries=await readdir(p);
    if(!recursive){
      if(entries.length>0)reject("Directory is not empty. Set recursive=true with mode=recycle to move it to the Recycle Bin.");
      signal.throwIfAborted();
      if(mode==="recycle"){
        await sendToRecycleBin([p],true,signal);
        return {removed:path,recursive:false,mode:"recycle"};
      }
      await rmdir(p);
      return {removed:path,recursive:false,mode:"permanent"};
    }
    let inspected=0;
    const queue=[p];
    while(queue.length){
      signal.throwIfAborted();
      const dir=queue.pop()!;
      const children=await readdir(dir,{withFileTypes:true});
      for(const child of children){
        if(++inspected>1000)reject("Directory contains more than 1000 entries. Remove subdirectories first.");
        const full=join(dir,child.name);
        if(child.isSymbolicLink())reject("Directory contains a symbolic link or junction; refused for safety.");
        if(!isUnrestricted()){
          file(workspacePath(full),child.isDirectory());
        }
        if(child.isDirectory())queue.push(full);
      }
    }
    signal.throwIfAborted();
    if(mode==="recycle"){
      await sendToRecycleBin([p],true,signal);
      return {removed:path,recursive:true,entries:inspected,mode:"recycle"};
    }
    await rm(p,{recursive:true});
    return {removed:path,recursive:true,entries:inspected,mode:"permanent"};
  },signal);
}
export type ReplaceInFilesOptions={
  path:string;query:string;replacement:string;regex?:boolean;case_sensitive?:boolean;
  extensions?:string[];globs?:string[];exclude_globs?:string[];exclude_directories?:string[];
  include_hidden?:boolean;max_file_mib?:number;max_files?:number;apply?:boolean;
  expected_files?:{path:string;sha256:string}[];
};
function applyTextReplacement(text:string,query:string,replacement:string,useRegex:boolean,caseSensitive:boolean){
  let count=0;
  if(!useRegex){
    if(caseSensitive){
      const parts=text.split(query);
      count=parts.length-1;
      return {count,next:count?parts.join(replacement):text};
    }
    const escaped=query.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
    const rx=new RegExp(escaped,"gi");
    const next=text.replace(rx,()=>{count++;return replacement;});
    return {count,next};
  }
  const countRx=new RegExp(query,caseSensitive?"g":"gi");
  let m:RegExpExecArray|null;
  while((m=countRx.exec(text))!==null){
    if(m[0].length===0)reject("Zero-length regex matches are refused for replacement.");
    count++;
  }
  if(count===0)return {count:0,next:text};
  return {count,next:text.replace(new RegExp(query,caseSensitive?"g":"gi"),replacement)};
}
export async function replaceInFiles(opts:ReplaceInFilesOptions,signal:AbortSignal){
  const maxFileBytes=Math.min(maxEdit,(opts.max_file_mib??2)*1024*1024);
  const maxFiles=Math.min(50,Math.max(1,opts.max_files??25));
  const useRegex=opts.regex===true;
  const caseSensitive=opts.case_sensitive===true;
  if(useRegex){
    try{new RegExp(opts.query,caseSensitive?"g":"gi");}
    catch{reject("Invalid regular expression.");}
  }
  const apply=opts.apply===true;
  if(apply){
    if(!opts.expected_files?.length)reject("apply=true requires expected_files from a preview.");
    if(opts.expected_files.length>maxFiles)reject("expected_files exceeds max_files limit.");
    const seen=new Set<string>();
    const targets=opts.expected_files.map(item=>{
      const p=file(item.path);
      const key=p.toLowerCase();
      if(seen.has(key))reject("Duplicate file in expected_files.");
      seen.add(key);
      return {...item,p};
    });
    const dirs=targets.map(t=>dirname(t.p));
    return guard(dirs,async()=>{
      const staged:{path:string;p:string;stamp:string;encoding:TextEncoding;data:Buffer;replacements:number}[]=[];
      let totalReplacements=0,stagedBytes=0;
      const maxStagedBytes=32*1024*1024;
      for(const t of targets){
        signal.throwIfAborted();
        const {b,stamp}=await bytes(t.p,0,maxFileBytes,true,undefined,signal);
        if(sha(b)!==t.sha256)reject("File changed since preview: "+t.path+". No files were modified.");
        const encoding=detectBomEncoding(b);
        const text=decode(b,encoding);
        const {count,next}=applyTextReplacement(text,opts.query,opts.replacement,useRegex,caseSensitive);
        if(count===0)continue;
        const data=encodeText(next,encoding);
        if(data.length>maxEdit)reject("Replaced file exceeds editing limit: "+t.path+". No files were modified.");
        stagedBytes+=data.length;
        if(stagedBytes>maxStagedBytes)reject("Combined replacement size exceeds 32 MiB. Split into smaller batches; no files were modified.");
        staged.push({path:t.path,p:t.p,stamp,encoding,data,replacements:count});
        totalReplacements+=count;
      }
      const committed:object[]=[];
      for(const [index,item] of staged.entries()){
        signal.throwIfAborted();
        const temp=join(dirname(item.p),".private-pc-"+randomUUID());
        try{
          const h=await open(temp,"wx");
          try{await h.writeFile(item.data);await h.sync();}finally{await h.close();}
          if(stampOf(await checked(item.p))!==item.stamp)reject("File changed during write.");
          await renameWithRetry(temp,item.p);
          committed.push({path:item.path,sha256:sha(item.data),replacements:item.replacements,...(item.encoding!=="utf-8"?{encoding:item.encoding}:{})});
        }catch(e){
          await unlink(temp).catch(()=>{});
          return {status:"partial_or_failed",committed,failedPath:item.path,remaining:staged.slice(index+1).map(x=>x.path),
            error:fileError(e),note:"Earlier commits are preserved. Inspect the failed file before retrying."};
        }
      }
      return {status:"completed",totalFiles:committed.length,totalReplacements,committed};
    },signal);
  }
  const stats:ScanStats={scanned:0,skipped:0,oversize:0};
  const jsOnlyRegex=useRegex&&/\(\?<[=!]|\\[1-9]|\(\?[=!]/.test(opts.query);
  const candidatePaths:string[]=[];
  const seenCandidates=new Set<string>();
  const scanCap=jsOnlyRegex?Math.min(500,maxFiles*10):maxFiles;
  const complete=await scanMatches(opts.path,jsOnlyRegex?".":opts.query,!jsOnlyRegex,signal,stats,{
    extensions:opts.extensions,globs:opts.globs,excludeGlobs:opts.exclude_globs,excludeDirectories:opts.exclude_directories,
    caseSensitive,regex:useRegex,includeHidden:opts.include_hidden,maxFileMiB:opts.max_file_mib??2,resultLimit:3000
  },row=>{
    const hitPath=(row as {path?:string}).path;
    if(typeof hitPath!=="string")return true;
    const key=hitPath.toLowerCase();
    if(seenCandidates.has(key))return true;
    seenCandidates.add(key);
    candidatePaths.push(hitPath);
    return candidatePaths.length<scanCap;
  });
  const previews:object[]=[];
  const expected_files:{path:string;sha256:string}[]=[];
  let totalReplacements=0,diffBudget=70000,truncated=!complete;
  for(const relPath of candidatePaths){
    if(previews.length>=maxFiles){truncated=true;break;}
    signal.throwIfAborted();
    const p=file(relPath);
    const loaded=await guard([dirname(p)],async()=>{
      const {b}=await bytes(p,0,maxFileBytes,true,undefined,signal);
      const encoding=detectBomEncoding(b);
      return {b,encoding,text:decode(b,encoding)};
    },signal).catch(()=>undefined);
    if(!loaded)continue;
    const {count,next}=applyTextReplacement(loaded.text,opts.query,opts.replacement,useRegex,caseSensitive);
    if(count===0)continue;
    const hash=sha(loaded.b);
    const diffBudgetHere=Math.max(0,Math.min(8000,diffBudget));
    const diffInfo=diffBudgetHere>0?computeUnifiedDiff(loaded.text,next,relPath,relPath,2,diffBudgetHere):{diff:"",truncated:true};
    diffBudget-=diffInfo.diff.length;
    totalReplacements+=count;
    expected_files.push({path:relPath,sha256:hash});
    previews.push({path:relPath,sha256:hash,...(loaded.encoding!=="utf-8"?{encoding:loaded.encoding}:{}),replacements:count,diff:diffInfo.diff,...(diffInfo.truncated?{truncatedDiff:true}:{})});
  }
  return {status:"preview",totalFiles:previews.length,totalReplacements,truncated,files:previews,expected_files,
    note:"No files changed. Re-call with apply=true and expected_files to commit atomically per file."};
}
type DiffOp={kind:"="|"-"|"+";line:string;oldNo:number;newNo:number};
// Myers O(ND) diff keeps memory/time linear in edit distance for large files with localized changes.
function myersDiff(midA:string[],midB:string[],prefix:number,maxD=2000):DiffOp[]|null{
  const n=midA.length,m=midB.length,max=n+m;
  const limit=Math.min(max,maxD);
  const offset=limit;
  const trace:Int32Array[]=[];
  const v=new Int32Array(2*limit+1);
  let foundD=-1;
  for(let d=0;d<=limit;d++){
    // Keep only the active [-d, d] diagonal band to avoid O(d * maxD) memory churn.
    trace.push(v.slice(offset-d,offset+d+1));
    for(let k=-d;k<=d;k+=2){
      let x:number;
      if(k===-d||(k!==d&&v[offset+k-1]!<v[offset+k+1]!))x=v[offset+k+1]!;
      else x=v[offset+k-1]!+1;
      let y=x-k;
      while(x<n&&y<m&&midA[x]===midB[y]){x++;y++;}
      v[offset+k]=x;
      if(x>=n&&y>=m){foundD=d;break;}
    }
    if(foundD>=0)break;
  }
  if(foundD<0)return null;
  const ops:DiffOp[]=[];
  let x=n,y=m;
  for(let d=foundD;d>0;d--){
    const prev=trace[d]!;
    const k=x-y;
    const prevK=(k===-d||(k!==d&&prev[d+k-1]!<prev[d+k+1]!))?k+1:k-1;
    const prevX=prev[d+prevK]!;
    const prevY=prevX-prevK;
    while(x>prevX&&y>prevY){
      x--;y--;
      ops.push({kind:"=",line:midA[x]!,oldNo:prefix+x+1,newNo:prefix+y+1});
    }
    if(x===prevX){
      y--;
      ops.push({kind:"+",line:midB[y]!,oldNo:prefix+x+1,newNo:prefix+y+1});
    }else{
      x--;
      ops.push({kind:"-",line:midA[x]!,oldNo:prefix+x+1,newNo:prefix+y+1});
    }
  }
  while(x>0&&y>0){
    x--;y--;
    ops.push({kind:"=",line:midA[x]!,oldNo:prefix+x+1,newNo:prefix+y+1});
  }
  ops.reverse();
  return ops;
}
export function computeUnifiedDiff(textA:string,textB:string,labelA:string,labelB:string,contextLines=3,maxOutputChars=80000){
  const linesA=textA.replace(/\r\n/g,"\n").split("\n");
  const linesB=textB.replace(/\r\n/g,"\n").split("\n");
  let prefix=0;
  const minLen=Math.min(linesA.length,linesB.length);
  while(prefix<minLen&&linesA[prefix]===linesB[prefix])prefix++;
  let suffix=0;
  while(suffix<minLen-prefix&&linesA[linesA.length-1-suffix]===linesB[linesB.length-1-suffix])suffix++;
  const midA=linesA.slice(prefix,linesA.length-suffix);
  const midB=linesB.slice(prefix,linesB.length-suffix);
  if(midA.length===0&&midB.length===0){
    return {changed:true,lineEndingOnly:true,added:0,removed:0,truncated:false,diff:""};
  }
  let ops:DiffOp[]|null=myersDiff(midA,midB,prefix,2000);
  let truncated=false,cellTruncated=false;
  if(!ops){
    truncated=true;
    cellTruncated=true;
    ops=[];
    for(let i=0;i<Math.min(midA.length,500);i++)ops.push({kind:"-",line:midA[i]!,oldNo:prefix+i+1,newNo:prefix+1});
    for(let j=0;j<Math.min(midB.length,500);j++)ops.push({kind:"+",line:midB[j]!,oldNo:prefix+1,newNo:prefix+j+1});
  }
  const fullOps:DiffOp[]=[];
  const lead=Math.min(prefix,contextLines);
  for(let k=prefix-lead;k<prefix;k++)fullOps.push({kind:"=",line:linesA[k]!,oldNo:k+1,newNo:k+1});
  fullOps.push(...ops);
  if(!cellTruncated){
    const trail=Math.min(suffix,contextLines);
    for(let k=0;k<trail;k++)fullOps.push({kind:"=",line:linesA[linesA.length-suffix+k]!,oldNo:linesA.length-suffix+k+1,newNo:linesB.length-suffix+k+1});
  }
  let added=0,removed=0;
  for(const op of fullOps){if(op.kind==="+")added++;else if(op.kind==="-")removed++;}
  const diffLines:string[]=["--- "+labelA,"+++ "+labelB];
  let idx=0,size=diffLines.join("\n").length;
  while(idx<fullOps.length){
    while(idx<fullOps.length&&fullOps[idx]!.kind==="=")idx++;
    if(idx>=fullOps.length)break;
    const start=Math.max(0,idx-contextLines);
    let end=idx,lastChange=idx;
    while(end<fullOps.length){
      if(fullOps[end]!.kind!=="=")lastChange=end;
      else if(end-lastChange>contextLines*2)break;
      end++;
    }
    const stop=Math.min(fullOps.length,lastChange+contextLines+1);
    const slice=fullOps.slice(start,stop);
    const oldStart=slice[0]!.oldNo,newStart=slice[0]!.newNo;
    const oldLen=slice.filter(o=>o.kind!=="+").length;
    const newLen=slice.filter(o=>o.kind!=="-").length;
    const header=`@@ -${oldStart},${oldLen} +${newStart},${newLen} @@`;
    diffLines.push(header);size+=header.length+1;
    for(const o of slice){
      const row=(o.kind==="="?" ":o.kind)+o.line;
      if(size+row.length+1>maxOutputChars){truncated=true;break;}
      diffLines.push(row);size+=row.length+1;
    }
    if(truncated)break;
    idx=stop;
  }
  return {changed:true,added,removed,truncated,diff:diffLines.join("\n")};
}
// Bounded unified diff between two authorized UTF-8/UTF-16 files (or a file vs proposed content).
export async function diffFiles(pathA:string,otherPath:string|undefined,proposedContent:string|undefined,contextLines=3,signal?:AbortSignal){
  if((otherPath===undefined)===(proposedContent===undefined))reject("Provide either other_path or content, not both.");
  const readOne=async(p:string)=>{
    const {b}=await bytes(p,0,maxEdit,true,undefined,signal);
    return {text:decode(b),sha256:sha(b)};
  };
  const pA=file(pathA);
  let a:{text:string;sha256:string},b:{text:string;sha256:string};
  if(otherPath!==undefined){
    const pB=file(otherPath);
    [a,b]=await guard([dirname(pA),dirname(pB)],()=>Promise.all([readOne(pA),readOne(pB)]),signal);
  }else{
    a=await guard([dirname(pA)],()=>readOne(pA),signal);
    b={text:proposedContent!,sha256:sha(Buffer.from(proposedContent!,"utf8"))};
  }
  if(a.sha256===b.sha256)return {path:pathA,...(otherPath?{otherPath}:{}),sha256:a.sha256,otherSha256:b.sha256,changed:false,added:0,removed:0,truncated:false,diff:""};
  const result=computeUnifiedDiff(a.text,b.text,pathA,otherPath??pathA+" (proposed)",contextLines,80000);
  return {path:pathA,...(otherPath?{otherPath}:{}),sha256:a.sha256,otherSha256:b.sha256,...result};
}
export type Transfer={path:string;destination:string};
export async function transferBatch(items:Transfer[],move:boolean,signal:AbortSignal){
  const paths=items.map(({path,destination})=>[path,destination]);
  if(JSON.stringify(paths).length>95000)reject("Paths exceed the transfer receipt budget. Split this request into smaller batches.");
  const destinations=new Set<string>();
  const sources=new Set(items.map(item=>file(item.path).toLowerCase()));
  if(move&&sources.size!==items.length)reject("A source can be moved only once per batch.");
  for(const item of items){
    const target=file(item.destination).toLowerCase();
    if(destinations.has(target)||sources.has(target))reject("Batch destinations must be distinct and cannot be source paths.");
    destinations.add(target);
  }
  const completed:object[]=[];
  const mover=move&&items.length>1?batchMover(signal):undefined;
  try{
    for(const [index,item] of items.entries()){
      signal.throwIfAborted();
      try{
        const result=move?await organize(item.path,item.destination,signal,mover?.move):await copyRegular(item.path,item.destination,signal);
        completed.push({index,...result});
      }catch(e){
        signal.throwIfAborted();
        return {status:"partial_or_failed",completed,failedIndex:index,error:fileError(e),unattempted:items.length-index-1,
          note:"Check the failed destination before retrying. Completed items are retained."};
      }
    }
    return {status:"completed",completed};
  }finally{mover?.close();}
}
export type SkipReasons={symlink:number;permissions:number;binary:number;invalidUtf8:number;oversize:number;officeError:number;other:number};
export type ScanStats={scanned:number;skipped:number;oversize:number;skipReasons?:SkipReasons;regexTruncated?:number;nativeRuns?:number;nativeBatches?:number;filesRead?:number;bytesRead?:number;directories?:number};
const knownBinaryExtensions=new Set([
  ".png",".jpg",".jpeg",".gif",".webp",".ico",".bmp",".tif",".tiff",".avif",".heic",".heif",
  ".mp4",".mkv",".avi",".mov",".wmv",".flv",".webm",".m4v",".mp3",".wav",".flac",".ogg",".aac",".m4a",".wma",
  ".zip",".7z",".tar",".gz",".bz2",".xz",".rar",".zst",".cab",
  ".exe",".dll",".sys",".drv",".scr",".cpl",".msi",".msp",".ocx",".com",".pdb",".obj",".lib",".a",".so",".dylib",".wasm",
  ".woff",".woff2",".ttf",".otf",".eot",
  ".pyc",".pyo",".pyd",".pyz",".class",".jar",".war",".apk",".appx",".msix",".bin",".iso",".img",".vhd",".vhdx",
  ".sqlite",".sqlite3",".db",".db-wal",".db-shm",".mdb",".accdb"
]);
export const officeExtensions=new Set([".xlsx",".xlsm",".xls",".docx"]);
export const documentExtensions=new Set([".pdf",".docx",".xlsx",".xlsm",".xls"]);
export const imageExtensions=new Set([".png",".jpg",".jpeg",".webp",".bmp",".gif",".tif",".tiff",".ico",".avif"]);
const textLineCountLimit=2*1024*1024;
export async function countTextLines(path:string,signal?:AbortSignal):Promise<number|undefined>{
  const ext=extname(path).toLowerCase();
  if(knownBinaryExtensions.has(ext)||officeExtensions.has(ext)||ext===".pdf")return undefined;
  const p=file(path);
  return guard([dirname(p)],async()=>{
    const s=await checked(p);
    if(!s.isFile()||s.size>BigInt(textLineCountLimit))return undefined;
    if(s.size===0n)return 0;
    const {b}=await bytes(p,0,textLineCountLimit,true,s,signal);
    const enc=detectBomEncoding(b);
    if(enc==="utf-8"){
      if(b.includes(0))return undefined;
      let lines=1;
      for(let i=0;i<b.length;i++)if(b[i]===10)lines++;
      if(b[b.length-1]===10)lines--;
      return lines;
    }
    const text=decode(b,enc);
    if(!text.length)return 0;
    let lines=1;
    for(let i=0;i<text.length;i++)if(text.charCodeAt(i)===10)lines++;
    if(text.charCodeAt(text.length-1)===10)lines--;
    return lines;
  },signal);
}
function noteSkip(stats:ScanStats,reason:keyof SkipReasons){
  stats.skipped++;
  const reasons=(stats.skipReasons??={symlink:0,permissions:0,binary:0,invalidUtf8:0,oversize:0,officeError:0,other:0});
  reasons[reason]++;
}
function classifySkip(error:unknown):keyof SkipReasons{
  const code=(error as NodeJS.ErrnoException)?.code;
  if(code==="EACCES"||code==="EPERM")return "permissions";
  if(error instanceof Refusal){
    if(error.message.startsWith("Binary file."))return "binary";
    if(/Invalid UTF-/i.test(error.message))return "invalidUtf8";
    if(/protected/i.test(error.message))return "permissions";
  }
  return "other";
}
type NativeRow={line:number;column:number};
type SearchFile={name:string;data:Buffer;text:string};
const newlineBuf=Buffer.from("\n");
export async function scanMatches(path:string,query:string,contents:boolean,signal:AbortSignal,
  stats:ScanStats, filters:{extensions?:string[];excludeDirectories?:string[];caseSensitive?:boolean;alternatives?:string[];regex?:boolean;globs?:string[];excludeGlobs?:string[];nameOnly?:boolean;depth?:number;contextLines?:number;maxFileMiB?:number;resultLimit?:number;includeHidden?:boolean;earlyTermination?:boolean;includeOffice?:boolean;officeSearch?:(name:string,data:Buffer,ext:string,signal:AbortSignal)=>Promise<object[]>}, onMatch:(row:object)=>boolean) {
  const initial=file(path,true),dirs=[initial];
  const needles=[query,...(filters.alternatives??[])];
  const maxMatches=Math.min(3001,(filters.resultLimit??3000)+1);
  const explicitTarget=Boolean(filters.extensions?.length||filters.globs?.length);
  const wantOffice=contents&&Boolean(filters.officeSearch)&&(filters.includeOffice===true||Boolean(filters.extensions?.some(e=>officeExtensions.has(e.toLowerCase())))||Boolean(filters.globs?.some(g=>/\.(?:xlsx?|xlsm|docx)\b/i.test(g))));
  const officeCap=Math.min((filters.maxFileMiB??16)*1024*1024,policy.editMiB*1024*1024);
  const exactTargets=!contents&&filters.earlyTermination?new Set(needles.map(n=>filters.caseSensitive?n:n.toLowerCase())):undefined;
  // File-wide anchors cannot safely be evaluated on a joined input stream.
  const isolated=needles.some(n=>/\\[Az]/.test(n));
  async function native(data:Buffer){
    stats.nativeRuns=(stats.nativeRuns??0)+1;
    return regexMatches(data,needles,!!filters.caseSensitive,signal,maxMatches);
  }
  if(filters.regex){
    await verifyRipgrep();
    await native(Buffer.alloc(0));
  }
  const fileCap=(filters.maxFileMiB??16)*1024*1024;
  const context=filters.contextLines??0;
  const glob=(p:string,patterns?:string[])=>{
    if(!patterns?.length)return false;
    const name=relative(initial,p).replaceAll("\\","/"),leaf=basename(p);
    return patterns.some(g=>posix.matchesGlob(name,g)||posix.matchesGlob(leaf,g));
  };
  const allAscii=!filters.caseSensitive&&needles.every(n=>/^[\x00-\x7f]*$/.test(n));
  const lowerNeedles=allAscii?needles.map(n=>n.toLowerCase()):[];
  const patterns=filters.caseSensitive||allAscii?[]:needles.map(needle=>new RegExp(needle.replace(/[.*+?^${}()|[\]\\]/g,"\\$&"),"iu"));
  let literalRegexes:RegExp[]|undefined;
  const hasLineBreakNeedle=needles.some(n=>/[\r\n]/.test(n));
  const matchAt=(value:string)=>{
    let at=-1;
    if(filters.caseSensitive){
      for(let i=0;i<needles.length;i++){
        const index=value.indexOf(needles[i]!);
        if(index>=0&&(at<0||index<at))at=index;
      }
      return at;
    }
    if(allAscii){
      const low=value.toLowerCase();
      for(let i=0;i<lowerNeedles.length;i++){
        const index=low.indexOf(lowerNeedles[i]!);
        if(index>=0&&(at<0||index<at))at=index;
      }
      return at;
    }
    for(let i=0;i<needles.length;i++){
      const index=value.search(patterns[i]!);
      if(index>=0&&(at<0||index<at))at=index;
    }
    return at;
  };
  function collectBefore(text:string,lineStart:number,count:number):string[]{
    if(!count||lineStart<=0)return [];
    const out:string[]=[];
    let end=lineStart-1;
    while(end>=0&&out.length<count){
      const prev=end>0?text.lastIndexOf("\n",end-1):-1;
      const start=prev+1;
      out.push(text.slice(start,end).replace(/\r$/,"").slice(0,350));
      end=prev;
    }
    out.reverse();
    return out;
  }
  function collectAfter(text:string,nl:number,count:number):string[]{
    const after:string[]=[];
    if(count&&nl>=0){
      for(let j=nl+1;j<text.length&&after.length<count;){
        const next=text.indexOf("\n",j),stop=next<0?text.length:next;
        after.push(text.slice(j,Math.min(stop,j+351)).replace(/\r$/,"").slice(0,350));
        if(next<0)break;
        j=next+1;
      }
    }
    return after;
  }
  async function publish(name:string,text:string,matches?:NativeRow[]){
    if(matches?.length===0)return true;
    // Fast jump path for regex matches: skip slicing non-matching lines entirely.
    if(matches){
      let matchIndex=0,lineNumber=1,pos=0,yieldAt=4096;
      const bomAdjust=text.startsWith("\ufeff")?1:0;
      while(matchIndex<matches.length&&pos<=text.length){
        const target=matches[matchIndex]!;
        if(target.line<lineNumber){matchIndex++;continue;}
        while(lineNumber<target.line){
          if(lineNumber>=yieldAt){await yieldIO();signal.throwIfAborted();yieldAt=lineNumber+4096;}
          const nl=text.indexOf("\n",pos);
          if(nl<0)return true;
          pos=nl+1;lineNumber++;
        }
        const nl=text.indexOf("\n",pos),end=nl<0?text.length:nl;
        const line=text.slice(pos,end).replace(/\r$/,"");
        const at=target.column-1+(lineNumber===1?bomAdjust:0);
        const start=Math.max(0,at-100);
        matchIndex++;
        if(!onMatch({path:name,line:lineNumber,column:at+1,text:line.slice(start,start+350),snippetStartColumn:start+1,
          ...(context?{before:collectBefore(text,pos,context),after:collectAfter(text,nl,context)}:{})}))return false;
        if(nl<0)break;
        pos=nl+1;lineNumber++;
      }
      return true;
    }
    if(hasLineBreakNeedle){
      if(matchAt(text)<0)return true;
      let lineNumber=1;
      const before:string[]=[];
      for(let pos=0;pos<text.length;){
        if(lineNumber%4096===0){await yieldIO();signal.throwIfAborted();}
        const nl=text.indexOf("\n",pos),end=nl<0?text.length:nl;
        const line=text.slice(pos,end).replace(/\r$/,"");
        const at=matchAt(line);
        if(at>=0){
          const start=Math.max(0,at-100);
          if(!onMatch({path:name,line:lineNumber,column:at+1,text:line.slice(start,start+350),snippetStartColumn:start+1,
            ...(context?{before:[...before],after:collectAfter(text,nl,context)}:{})}))return false;
        }
        if(context){before.push(line.slice(0,350));if(before.length>context)before.shift();}
        if(nl<0)break;
        pos=nl+1;lineNumber++;
      }
      return true;
    }
    // Fast jump path for literal searches: search directly across the file buffer and count
    // newlines only up to each match, avoiding per-line slicing and regex calls on misses.
    const lowered=allAscii?text.toLowerCase():"";
    const useLowerFast=allAscii&&lowered.length===text.length;
    const source=useLowerFast?lowered:text;
    const regexes=filters.caseSensitive||useLowerFast?[]:(literalRegexes??=needles.map(n=>new RegExp(n.replace(/[.*+?^${}()|[\]\\]/g,"\\$&"),"giu")));
    let pos=0,lineNumber=1,yieldAt=4096;
    while(pos<text.length){
      let hit=-1;
      if(filters.caseSensitive){
        for(let i=0;i<needles.length;i++){
          const idx=source.indexOf(needles[i]!,pos);
          if(idx>=0&&(hit<0||idx<hit))hit=idx;
        }
      }else if(useLowerFast){
        for(let i=0;i<lowerNeedles.length;i++){
          const idx=source.indexOf(lowerNeedles[i]!,pos);
          if(idx>=0&&(hit<0||idx<hit))hit=idx;
        }
      }else{
        for(let i=0;i<regexes.length;i++){
          const re=regexes[i]!;
          re.lastIndex=pos;
          const m=re.exec(text);
          if(m&&(hit<0||m.index<hit))hit=m.index;
        }
      }
      if(hit<0)return true;
      let lineStart=pos;
      while(true){
        if(lineNumber>=yieldAt){await yieldIO();signal.throwIfAborted();yieldAt=lineNumber+4096;}
        const nl=text.indexOf("\n",lineStart);
        if(nl<0||nl>hit){
          const end=nl<0?text.length:nl;
          const line=text.slice(lineStart,end).replace(/\r$/,"");
          const at=hit-lineStart;
          const start=Math.max(0,at-100);
          if(!onMatch({path:name,line:lineNumber,column:at+1,text:line.slice(start,start+350),snippetStartColumn:start+1,
            ...(context?{before:collectBefore(text,lineStart,context),after:collectAfter(text,nl,context)}:{})}))return false;
          if(nl<0)return true;
          pos=nl+1;lineNumber++;
          break;
        }
        lineStart=nl+1;lineNumber++;
      }
    }
    return true;
  }
  const batch:SearchFile[]=[];
  let batchBytes=0;
  const maxBatch=4*1024*1024;
  async function single(f:SearchFile){
    try{
      const result=await native(f.data);
      if(result.truncated)stats.regexTruncated=(stats.regexTruncated??0)+1;
      return publish(f.name,f.text,result.rows);
    }catch(e){if(signal.aborted)throw e;stats.skipped++;return true;}
  }
  async function flush(){
    if(!batch.length)return true;
    const files=batch.splice(0);batchBytes=0;lastFlush=performance.now();
    if(files.length===1)return single(files[0]!);
    const chunks:Buffer[]=[];
    const ranges:{file:SearchFile;start:number;end:number;rows:NativeRow[]}[]=[];
    let next=1;
    for(const f of files){
      let count=0;
      for(let i=f.data.indexOf(10);i!==-1;i=f.data.indexOf(10,i+1))count++;
      chunks.push(f.data);
      if(f.data.at(-1)!==10){chunks.push(newlineBuf);count++;}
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
    for(const range of ranges)if(!await publish(range.file.name,range.file.text,range.rows))return false;
    // Reaching the per-batch cap is not exhaustive if the caller accepted all
    // these rows. Never hide the fact that the engine stopped early.
    if(result.rows.length>=maxMatches)stats.regexTruncated=(stats.regexTruncated??0)+1;
    return true;
  }
  const extensions=new Set(filters.extensions?.map(v=>v.toLowerCase())??[]);
  const excluded=new Set(filters.excludeDirectories?.map(v=>v.toLowerCase())??[]);
  // Filename regexes run over validated names, never file contents. Retain
  // per-file semantics for \A and \z. Batch metadata checks of matching names
  // while keeping result order and the directory guard intact.
  const pendingNames:{path:string;full:string;value:string}[]=[];
  async function flushNames(){
    if(!pendingNames.length)return true;
    const names=pendingNames.splice(0);
    const result=filters.regex?await native(Buffer.from(names.map(n=>n.value).join("\n"))):undefined;
    if(result?.truncated)stats.regexTruncated=(stats.regexTruncated??0)+1;
    const matches=result?result.rows.flatMap(row=>names[row.line-1]?[names[row.line-1]!]:[]):names;
    for(let i=0;i<matches.length;i+=16){
      signal.throwIfAborted();
      const group=matches.slice(i,i+16);
      const metadata=await Promise.allSettled(group.map(item=>checked(item.full)));
      for(let j=0;j<group.length;j++){
        signal.throwIfAborted();
        const st=metadata[j]!,item=group[j]!;
        if(st.status==="rejected"){noteSkip(stats,classifySkip(st.reason));continue;}
        if(!onMatch({path:item.path,folder:st.value.isDirectory(),bytes:Number(st.value.size)}))return false;
        if(exactTargets){
          const leaf=basename(item.path);
          if(exactTargets.has(filters.caseSensitive?leaf:leaf.toLowerCase()))return false;
        }
      }
    }
    if(result&&result.rows.length>=maxMatches)stats.regexTruncated=(stats.regexTruncated??0)+1;
    return true;
  }
  const reader=directoryReader(signal);
  let lastFlush=performance.now();
  try{
    for(let di=0;di<dirs.length;di++){
      signal.throwIfAborted();
      const dir=dirs[di]!;
      const completed=await reader.use(dir,async()=>{
        signal.throwIfAborted();
        await checked(dir);
        stats.directories=(stats.directories??0)+1;
        const depth=dir===initial?1:relative(initial,dir).split("\\").length+1;
        const descend=filters.depth===undefined||depth<filters.depth;
        const contentQueue:{p:string;name:string}[]=[];
        const drainContent=async()=>{
          if(!contentQueue.length)return true;
          const items=contentQueue.splice(0);
          // Validate in parallel, then bound simultaneous file contents by actual
          // size. Small files keep the full IO concurrency; large files cannot
          // allocate 32 times the configured per-file limit at once.
          const inspected=await Promise.allSettled(items.map(async item=>({item,st:await checked(item.p)})));
          const ready:{item:{p:string;name:string};st:Awaited<ReturnType<typeof checked>>}[]=[];
          for(const res of inspected){
            signal.throwIfAborted();
            if(res.status==="rejected"){noteSkip(stats,classifySkip(res.reason));continue;}
            if(!res.value.st.isFile())continue;
            const ext=extname(res.value.item.name).toLowerCase();
            if(wantOffice&&officeExtensions.has(ext)){
              if(res.value.st.size>BigInt(officeCap)){stats.oversize++;noteSkip(stats,"oversize");continue;}
              ready.push(res.value);continue;
            }
            if(res.value.st.size>BigInt(fileCap)){stats.oversize++;continue;}
            ready.push(res.value);
          }
          async function* readBatches(){
            for(let i=0;i<ready.length;){
              signal.throwIfAborted();
              const group:typeof ready=[];
              let total=0;
              do{
                const next=ready[i]!;
                const size=Number(next.st.size);
                if(group.length&&total+size>32*1024*1024)break;
                group.push(next);total+=size;i++;
              }while(i<ready.length);
              type LoadedSearchFile =
                | { skipped: "binary"; name?: undefined; b?: undefined; text?: undefined; officeExt?: undefined }
                | { name: string; b: Buffer; officeExt: string; skipped?: undefined; text?: undefined }
                | { name: string; b: Buffer; text: string; skipped?: undefined; officeExt?: undefined };
              yield await Promise.allSettled(group.map(async ({item,st}):Promise<LoadedSearchFile>=>{
                const ext=extname(item.name).toLowerCase();
                if(wantOffice&&officeExtensions.has(ext)){
                  const {b}=await bytes(item.p,0,officeCap,true,st,signal,false);
                  return {name:item.name,b,officeExt:ext};
                }
                let b:Buffer;
                try{({b}=await bytes(item.p,0,fileCap,true,st,signal,true));}
                catch(e){if(e instanceof Refusal&&e.message.startsWith("Binary file."))return {skipped:"binary"};throw e;}
                return {name:item.name,b,text:decode(b)};
              }));
            }
          }
          for await(const loaded of readBatches())for(const res of loaded){
            signal.throwIfAborted();
            if(res.status==="rejected"){noteSkip(stats,classifySkip(res.reason));continue;}
            const value=res.value;
            if(!value)continue;
            if(value.skipped){noteSkip(stats,value.skipped);continue;}
            stats.filesRead=(stats.filesRead??0)+1;
            stats.bytesRead=(stats.bytesRead??0)+value.b.length;
            if(value.officeExt){
              try{
                const hits=await filters.officeSearch!(value.name,value.b,value.officeExt,signal);
                for(const hit of hits){if(!onMatch(hit))return false;}
              }catch(e){if(signal.aborted)throw e;noteSkip(stats,"officeError");}
              continue;
            }
            if(value.text===undefined)continue;
            if(!filters.regex){if(!await publish(value.name,value.text))return false;continue;}
            if(!value.b.length)continue;
            const f={name:value.name,data:value.b,text:value.text};
            // BOMs, whole-file anchors and large inputs retain individual
            // ripgrep semantics. Small ordinary files share an input batch.
            if(isolated||value.text.startsWith("\ufeff")||value.b.length>maxBatch){
              if(!await flush()||!await single(f))return false;
            }else{
              if(batch.length>=128||batchBytes+value.b.length+1>maxBatch){
                if(!await flush())return false;
              }
              batch.push(f);batchBytes+=value.b.length+1;
            }
          }
          return true;
        };
        for await(const entry of await opendir(dir,{bufferSize:128})) {
          signal.throwIfAborted();
          // Slow disks should not collapse batching into one native process per file.
          if(batch.length>=64 && performance.now()-lastFlush>=250){
            if(!await flush())return false;
          }
          if(++stats.scanned>2000000) reject("Search scan limit reached. Narrow the path or use directory exclusions.");
          if(entry.isSymbolicLink()){noteSkip(stats,"symlink");continue;}
          if(entry.isDirectory()&&excluded.has(entry.name.toLowerCase()))continue;
          if(!filters.includeHidden&&entry.name.startsWith(".")&&!(entry.isDirectory()?ordinaryHiddenDirectory(entry.name):ordinaryDotFile(entry.name))){
            if(!isUnrestricted())continue;
          }
          const lowerExt=entry.isFile()?extname(entry.name).toLowerCase():"";
          if(entry.isFile()&&extensions.size&&!extensions.has(lowerExt))continue;
          if(contents&&entry.isFile()&&!explicitTarget&&knownBinaryExtensions.has(lowerExt)){noteSkip(stats,"binary");continue;}
          if(contents&&entry.isFile()&&!wantOffice&&officeExtensions.has(lowerExt)&&!explicitTarget){noteSkip(stats,"binary");continue;}
          try {
            const full=join(dir,entry.name);
            if(glob(full,filters.excludeGlobs))continue;
            const included=!filters.globs?.length||glob(full,filters.globs);
            if(!included && !entry.isDirectory())continue;
            const name=workspacePath(full);
            const value=filters.nameOnly?entry.name:name;
            const found=!contents&&included&&(filters.regex||matchAt(value)>=0);
            if(!entry.isDirectory()&&!contents&&!found)continue;
            const p=file(name,true);
            if(entry.isDirectory()){
              if(descend)dirs.push(p);
              if(!found||extensions.size)continue;
            }
            if(found){
              pendingNames.push({path:name,full:p,value});
              if((filters.regex?(isolated||pendingNames.length>=512):pendingNames.length>=16)&&!await flushNames())return false;
              continue;
            }
            if(contents && entry.isFile() && included){
              contentQueue.push({p,name});
              if(contentQueue.length>=32 && !await drainContent())return false;
              continue;
            }
            const st=await checked(p);
            if(contents && st.isFile() && included) {
              contentQueue.push({p,name});
              if(contentQueue.length>=32 && !await drainContent())return false;
            }
          } catch(e) {if(signal.aborted) throw e;stats.skipped++;}
        }
        if(!await drainContent())return false;
        return flushNames();
      }).catch(e=>{
        if(signal.aborted||dir===initial||!canSkipDirectory(e))throw e;
        pendingNames.length=0;
        stats.skipped++;
        return true;
      });
      if(!completed)return false;
    }
    return await flush();
  }finally{reader.close();}
}
