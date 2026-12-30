import { lstat, stat, statfs, open, opendir, realpath, mkdir, unlink, link, rmdir, rm, readdir, type FileHandle } from "node:fs/promises";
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
async function readHandleBytes(h: FileHandle, b: Buffer, start: number, total: number, signal?: AbortSignal, rejectBinaryPrefix = false): Promise<number> {
  let bytesRead = 0;
  if (rejectBinaryPrefix && start === 0 && total > 65536) {
    const { bytesRead: probed } = await h.read(b, 0, Math.min(8192, total), 0);
    if (b.subarray(0, probed).includes(0)) return -1;
    bytesRead = probed;
  }
  while (bytesRead < b.length) {
    signal?.throwIfAborted();
    const part = await h.read(b, bytesRead, Math.min(1024 * 1024, b.length - bytesRead), start + bytesRead);
    if (!part.bytesRead) break;
    bytesRead += part.bytesRead;
  }
  return bytesRead;
}
async function bytes(p: string, offset: number, size: number, whole = false, prior?:Awaited<ReturnType<typeof checked>>,signal?:AbortSignal,rejectBinaryPrefix=false,detectEncoding=false) {
  const s = prior??await checked(p);
  if (!s.isFile() || (whole && s.size > BigInt(size))) reject("Expected a regular file within the editing limit.");
  const h = await open(p,"r");
  try {
    const now = await h.stat({ bigint: true });
    if (s.ino !== now.ino || s.dev !== now.dev || (!isUnrestricted() && now.nlink !== 1n) || !now.isFile() || s.size!==now.size || s.mtimeNs!==now.mtimeNs || s.ctimeNs!==now.ctimeNs || (whole && now.size>BigInt(size))) reject("File changed or linked.");
    const n = Number(now.size);
    const start = offset < 0 ? Math.max(0,n + offset) : Math.min(offset,n);
    const total = Math.min(size, n - start);
    const b = Buffer.alloc(total);
    const bytesRead = await readHandleBytes(h, b, start, rejectBinaryPrefix && start === 0 ? n : total, signal, rejectBinaryPrefix);
    if (bytesRead === -1) reject("Binary file. Only UTF-8 text is supported.");
    let encoding:TextEncoding|undefined,textStart=0;
    if(detectEncoding){
      let bom=b;
      if(start>0 && n>=2){
        bom=Buffer.alloc(2);
        await readAt(h,bom,0,2);
      }
      encoding=detectBomEncoding(bom);
      if(encoding!=="utf-8" && start>0){
        textStart=Math.min(start%2,b.length);
        // Skip a partial pair only for an arbitrary offset inside a valid character.
        // A stray low surrogate at a page boundary must still fail decoding.
        if(textStart+2<=b.length && (utf16Unit(b,textStart,encoding)&0xfc00)===0xdc00){
          const priorUnit=Buffer.alloc(2);
          await readAt(h,priorUnit,start+textStart-2,2);
          if((utf16Unit(priorUnit,0,encoding)&0xfc00)===0xd800)textStart+=2;
        }
      }
    }
    const after=await h.stat({bigint:true});
    if(after.size!==now.size || after.mtimeNs!==now.mtimeNs || after.ctimeNs!==now.ctimeNs ||
        (!isUnrestricted() && after.nlink!==1n) || bytesRead!==b.length || (whole && (bytesRead!==n || n>size)))
      reject("File changed during read.");
    return { b: b.subarray(0,bytesRead), start, n, stamp: [now.dev,now.ino,now.size,now.mtimeNs,now.ctimeNs].join("-"), encoding, textStart };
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
function utf16Unit(b:Buffer,i:number,encoding:TextEncoding){
  return encoding==="utf-16le"?b.readUInt16LE(i):b.readUInt16BE(i);
}
function decode(b: Buffer, encoding=detectBomEncoding(b), atStart=true) {
  if (encoding !== "utf-8") {
    const decoder=encoding==="utf-16le"?utf16leDecoder:utf16beDecoder;
    const start=atStart && detectBomEncoding(b)===encoding?2:0;
    try { return decoder.decode(b.subarray(start)); }
    catch { reject("Invalid "+encoding.toUpperCase()+" text. Use the binary tools."); }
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
    const { b, start, n, stamp, encoding="utf-8", textStart } = await bytes(p, offset, length, false, prior, signal, false, true);
    const isUtf16=encoding!=="utf-8";
    let a=textStart,end=b.length;
    if(!isUtf16 && start>0)while(a<end && (b[a]!&192)===128)a++;
    function boundary(stop:number){
      if(isUtf16){
        stop-=(stop-a)%2;
        if(stop>=a+2 && (utf16Unit(b,stop-2,encoding)&0xfc00)===0xd800)stop-=2;
      }else if(stop>a){
        let i=stop-1;
        while(i>a && (b[i]!&192)===128)i--;
        const c=b[i]!;
        if(stop-i<(c>=240?4:c>=224?3:c>=192?2:1))stop=i;
      }
      return stop;
    }
    // Never discard an incomplete character at EOF. The fatal decoder must reject it.
    if(start+end<n)end=boundary(end);
    let text=decode(b.subarray(a,end),encoding,start===0);
    const budget=Math.min(90000,length*2);
    while(end-a>4){
      const encoded=JSON.stringify(text).length;
      if(encoded<=budget)break;
      end=boundary(a+Math.max(4,Math.floor((end-a)*Math.min(0.95,(budget-2)/encoded))));
      text=decode(b.subarray(a,end),encoding,start===0);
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
  let breaks = 0, nextByte = -1;
  while (pos > 0) {
    signal?.throwIfAborted();
    const remaining=lineScanLimit-(size-pos);
    if(remaining<=0)reject("Reverse line scan exceeded 256 MiB. Use byte pagination.");
    const take = Math.min(chunk.length, pos, remaining);
    pos -= take;
    await readAt(h, chunk, pos, take);
    for (let i = take - 1; i >= 0; i--) {
      const byte = chunk[i]!;
      // LF ends both LF and CRLF lines; a CR not followed by LF ends a CR line.
      if (pos + i < size - 1 && (byte === 10 || (byte === 13 && nextByte !== 10)) && ++breaks === lineCount) {
        return { startByte: pos + i + 1, matched: breaks };
      }
      nextByte = byte;
    }
  }
  return { startByte: 0, matched: breaks+1 };
}
// Raw-byte forward newline scan for deep offsets on huge UTF-8 files (skips UTF-8 decode & SHA-256).
async function findLineStartBytes(h: FileHandle, size: number, targetLine: number, signal?: AbortSignal): Promise<number> {
  if (targetLine <= 0) return 0;
  const chunk = Buffer.alloc(262144);
  let pos = 0;
  let breaks = 0;
  while (pos < size) {
    signal?.throwIfAborted();
    if(pos>=lineScanLimit)reject("Forward line scan exceeded 256 MiB. Use byte pagination.");
    const take = Math.min(chunk.length - 1, size - pos, lineScanLimit-pos);
    await readAt(h, chunk, pos, Math.min(take + 1, size - pos));
    const part = chunk.subarray(0, Math.min(take + 1, size - pos));
    if (part.subarray(0, take).includes(0)) reject("Binary file. Only UTF-8 and UTF-16 BOM text are supported.");
    for (let i = 0; i < take; i++) {
      const byte = part[i]!;
      if (byte === 10 || (byte === 13 && part[i + 1] !== 10)) {
        if (++breaks === targetLine) return pos + i + 1;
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
  if(!original.isFile()||original.size>BigInt(Number.MAX_SAFE_INTEGER))reject("Expected a regular file with safely addressable offsets.");
  const fastSeek=!includeSha256 && offset>=-2000;
  if(!fastSeek&&original.size>BigInt(lineScanLimit))reject("Full scan exceeds 256 MiB. Omit include_sha256 and use a line offset of -2000 or greater, or use byte pagination.");
  const h=await open(p,"r");
  try{
    const now=await h.stat({bigint:true});
    if(stampOf(now)!==stampOf(original)||(!isUnrestricted() && now.nlink!==1n))reject("File changed or linked.");
    const n=Number(now.size);
    const bom=Buffer.alloc(Math.min(2,n));
    if(bom.length>0)await readAt(h,bom,0,bom.length);
    const encoding=detectBomEncoding(bom);
    if(encoding!=="utf-8")reject("Large UTF-16 file exceeds the in-memory line limit; use byte pagination.");
    let totalLines:number|undefined,sha256:string|undefined;
    let start=offset,startByte:number;
    if(fastSeek && offset<0){
      const tail=await findLastLinesStartBytes(h,n,-offset,signal);
      startByte=tail.startByte;
      // A negative continuation is relative to EOF. At byte zero we know the absolute line.
      start=startByte===0?0:-tail.matched;
    }else if(fastSeek){
      startByte=await findLineStartBytes(h,n,start,signal);
    }else{
      const chunk=Buffer.alloc(1024*1024+1),hash=createHash("sha256");
      const decoder=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
      let total=0,last=-1,found=offset===0?0:undefined;
      for(let pos=0;pos<n;){
        signal?.throwIfAborted();
        const size=Math.min(chunk.length-1,n-pos);
        await readAt(h,chunk,pos,Math.min(size+1,n-pos));
        const part=chunk.subarray(0,size);
        if(part.includes(0))reject("Binary file. Only UTF-8 and UTF-16 BOM text are supported.");
        try{decoder.decode(part,{stream:true});}catch{reject("Invalid UTF-8 text.");}
        hash.update(part);last=part[size-1]!;
        for(let i=0;i<size;i++){
          const byte=part[i]!;
          const next= i+1<size ? part[i+1] : pos+size<n ? chunk[size] : -1;
          if(byte===10 || (byte===13 && next!==10)){
            if(++total===offset)found=pos+i+1;
          }
        }
        pos+=size;
      }
      try{decoder.decode();}catch{reject("Invalid UTF-8 text.");}
      totalLines=total+(n>0 && last!==10 && last!==13?1:0);
      sha256=hash.digest("hex");
      start=offset<0?Math.max(0,totalLines+offset):Math.min(offset,totalLines);
      startByte=start===totalLines?n:(found??await findLineStartBytes(h,n,start,signal));
    }
    const selected=Buffer.alloc(Math.min(n-startByte,budget+1));
    await readAt(h,selected,startByte,selected.length);
    let end=start,used=0,pos=0;
    const parts:string[]=[];
    while(end-start<limit&&pos<selected.length){
      const lf=selected.indexOf(10,pos),cr=selected.indexOf(13,pos);
      const nl=lf<0?cr:cr<0?lf:Math.min(lf,cr);
      if(nl<0&&startByte+selected.length<n)break;
      if(nl===selected.length-1&&selected[nl]===13&&startByte+selected.length<n)break;
      const after=nl<0?selected.length:nl+(selected[nl]===13&&selected[nl+1]===10?2:1);
      const text=decode(selected.subarray(pos,after),"utf-8");
      const cost=Math.max(JSON.stringify(text).length,after-pos);
      if(used+cost>budget)break;
      used+=cost;parts.push(text);end++;pos=after;
    }
    if(startByte<n&&end===start)reject("A line exceeds the response budget. Use byte pagination.");
    signal?.throwIfAborted();
    const after=await h.stat({bigint:true});
    if(stampOf(after)!==stampOf(now)||(!isUnrestricted() && after.nlink!==1n))reject("File changed during line scan.");
    return {path,stamp:stampOf(now),size:n,totalLines,startLine:start<0?undefined:start+1,lineCount:end-start,
      nextLine:startByte+pos<n?end:null,text:parts.join(""),sha256,...(fastSeek?{fastSeek:true}:{})};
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
    // A separate indexOf for each separator rescans the rest of LF-only files per line.
    const separator=/\r\n?|\n/g;
    const lineEnd=(from:number)=>{
      separator.lastIndex=from;
      return separator.test(text)?separator.lastIndex:text.length;
    };
    let totalLines=0;
    for(let i=0;i<text.length;){totalLines++;const after=lineEnd(i);if(after===text.length)break;i=after;}
    const start=offset<0?Math.max(0,totalLines+offset):Math.min(offset,totalLines);
    let pos=0;
    for(let i=0;i<start;i++)pos=lineEnd(pos);
    const first=pos;
    let end=start,used=0;
    while(end<totalLines && end-start<limit){
      const after=lineEnd(pos);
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
export async function readLinesBatch(sections:{path:string;line_offset:number;line_limit:number}[],signal:AbortSignal,totalBudget=90000,includeSha256=false){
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
            const batch=await Promise.allSettled(slice.map(item=>readLinesGuarded(item.p,item.section.path,item.section.line_offset,item.section.line_limit,budget,signal,includeSha256)));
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
      const dir=(p===root?root:dirname(p)).toLowerCase();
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
          const result=replaceExact(next,block.old_text,block.new_text,block.expected,maxEdit,encoding);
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
    await writeTempAndCommit(p,data,op==="create"?undefined:originalStamp,signal,"File changed during edit. Read it again.");
    return {path,bytes:data.length,sha256:sha(data),...(encoding!=="utf-8"?{encoding}:{}),...(op==="edit"&&firstEdit?{context:editContextSnippet(old,next,firstEdit.old_text,firstEdit.new_text)}:{})};
  },signal);
}
type Mover=(p:string,to:string,directory:boolean,signal?:AbortSignal)=>Promise<void>;
async function finalizeTempFile(temp:string,target:string,expectedStamp:string|undefined,signal:AbortSignal|undefined,staleMessage="File changed during edit."){
  signal?.throwIfAborted();
  if(expectedStamp){
    if(stampOf(await checked(target))!==expectedStamp)reject(staleMessage);
    signal?.throwIfAborted();
    await renameWithRetry(temp,target);
  }else await link(temp,target);
}
async function writeTempAndCommit(target:string,data:Buffer,expectedStamp:string|undefined,signal:AbortSignal|undefined,staleMessage?:string){
  const temp=join(dirname(target),".private-pc-"+randomUUID());
  const h=await open(temp,"wx");
  try{
    try{await h.writeFile(data);await h.sync();}finally{await h.close();}
    await finalizeTempFile(temp,target,expectedStamp,signal,staleMessage);
  }finally{await unlink(temp).catch(()=>{});}
}
// .NET Framework File.Move/Directory.Move fail atomically with IOException if
// the destination already exists, avoiding PowerShell startup (~320 ms).
const encodeMoveLine=(p:string,to:string,directory:boolean)=>
  (directory?"1":"0")+"|"+Buffer.from(p,"utf8").toString("base64")+"|"+Buffer.from(to,"utf8").toString("base64")+"\n";
function batchMover(signal?:AbortSignal):{move:Mover;close:()=>void}{
  const child=spawn(helper,["move-stream"],{windowsHide:true,env,signal});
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
      if(child.exitCode===null&&child.signalCode===null){
        const killTimer=setTimeout(()=>{try{if(child.exitCode===null&&child.signalCode===null)child.kill();}catch{}},1500);
        killTimer.unref();
        child.once("exit",()=>clearTimeout(killTimer));
      }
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
  const unrestricted=isUnrestricted();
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
          if (++scanned>50000 || Date.now()>deadline) {
            if(await drainEntries())return true;
            truncated=true;return true;
          }
          if (entry.isSymbolicLink()) {skipped++;continue;}
          if (entry.isDirectory() && excluded.has(entry.name.toLowerCase())) continue;
          if (!contents && !needle && unrestricted && entry.isFile() && seen < offset) { seen++; continue; }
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
export async function directoryTree(path:string,maxDepth:number,maxEntries:number,excludeDirectories:string[]|undefined,signal:AbortSignal,offset=0){
  const initial=file(path,true);
  const excluded=new Set((excludeDirectories??["node_modules",".git","dist","build","__pycache__"]).map(v=>v.toLowerCase()));
  const lines:string[]=[workspacePath(initial)];
  let skipped=0,scanned=0,seen=0,truncated=false,scanLimit=false,cost=JSON.stringify(lines[0]).length;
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
        if(++scanned>50000||Date.now()>deadline){scanLimit=true;truncated=true;break;}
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
      if(seen++>=offset){
        const size=JSON.stringify(line).length;
        if(cost+size>85000){truncated=true;break;}
        cost+=size;
        lines.push(line);
      }
      if(item.isDir&&depth+1<maxDepth){
        await walk(item.full,prefix+(last?"   ":"│  "),depth+1);
        if(truncated)break;
      }
    }
  }
  try{await walk(initial,"",0);}finally{reader.close();}
  return {path:workspacePath(initial),tree:lines.join("\n"),entries:lines.length-1,scanned,skipped,truncated,
    offset,next:truncated&&!scanLimit?offset+lines.length-1:null,
    ...(scanLimit?{note:"Reached the traversal budget. Narrow the root or exclude folders."}:{}),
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
    await writeTempAndCommit(p,data,originalStamp,signal,"File changed during edit.");
    return {path,bytes:data.length,sha256:sha(data)};
  },signal);
}
export async function copyRegular(path:string,destination:string,signal?:AbortSignal) {
  return copyResolved(file(path),file(destination),destination,signal);
}
// Only pass already-authorized paths or internally generated archive staging files.
export async function copyResolved(source:string,target:string,destination:string,signal?:AbortSignal,
  options:{maxBytes?:number;expected?:string;digest?:string}={}){
  return guard([dirname(source),dirname(target)],async()=>{
    signal?.throwIfAborted();
    let targetStamp:string|undefined;
    if(options.expected){
      const current=await hashRegular(target,destination,undefined,signal);
      if(current.sha256!==options.expected)reject("File changed. Read it again.");
      targetStamp=current.stamp;
    }else if(!(await missing(target)))reject("Destination exists.");
    const original=await checked(source);
    if(!original.isFile()||original.size>BigInt(Number.MAX_SAFE_INTEGER))reject("Copy requires a regular file with safely addressable offsets.");
    if(options.maxBytes!==undefined&&original.size>BigInt(options.maxBytes))reject("Archive size exceeds the remaining byte budget.");
    if(original.size>128n*1024n*1024n){
      const volume=await statfs(dirname(target),{bigint:true});
      if(volume.bavail*volume.bsize<original.size)reject("Not enough free space for the copy.");
    }
    const input=await open(source,"r");
    const temp=join(dirname(target),".private-pc-"+randomUUID());
    let output:FileHandle|undefined,created=false;
    try{
      const now=await input.stat({bigint:true});
      if(stampOf(now)!==stampOf(original)||(!isUnrestricted() && now.nlink!==1n))reject("File changed or linked.");
      output=await open(temp,"wx");created=true;
      const size=Number(now.size),buffer=Buffer.alloc(Math.min(size,1024*1024)),hash=createHash("sha256");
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
      const sha256=hash.digest("hex");
      if(options.digest&&sha256!==options.digest)reject("Staged archive data changed.");
      await finalizeTempFile(temp,target,targetStamp,signal,"File changed during edit.");
      return {path:destination,bytes:size,sha256};
    }finally{
      await output?.close().catch(()=>{});
      try{await input.close();}finally{if(created)await unlink(temp).catch(()=>{});}
    }
  },signal);
}
async function sendToRecycleBin(absPaths:string[],isDirectory:boolean,signal?:AbortSignal){
  const script='$ErrorActionPreference="Stop"; Add-Type -AssemblyName Microsoft.VisualBasic; $data=[IO.StreamReader]::new([Console]::OpenStandardInput(),[Text.Encoding]::UTF8).ReadToEnd()|ConvertFrom-Json; foreach($p in @($data.paths)){ if($data.dir){ [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($p,[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin) } else { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($p,[Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin) } }; "ok"';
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
  if(JSON.stringify(items.map(item=>item.path)).length>95000)reject("Paths exceed the deletion receipt budget. Split this request into smaller batches.");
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
const escapeRegex=(value:string)=>value.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
function applyTextReplacement(text:string,query:string,replacement:string,useRegex:boolean,rx?:RegExp){
  let count=0;
  if(!useRegex){
    if(!rx){
      const parts=text.split(query);
      count=parts.length-1;
      return {count,next:count?parts.join(replacement):text};
    }
    rx.lastIndex=0;
    const next=text.replace(rx,()=>{count++;return replacement;});
    return {count,next};
  }
  rx!.lastIndex=0;
  let m:RegExpExecArray|null;
  while((m=rx!.exec(text))!==null){
    if(m[0].length===0)reject("Zero-length regex matches are refused for replacement.");
    count++;
  }
  if(count===0)return {count:0,next:text};
  rx!.lastIndex=0;
  return {count,next:text.replace(rx!,replacement)};
}
export async function replaceInFiles(opts:ReplaceInFilesOptions,signal:AbortSignal){
  const maxFileBytes=Math.min(maxEdit,(opts.max_file_mib??2)*1024*1024);
  const maxFiles=Math.min(50,Math.max(1,opts.max_files??25));
  const useRegex=opts.regex===true;
  const caseSensitive=opts.case_sensitive===true;
  let replaceRx:RegExp|undefined;
  if(useRegex){
    try{replaceRx=new RegExp(opts.query,caseSensitive?"g":"gi");}
    catch{reject("Invalid regular expression.");}
  }else if(!caseSensitive){
    replaceRx=new RegExp(escapeRegex(opts.query),"gi");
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
        const {count,next}=applyTextReplacement(text,opts.query,opts.replacement,useRegex,replaceRx);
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
        try{
          await writeTempAndCommit(item.p,item.data,item.stamp,signal,"File changed during write.");
          committed.push({path:item.path,sha256:sha(item.data),replacements:item.replacements,...(item.encoding!=="utf-8"?{encoding:item.encoding}:{})});
        }catch(e){
          return {status:"partial_or_failed",committed,failedPath:item.path,remaining:staged.slice(index+1).map(x=>x.path),
            error:fileError(e),note:"Earlier commits are preserved. Inspect the failed file before retrying."};
        }
      }
      return {status:"completed",totalFiles:committed.length,totalReplacements,committed};
    },signal);
  }
  const stats:ScanStats={scanned:0,skipped:0,oversize:0};
  const jsOnlyRegex=useRegex&&/\(\?<[=!]|\\[1-9]|\\k<|\(\?[=!]/.test(opts.query);
  const candidatePaths:string[]=[];
  const seenCandidates=new Set<string>();
  const scanCap=jsOnlyRegex?Math.min(500,maxFiles*10):maxFiles;
  const complete=await scanMatches(opts.path,jsOnlyRegex?"\\A":opts.query,true,signal,stats,{
    extensions:opts.extensions,globs:opts.globs,excludeGlobs:opts.exclude_globs,excludeDirectories:opts.exclude_directories,
    caseSensitive,regex:useRegex,includeHidden:opts.include_hidden,maxFileMiB:opts.max_file_mib??2,
    ...(jsOnlyRegex?{alternatives:[]}:{})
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
    const {count,next}=applyTextReplacement(loaded.text,opts.query,opts.replacement,useRegex,replaceRx);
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
    return {changed:true,lineEndingOnly:textA.replace(/\r\n/g,"\n")===textB.replace(/\r\n/g,"\n")&&textA!==textB,added:0,removed:0,truncated:false,diff:""};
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
export const maxSearchLimit=10000, defaultSearchMiB=32, bufferedSearchMiB=64, literalSearchMiB=256;
export type ScanStats={scanned:number;skipped:number;oversize:number;skipReasons?:SkipReasons;regexTruncated?:number;officeTruncated?:number;streamSkipped?:number;encrypted?:number;nativeRuns?:number;nativeBatches?:number;filesRead?:number;bytesRead?:number;directories?:number};
const knownBinaryExtensions=new Set([
  ".png",".jpg",".jpeg",".gif",".webp",".ico",".bmp",".tif",".tiff",".avif",".heic",".heif",
  ".mp4",".mkv",".avi",".mov",".wmv",".flv",".webm",".m4v",".mp3",".wav",".flac",".ogg",".aac",".m4a",".wma",
  ".zip",".7z",".tar",".gz",".bz2",".xz",".rar",".zst",".cab",
  ".exe",".dll",".sys",".drv",".scr",".cpl",".msi",".msp",".ocx",".com",".pdb",".obj",".lib",".a",".so",".dylib",".wasm",
  ".woff",".woff2",".ttf",".otf",".eot",
  ".pyc",".pyo",".pyd",".pyz",".class",".jar",".war",".apk",".appx",".msix",".bin",".iso",".img",".vhd",".vhdx",
  ".sqlite",".sqlite3",".db",".db-wal",".db-shm",".mdb",".accdb"
]);
export const documentExtensions=new Set([".pdf",".docx",".xlsx",".xlsm",".xls"]);
export const imageExtensions=new Set([".png",".jpg",".jpeg",".webp",".bmp",".gif",".tif",".tiff",".ico",".avif"]);
const textLineCountLimit=2*1024*1024;
export async function countTextLines(path:string,signal?:AbortSignal):Promise<number|undefined>{
  const ext=extname(path).toLowerCase();
  if(knownBinaryExtensions.has(ext)||documentExtensions.has(ext))return undefined;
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
  const maxMatches=(filters.resultLimit??maxSearchLimit)+1;
  const explicitTarget=Boolean(filters.extensions?.length||filters.globs?.length);
  let wantDocs=contents&&Boolean(filters.officeSearch)&&(filters.includeOffice===true||Boolean(filters.extensions?.some(e=>documentExtensions.has(e.toLowerCase())))||Boolean(filters.globs?.some(g=>/\.(?:xlsx?|xlsm|docx|pdf)\b/i.test(g))));
  const requestedMiB=filters.maxFileMiB??defaultSearchMiB;
  const officeCap=Math.min(requestedMiB,policy.editMiB)*1024*1024;
  const docCap=(ext:string)=>ext===".pdf"?Math.min(requestedMiB,Math.max(policy.editMiB,32))*1024*1024:officeCap;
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
  const fileCap=Math.min(requestedMiB,filters.regex?bufferedSearchMiB:literalSearchMiB)*1024*1024;
  const context=filters.contextLines??0;
  const glob=(p:string,patterns?:string[])=>{
    if(!patterns?.length)return false;
    const name=relative(initial,p).replaceAll("\\","/"),leaf=basename(p);
    return patterns.some(g=>posix.matchesGlob(name,g)||posix.matchesGlob(leaf,g));
  };
  const allAscii=!filters.caseSensitive&&needles.every(n=>/^[\x00-\x7f]*$/.test(n));
  const lowerNeedles=allAscii?needles.map(n=>n.toLowerCase()):[];
  const patterns=filters.caseSensitive||allAscii?[]:needles.map(needle=>new RegExp(escapeRegex(needle),"iu"));
  let literalRegexes:RegExp[]|undefined;
  const hasLineBreakNeedle=needles.some(n=>/[\r\n]/.test(n));
  const useRawBufferPrefilter=!filters.regex&&!hasLineBreakNeedle&&(filters.caseSensitive||allAscii);
  const needleBuffers=useRawBufferPrefilter?(filters.caseSensitive?needles:lowerNeedles).map(n=>Buffer.from(n,"utf8")):[];
  // Exact UTF-8 sequence for U+212A (KELVIN SIGN -> "k"), the only non-ASCII code point whose .toLowerCase() maps to ASCII.
  const foldKelvin=allAscii&&lowerNeedles.some(n=>n.includes("k"))?Buffer.from("\u212a","utf8"):undefined;
  const foldAscii=(c:number)=>c>=65&&c<=90?c+32:c;
  const bufferHasAsciiInsensitive=(buf:Buffer,needle:Buffer)=>{
    const nLen=needle.length;
    if(nLen===0)return true;
    const limit=buf.length-nLen;
    if(limit<0)return false;
    const first=needle[0]!;
    const hasAlpha=first>=97&&first<=122;
    const upper=hasAlpha?first-32:first;
    for(let i=0;i<=limit;i++){
      const c=buf[i]!;
      if(c!==first&&c!==upper)continue;
      let ok=true;
      for(let j=1;j<nLen;j++){
        if(foldAscii(buf[i+j]!)!==needle[j]!){ok=false;break;}
      }
      if(ok)return true;
    }
    return false;
  };
  const bufferMayMatch=(buf:Buffer):"binary"|"miss"|"hit"=>{
    if(buf.indexOf(0)!==-1)return "binary";
    if(!useRawBufferPrefilter)return "hit";
    if(filters.caseSensitive){
      for(let i=0;i<needleBuffers.length;i++)if(buf.indexOf(needleBuffers[i]!)!==-1)return "hit";
      return "miss";
    }
    if(foldKelvin&&buf.indexOf(foldKelvin)!==-1)return "hit";
    for(let i=0;i<needleBuffers.length;i++)if(bufferHasAsciiInsensitive(buf,needleBuffers[i]!))return "hit";
    return "miss";
  };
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
      const alts=filters.alternatives??[];
      const needles=[query,...alts];
      const ciRx=filters.caseSensitive?undefined:new RegExp(needles.map(escapeRegex).join("|"),"giu");
      const findNext=(startPos:number):number=>{
        if(ciRx){
          ciRx.lastIndex=startPos;
          const m=ciRx.exec(text);
          return m?m.index:-1;
        }
        let best=-1;
        for(const n of needles){
          const idx=text.indexOf(n,startPos);
          if(idx>=0&&(best<0||idx<best))best=idx;
        }
        return best;
      };
      let pos=0,lineNumber=1,lineStart=0;
      while(pos<text.length){
        const hit=findNext(pos);
        if(hit<0)break;
        let scan=lineStart;
        while(scan<hit){
          const nl=text.indexOf("\n",scan);
          if(nl<0||nl>=hit)break;
          lineNumber++;
          lineStart=nl+1;
          scan=lineStart;
        }
        if(lineNumber%4096===0){await yieldIO();signal.throwIfAborted();}
        const nl=text.indexOf("\n",lineStart),end=nl<0?text.length:nl;
        const line=text.slice(lineStart,end).replace(/\r$/,"");
        const col=hit-lineStart;
        const start=Math.max(0,col-100);
        if(!onMatch({path:name,line:lineNumber,column:col+1,text:line.slice(start,start+350),snippetStartColumn:start+1,
          ...(context?{before:collectBefore(text,lineStart,context),after:collectAfter(text,nl,context)}:{})}))return false;
        const nextNl=text.indexOf("\n",hit);
        if(nextNl<0)break;
        pos=nextNl+1;
      }
      return true;
    }
    // Fast jump path for literal searches: search directly across the file buffer and count
    // newlines only up to each match, avoiding per-line slicing and regex calls on misses.
    const lowered=allAscii?text.toLowerCase():"";
    const useLowerFast=allAscii&&lowered.length===text.length;
    const source=useLowerFast?lowered:text;
    const regexes=filters.caseSensitive||useLowerFast?[]:(literalRegexes??=needles.map(n=>new RegExp(escapeRegex(n),"giu")));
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
  // Large literal searches retain only a partial line, nearby context and bounded matches.
  // Don't publish anything until strict decoding and the final file identity check succeed.
  async function streamLiteral(p:string,name:string,st:Awaited<ReturnType<typeof checked>>){
    const h=await open(p,"r");
    const rows:string[]=[];
    try{
      const original=await h.stat({bigint:true});
      if(stampOf(original)!==stampOf(st)||(!isUnrestricted()&&original.nlink!==1n))reject("File changed or linked.");
      const decoder=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
      const chunk=Buffer.alloc(256*1024);
      let partial="",lineNumber=0,cost=0;
      const before:string[]=[];
      const pending:{line:number;column:number;text:string;snippetStartColumn:number;before:string[];after:string[]}[]=[];
      const store=()=>{
        const hit=pending.shift()!;
        const encoded=JSON.stringify({path:name,...hit,...(!context?{before:undefined,after:undefined}:{})});
        cost+=Buffer.byteLength(encoded)+1;
        rows.push(encoded);
      };
      const consume=(line:string)=>{
        lineNumber++;
        if(rows.length>=maxMatches||cost>8*1024*1024)return;
        if(line.endsWith("\r"))line=line.slice(0,-1);
        if(line.length>2*1024*1024)reject("Large search line exceeds streaming budget.");
        const excerpt=line.slice(0,350);
        for(const hit of pending)hit.after.push(excerpt);
        if(pending.length&&pending[0]!.after.length===context)store();
        const at=matchAt(line);
        if(at>=0){
          const start=Math.max(0,at-100);
          pending.push({line:lineNumber,column:at+1,text:line.slice(start,start+350),snippetStartColumn:start+1,before:[...before],after:[]});
          if(!context)store();
        }
        if(context){before.push(excerpt);if(before.length>context)before.shift();}
      };
      const n=Number(st.size);
      for(let pos=0;pos<n;){
        signal.throwIfAborted();
        const size=Math.min(chunk.length,n-pos);
        await readAt(h,chunk,pos,size);
        const part=chunk.subarray(0,size);
        if(part.includes(0))reject("Binary file. Streaming search requires UTF-8.");
        pos+=size;
        let block:string;
        try{block=partial+decoder.decode(part,{stream:pos<n});}catch{reject("Invalid UTF-8 text.");}
        let start=0;
        for(let end=block.indexOf("\n");end!==-1;end=block.indexOf("\n",start)){
          consume(block.slice(start,end));
          start=end+1;
        }
        partial=block.slice(start);
        if(partial.length>2*1024*1024)reject("Large search line exceeds streaming budget.");
      }
      if(partial)consume(partial);
      while(pending.length)store();
      const end=await h.stat({bigint:true});
      if(stampOf(end)!==stampOf(st)||(!isUnrestricted()&&end.nlink!==1n))reject("File changed during search.");
      stats.filesRead=(stats.filesRead??0)+1;
      stats.bytesRead=(stats.bytesRead??0)+n;
    }finally{await h.close();}
    for(const row of rows)if(!onMatch(JSON.parse(row)))return false;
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
  const unrestrictedScan=isUnrestricted();
  const sharedContentQueue:{p:string;name:string}[]=[];
  type LoadedSearchFile =
    | { kind:"stream"; item:{p:string;name:string}; st:Awaited<ReturnType<typeof checked>> }
    | { kind:"skipped"; skipped:"binary" }
    | { kind:"miss"; name:string; b:Buffer }
    | { kind:"office"; name:string; b:Buffer; officeExt:string }
    | { kind:"text"; name:string; b:Buffer; text:string };
  const checkContentSize=(name:string,st:Awaited<ReturnType<typeof checked>>):{isDoc:boolean;ext:string}|undefined=>{
    const ext=extname(name).toLowerCase();
    if(wantDocs&&documentExtensions.has(ext)){
      if(st.size>BigInt(docCap(ext))){stats.oversize++;noteSkip(stats,"oversize");return undefined;}
      return {isDoc:true,ext};
    }
    if(st.size>BigInt(fileCap)){stats.oversize++;return undefined;}
    return {isDoc:false,ext};
  };
  const classifyContentBuffer=(name:string,b:Buffer):LoadedSearchFile=>{
    if(!filters.regex){
      const check=bufferMayMatch(b);
      if(check==="binary")return {kind:"skipped",skipped:"binary"};
      if(check==="miss")return {kind:"miss",name,b};
    }
    return {kind:"text",name,b,text:decode(b)};
  };
  const processContentItemUnrestricted=async(item:{p:string;name:string},budget:{used:number;waiters:(()=>void)[]}):Promise<LoadedSearchFile|null>=>{
    const h=await open(item.p,"r");
    let reserved=0;
    try{
      const st=await h.stat({bigint:true});
      if(!st.isFile())return null;
      const meta=checkContentSize(item.name,st);
      if(!meta)return null;
      if(!meta.isDoc&&!filters.regex&&st.size>BigInt(bufferedSearchMiB*1024*1024))return {kind:"stream",item,st};
      const total=Number(st.size);
      if(total===0)return {kind:"text",name:item.name,b:Buffer.alloc(0),text:""};
      const maxBudget=32*1024*1024;
      while(budget.used>0&&budget.used+total>maxBudget){
        signal.throwIfAborted();
        await new Promise<void>(resolve=>{
          const wake=()=>{signal.removeEventListener("abort",wake);resolve();};
          budget.waiters.push(wake);
          signal.addEventListener("abort",wake,{once:true});
        });
        signal.throwIfAborted();
      }
      budget.used+=total;reserved=total;
      const b=Buffer.allocUnsafe(total);
      const off=await readHandleBytes(h,b,0,total,signal,!meta.isDoc);
      if(off===-1)return {kind:"skipped",skipped:"binary"};
      const data=b.subarray(0,off);
      if(meta.isDoc)return {kind:"office",name:item.name,b:data,officeExt:meta.ext};
      return classifyContentBuffer(item.name,data);
    }finally{
      try{await h.close();}
      finally{
        if(reserved){
          budget.used-=reserved;
          const wake=budget.waiters.splice(0);
          for(const fn of wake)fn();
        }
      }
    }
  };
  const drainLoadedResults=async(loaded:PromiseSettledResult<LoadedSearchFile|null>[])=>{
    for(const res of loaded){
      signal.throwIfAborted();
      if(res.status==="rejected"){noteSkip(stats,classifySkip(res.reason));continue;}
      const value=res.value;
      if(!value)continue;
      if(value.kind==="stream"){
        try{if(!await streamLiteral(value.item.p,value.item.name,value.st))return false;}
        catch(e){signal.throwIfAborted();stats.streamSkipped=(stats.streamSkipped??0)+1;noteSkip(stats,classifySkip(e));}
        continue;
      }
      if(value.kind==="skipped"){noteSkip(stats,value.skipped);continue;}
      stats.filesRead=(stats.filesRead??0)+1;
      stats.bytesRead=(stats.bytesRead??0)+value.b.length;
      if(value.kind==="miss")continue;
      if(value.kind==="office"){
        try{
          const hits=await filters.officeSearch!(value.name,value.b,value.officeExt,signal);
          for(const hit of hits){if(!onMatch(hit))return false;}
        }catch(e){if(signal.aborted)throw e;noteSkip(stats,"officeError");}
        continue;
      }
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
  const drainContentQueue=async(queue:{p:string;name:string}[])=>{
    if(!queue.length)return true;
    lastContentFlush=performance.now();
    const items=queue.splice(0);
    if(unrestrictedScan){
      const budget={used:0,waiters:[] as (()=>void)[]};
      for(let i=0;i<items.length;i+=64){
        signal.throwIfAborted();
        const loaded=await Promise.allSettled(items.slice(i,i+64).map(item=>processContentItemUnrestricted(item,budget)));
        if(!await drainLoadedResults(loaded))return false;
      }
      return true;
    }
    // Validate in parallel, then bound simultaneous file contents by actual
    // size. Small files keep the full IO concurrency; large files cannot
    // allocate 32 times the configured per-file limit at once.
    const inspected=await Promise.allSettled(items.map(async item=>({item,st:await checked(item.p)})));
    const ready:{item:{p:string;name:string};st:Awaited<ReturnType<typeof checked>>;meta:{isDoc:boolean;ext:string}}[]=[];
    for(const res of inspected){
      signal.throwIfAborted();
      if(res.status==="rejected"){noteSkip(stats,classifySkip(res.reason));continue;}
      if(!res.value.st.isFile())continue;
      const meta=checkContentSize(res.value.item.name,res.value.st);
      if(meta)ready.push({...res.value,meta});
    }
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
      const loaded=await Promise.allSettled(group.map(async ({item,st,meta}):Promise<LoadedSearchFile>=>{
        if(meta.isDoc){
          const {b}=await bytes(item.p,0,docCap(meta.ext),true,st,signal,false);
          return {kind:"office",name:item.name,b,officeExt:meta.ext};
        }
        if(!filters.regex&&st.size>BigInt(bufferedSearchMiB*1024*1024))return {kind:"stream",item,st};
        let b:Buffer;
        try{({b}=await bytes(item.p,0,fileCap,true,st,signal,true));}
        catch(e){if(e instanceof Refusal&&e.message.startsWith("Binary file."))return {kind:"skipped",skipped:"binary"};throw e;}
        return classifyContentBuffer(item.name,b);
      }));
      if(!await drainLoadedResults(loaded))return false;
    }
    return true;
  };
  let lastFlush=performance.now(),lastContentFlush=lastFlush;
  try{
    let initialStat:Awaited<ReturnType<typeof checked>>;
    try{initialStat=await checked(initial);}
    catch(e){
      if(signal.aborted||e instanceof Refusal)throw e;
      if((e as NodeJS.ErrnoException)?.code==="ENOENT")reject("Search path not found.");
      throw e;
    }
    if(!initialStat.isDirectory()){
      if(!initialStat.isFile())reject("Search path must be a regular file or directory.");
      if(!contents)reject("Search path is a file, not a directory. Set in_content=true to search inside it.");
      if(filters.officeSearch&&documentExtensions.has(extname(initial).toLowerCase()))wantDocs=true;
      stats.scanned=1;
      const completed=await reader.use(dirname(initial),async()=>{
        if(!await drainContentQueue([{p:initial,name:workspacePath(initial)}]))return false;
        return flush();
      });
      return completed;
    }
    for(let di=0;di<dirs.length;di++){
      signal.throwIfAborted();
      const dir=dirs[di]!;
      const completed=await reader.use(dir,async()=>{
        signal.throwIfAborted();
        if(!unrestrictedScan||di>0)await checked(dir);
        stats.directories=(stats.directories??0)+1;
        const depth=dir===initial?1:relative(initial,dir).split("\\").length+1;
        const descend=filters.depth===undefined||depth<filters.depth;
        const contentQueue=unrestrictedScan?sharedContentQueue:[];
        const drainContent=()=>drainContentQueue(contentQueue);
        const contentDue=()=>contentQueue.length>=(unrestrictedScan?64:32)||(unrestrictedScan&&contentQueue.length>0&&performance.now()-lastContentFlush>=250);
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
            if(!unrestrictedScan)continue;
          }
          const lowerExt=entry.isFile()?extname(entry.name).toLowerCase():"";
          if(entry.isFile()&&extensions.size&&!extensions.has(lowerExt))continue;
          if(contents&&entry.isFile()&&!explicitTarget&&knownBinaryExtensions.has(lowerExt)){noteSkip(stats,"binary");continue;}
          if(contents&&entry.isFile()&&!wantDocs&&documentExtensions.has(lowerExt)&&!explicitTarget){noteSkip(stats,"binary");continue;}
          if(!contents&&filters.nameOnly&&!filters.regex&&!filters.globs?.length&&!filters.excludeGlobs?.length&&entry.isFile()&&matchAt(entry.name)<0)continue;
          try {
            const full=join(dir,entry.name);
            if(glob(full,filters.excludeGlobs))continue;
            const included=!filters.globs?.length||glob(full,filters.globs);
            if(!included && !entry.isDirectory())continue;
            const name=workspacePath(full);
            const value=filters.nameOnly?entry.name:name;
            const found=!contents&&included&&(filters.regex||matchAt(value)>=0);
            if(!entry.isDirectory()&&!contents&&!found)continue;
            const p=unrestrictedScan?full:file(name,true);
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
              if(contentDue() && !await drainContent())return false;
              continue;
            }
            const st=await checked(p);
            if(contents && st.isFile() && included) {
              contentQueue.push({p,name});
              if(contentDue() && !await drainContent())return false;
            }
          } catch(e) {if(signal.aborted) throw e;noteSkip(stats,classifySkip(e));}
        }
        if((!unrestrictedScan||contentDue())&&!await drainContent())return false;
        return flushNames();
      }).catch(e=>{
        if(signal.aborted||dir===initial||!canSkipDirectory(e))throw e;
        pendingNames.length=0;
        noteSkip(stats,classifySkip(e));
        return true;
      });
      if(!completed)return false;
    }
    if(unrestrictedScan&&!await drainContentQueue(sharedContentQueue))return false;
    return await flush();
  }finally{reader.close();}
}
