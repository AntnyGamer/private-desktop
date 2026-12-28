import { spawn, execFile, type ChildProcessWithoutNullStreams } from "node:child_process";
import {EventEmitter,once} from "node:events";
import { promisify } from "node:util";
import { readFile, writeFile, unlink, lstat, statfs, opendir, mkdir, rm } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { join, extname, dirname, relative, isAbsolute, basename } from "node:path";
import { hostname, platform, arch, totalmem, freemem, uptime } from "node:os";
import { base, env, helper, policy, reject, file, guard, Refusal, isUnrestricted, renameWithRetry } from "./local.ts";
import { resolvePowerShell } from "./env.ts";
import { binary, copyResolved, putBinary, makeTree, scanMatches, maxSearchLimit, documentExtensions, imageExtensions, type ScanStats } from "./files.ts";
import { formatsPythonPath, sha256Hex } from "./runtime-config.ts";
import { policySchema } from "./settings-policy.ts";
import { runPipeResult } from "./process.ts";

const cap=policy.editMiB*1024*1024;
const maxResponseBytes=Math.ceil(Math.max(cap,128*1024*1024)*4/3)+512000;
const python=formatsPythonPath(base);
const formatWorkerScript=join(base,"src","formats.py");
const maxIdleFormatWorkers=2;
const formatIdleMs=300_000;
const formatRecycleCalls=200;
const formatRecyclePayloadBytes=8*1024*1024;
type FormatWorker={
  child:ChildProcessWithoutNullStreams;
  dead:boolean;
  calls:number;
  buffer:Buffer;
  timer?:ReturnType<typeof setTimeout>;
};
const idleFormatWorkers:FormatWorker[]=[];
let formatPoolGen=0;
function setFormatRef(worker:FormatWorker,active:boolean){
  const fn=active?"ref":"unref";
  worker.child[fn]();
  for(const stream of [worker.child.stdin,worker.child.stdout,worker.child.stderr]){
    (stream as {ref?:()=>void;unref?:()=>void})[fn]?.();
  }
}
function destroyFormatWorker(worker:FormatWorker){
  worker.dead=true;
  if(worker.timer){clearTimeout(worker.timer);worker.timer=undefined;}
  try{worker.child.stdin.end();}catch{}
  try{if(worker.child.exitCode===null&&worker.child.signalCode===null)worker.child.kill();}catch{}
}
function acquireFormatWorker():FormatWorker{
  while(idleFormatWorkers.length){
    const worker=idleFormatWorkers.pop()!;
    if(worker.timer){clearTimeout(worker.timer);worker.timer=undefined;}
    if(!worker.dead&&worker.child.exitCode===null&&worker.child.signalCode===null&&worker.child.stdin.writable){
      setFormatRef(worker,true);
      return worker;
    }
    destroyFormatWorker(worker);
  }
  const child=spawn(python,["-I",formatWorkerScript,"--serve"],{cwd:base,env,windowsHide:true});
  const worker:FormatWorker={child,dead:false,calls:0,buffer:Buffer.alloc(0)};
  child.stderr.resume();
  child.stdin.on("error",()=>{worker.dead=true;});
  child.on("error",()=>{worker.dead=true;});
  child.once("exit",()=>{worker.dead=true;});
  return worker;
}
function releaseFormatWorker(worker:FormatWorker,recycle:boolean){
  if(recycle||worker.dead||worker.calls>=formatRecycleCalls||idleFormatWorkers.length>=maxIdleFormatWorkers||worker.child.exitCode!==null||worker.child.signalCode!==null||!worker.child.stdin.writable||worker.buffer.length>0){
    destroyFormatWorker(worker);
    return;
  }
  worker.timer=setTimeout(()=>{
    const idx=idleFormatWorkers.indexOf(worker);
    if(idx>=0)idleFormatWorkers.splice(idx,1);
    destroyFormatWorker(worker);
  },formatIdleMs);
  worker.timer.unref();
  setFormatRef(worker,false);
  idleFormatWorkers.push(worker);
}
export function closeFormatWorkers(){
  formatPoolGen++;
  for(const worker of idleFormatWorkers.splice(0))destroyFormatWorker(worker);
}
async function runFormatWorker(payload:object,signal:AbortSignal,timeoutMs=45000){
  signal.throwIfAborted();
  const encoded=JSON.stringify(payload);
  const timeout=AbortSignal.timeout(timeoutMs);
  const timeoutMessage="Document processing timed out after "+timeoutMs/1000+" seconds.";
  const combined=AbortSignal.any([signal,timeout]);
  const gen=formatPoolGen;
  const worker=acquireFormatWorker();
  let recycle=encoded.length>formatRecyclePayloadBytes;
  let failed=false;
  try{
    const value=await new Promise<any>((resolve,rejectPromise)=>{
      let settled=false;
      const chunks:Buffer[]=[];
      let bufferedBytes=0;
      const done=(fn:()=>void)=>{
        if(settled)return;
        settled=true;
        worker.child.stdout.off("data",onData);
        worker.child.off("error",onError);
        worker.child.off("close",onClose);
        combined.removeEventListener("abort",onAbort);
        fn();
      };
      const onError=(err:NodeJS.ErrnoException)=>{
        worker.dead=true;
        done(()=>rejectPromise(new Refusal(err.code==="ENOENT"?"Python formats environment is missing. Run scripts/Setup-Private-Desktop.ps1.":"Could not start the document worker.")));
      };
      const onClose=()=>{
        worker.dead=true;
        done(()=>rejectPromise(new Refusal(timeout.aborted?timeoutMessage:"Document worker returned invalid output. Check dependencies and file integrity.")));
      };
      const onAbort=()=>{
        destroyFormatWorker(worker);
        done(()=>rejectPromise(timeout.aborted?new Refusal(timeoutMessage):signal.reason));
      };
      const onData=(chunk:Buffer)=>{
        const nl=chunk.indexOf(10);
        if(nl<0){
          bufferedBytes+=chunk.length;
          if(bufferedBytes>maxResponseBytes){destroyFormatWorker(worker);done(()=>rejectPromise(new Refusal("Document output exceeds the configured size limit.")));return;}
          chunks.push(chunk);
          return;
        }
        const lineLen=bufferedBytes+nl;
        if(lineLen>maxResponseBytes){destroyFormatWorker(worker);done(()=>rejectPromise(new Refusal("Document output exceeds the configured size limit.")));return;}
        chunks.push(chunk.subarray(0,nl));
        const line=chunks.length===1?chunks[0]!:Buffer.concat(chunks,lineLen);
        worker.buffer=chunk.subarray(nl+1);
        if(line.length>formatRecyclePayloadBytes)recycle=true;
        try{
          const parsed=JSON.parse(line.toString("utf8"));
          if(parsed?.error){
            const msg=typeof parsed.error==="string"&&parsed.error.length<=300?parsed.error:"Document processing failed. Check format, range, size, dependencies and encryption.";
            done(()=>rejectPromise(new Refusal(msg)));
          }else done(()=>resolve(parsed));
        }catch{
          destroyFormatWorker(worker);
          done(()=>rejectPromise(new Refusal("Document worker returned invalid output. Check dependencies and file integrity.")));
        }
      };
      worker.child.stdout.on("data",onData);
      worker.child.once("error",onError);
      worker.child.once("close",onClose);
      combined.addEventListener("abort",onAbort,{once:true});
      if(combined.aborted){onAbort();return;}
      if(!worker.child.stdin.writable){destroyFormatWorker(worker);done(()=>rejectPromise(new Refusal("Could not start the document worker.")));return;}
      worker.calls++;
      try{worker.child.stdin.write(encoded+"\n");}
      catch{destroyFormatWorker(worker);done(()=>rejectPromise(new Refusal("Could not communicate with the document worker.")));}
    });
    return value;
  }catch(e){
    failed=!(e instanceof Refusal)||worker.dead;
    signal.throwIfAborted();
    if(e instanceof Refusal)throw e;
    reject("Document processing failed or exceeded limits. Check dependencies and file format.");
  }finally{
    releaseFormatWorker(worker,recycle||failed||signal.aborted||timeout.aborted||formatPoolGen!==gen);
  }
}
export async function downscaleImage(buffer:Buffer,signal:AbortSignal,maxDimension=1200,previewFormat:"jpeg"|"png"="jpeg"){
  const result=await runFormatWorker({format:"image",op:"preview",data:buffer.toString("base64"),preview_format:previewFormat,max_dimension:maxDimension},signal);
  if(typeof result?.image!=="string"||result.image.length>120000)reject("Browser screenshot exceeds preview limit.");
  return result as {image:string;width:number;height:number;previewWidth:number;previewHeight:number;mimeType?:"image/jpeg"|"image/png"};
}
export class ImageResult {
  readonly metadata:object;
  readonly data:string;
  readonly mimeType:"image/jpeg"|"image/png";
  constructor(metadata:object,data:string,mimeType:"image/jpeg"|"image/png"="image/jpeg"){this.metadata=metadata;this.data=data;this.mimeType=mimeType;}
}
export async function formatOp(path:string,format:string,op:string,args:object,signal:AbortSignal,expected?:string,outputPath?:string) {
  const ext=extname(path).toLowerCase();
  if(format==="image"?!imageExtensions.has(ext):ext!=="."+format)
    reject("File extension does not match format.");
  if(outputPath && (format!=="pdf" || op!=="edit" || extname(outputPath).toLowerCase()!==".pdf"))
    reject("A separate output path must be a new PDF for an edit.");
  let data="";
  let sha:string|undefined;
  if(op!=="create") {
    const readCap=(format==="pdf"&&(op==="read"||op==="render")||format==="image")?Math.max(cap,32*1024*1024):cap;
    const {b}=await binary(path,0,readCap,true,signal);
    data=b.toString("base64");
    sha=sha256Hex(b);
    if(expected && expected!==sha) reject("File changed.");
  }
  const result=await runFormatWorker({...args,format,op,data},signal);
  signal.throwIfAborted();
  if(op==="create" || op==="edit") {
    if(typeof result.data!=="string") reject("Missing document output.");
    const written=await putBinary(outputPath??path,Buffer.from(result.data,"base64"),outputPath?undefined:op==="edit"?sha:expected,signal);
    return outputPath?{...written,sourcePath:path,sourceSha256:sha}:written;
  }
  if(format==="image" || op==="render") {
    const {image,mimeType="image/jpeg",...metadata}=result;
    if(typeof image!=="string" || image.length>120000 || !["image/jpeg","image/png"].includes(mimeType)) reject("Invalid image preview.");
    return new ImageResult({path,sha256:sha,...metadata},image,mimeType);
  }
  // Fit complete blocks before sending the page. Preserve both document and text cursors.
  if(op==="read"&&(format==="pdf"||format==="docx")){
    const items=result.pages??result.blocks;
    if(Array.isArray(items)){
      let cost=0;
      for(let i=0;i<items.length;i++){
        cost+=JSON.stringify(items[i]).length+1;
        if(i>0&&cost>90000){items.length=i;result.next=result.offset+i;break;}
      }
    }
  }
  return {path,sha256:sha,...result};
}

export async function formatInfo(path:string,signal:AbortSignal){
  const ext=extname(path).toLowerCase();
  if(documentExtensions.has(ext)){
    const readCap=ext===".pdf"?Math.max(cap,32*1024*1024):cap;
    const {b}=await binary(path,0,readCap,true,signal);
    return runFormatWorker({format:ext.slice(1),op:"info",data:b.toString("base64")},signal);
  }
  return undefined;
}
async function searchOfficeBytes(name:string,data:Buffer,ext:string,queries:string[],options:{caseSensitive?:boolean;regex?:boolean},signal:AbortSignal,search:Search){
  const fmt=ext.startsWith(".")?ext.slice(1).toLowerCase():ext.toLowerCase();
  if(!["xlsx","xlsm","xls","docx","pdf"].includes(fmt))return [];
  const res=await runFormatWorker({format:fmt,op:"search",data:data.toString("base64"),queries,case_sensitive:!!options.caseSensitive,regex:!!options.regex,max_results:search.resultLimit-search.rows.length+1},signal);
  if(res.truncated)search.stats.officeTruncated=(search.stats.officeTruncated??0)+1;
  if(res.encrypted){
    search.stats.encrypted=(search.stats.encrypted??0)+1;
    search.stats.skipped++;
  }
  const matches=Array.isArray(res?.matches)?res.matches:[];
  return matches.map((m:Record<string,unknown>)=>({path:name,...m,officeFormat:fmt}));
}
export async function pdfSource(path:string,expected:string,remaining:number,signal:AbortSignal){
  if(extname(path).toLowerCase()!==".pdf")reject("Inserted source must be a PDF.");
  if(remaining<=0)reject("Combined source PDF size exceeds the limit.");
  signal.throwIfAborted();
  const {b}=await binary(path,0,remaining,true,signal);
  if(sha256Hex(b)!==expected)reject("Inserted source PDF changed.");
  signal.throwIfAborted();
  return b;
}

export const defaultSearchPage=100;
type Search={id:string;resultLimit:number;controller:AbortController;rows:string[];costs:number[];size:number;done:boolean;truncated:boolean;hasExclusions:boolean;error?:string;created:number;first?:number;finished?:number;stats:ScanStats;changed:EventEmitter;pruneTimer?:ReturnType<typeof setTimeout>;notifyTimer?:ReturnType<typeof setImmediate>};
function searchTiming(s:Search){
  return {elapsedMs:(s.finished??Date.now())-s.created,firstResultMs:s.first===undefined?null:s.first-s.created};
}
export class Searches {
  private entries=new Map<string,Search>();
  private clearTimers(s:Search){
    if(s.pruneTimer){clearTimeout(s.pruneTimer);s.pruneTimer=undefined;}
    if(s.notifyTimer){clearImmediate(s.notifyTimer);s.notifyTimer=undefined;}
  }
  private scheduleNotify(s:Search){
    if(s.rows.length===1){s.changed.emit("changed");return;}
    if(s.notifyTimer)return;
    s.notifyTimer=setImmediate(()=>{
      s.notifyTimer=undefined;
      if(!s.done)s.changed.emit("changed");
    });
  }
  start(path:string,query:string,contents:boolean,filters:Parameters<typeof scanMatches>[5]={},resultLimit=maxSearchLimit,timeoutSeconds=300) {
    file(path,true);
    if(this.entries.size>=12){
      const oldest=Array.from(this.entries.values()).find(s=>s.done);
      if(!oldest)reject("All search slots are active. Stop a search first.");
      this.clearTimers(oldest);
      this.entries.delete(oldest.id);
    }
    const changed=new EventEmitter();
    changed.setMaxListeners(0);
    const hasExclusions=Boolean(filters.excludeDirectories?.length);
    const s:Search={id:randomUUID(),resultLimit,controller:new AbortController(),rows:[],costs:[],size:0,done:false,truncated:false,hasExclusions,created:Date.now(),stats:{scanned:0,skipped:0,oversize:0},changed};
    this.entries.set(s.id,s);
    void (async()=>{
      try{
        const queries=[query,...(filters.alternatives??[])];
        const officeSearch=filters.officeSearch??((name:string,data:Buffer,ext:string,sig:AbortSignal)=>
          searchOfficeBytes(name,data,ext,queries,{caseSensitive:filters.caseSensitive,regex:filters.regex},sig,s));
        const complete=await scanMatches(path,query,contents,AbortSignal.any([s.controller.signal,AbortSignal.timeout(timeoutSeconds*1000)]),s.stats,{...filters,officeSearch,resultLimit},row=>{
          if(s.rows.length>=s.resultLimit)return false;
          // Cache the measured JSON. A small substring can otherwise retain the entire source file.
          const encoded=JSON.stringify(row);
          const cost=Buffer.byteLength(encoded)+1;
          if(cost>90000){s.error="A result exceeds the page budget. Reduce the search context.";return false;}
          if(s.size+cost>8*1024*1024){s.error="Result memory limit reached. Reduce context or narrow the path.";return false;}
          s.first??=Date.now();
          s.size+=cost;s.costs.push(cost);s.rows.push(encoded);
          this.scheduleNotify(s);
          return true; // The next match proves truncation. An exact fit can be complete.
        });
        s.truncated=!complete||!!s.stats.regexTruncated||!!s.stats.officeTruncated||!!s.stats.encrypted||!!s.stats.streamSkipped||!!s.stats.skipReasons?.officeError;
      } catch(e) {s.truncated=true;s.error=s.controller.signal.aborted?"Cancelled":e instanceof Refusal?e.message:
        e instanceof Error&&e.name==="TimeoutError"?"Search reached "+timeoutSeconds+" seconds. Narrow the path or exclude generated folders.":"Search stopped. Check the folder path and access permissions.";}
      finally {
        if(s.notifyTimer){clearImmediate(s.notifyTimer);s.notifyTimer=undefined;}
        s.done=true;s.finished=Date.now();s.changed.emit("changed");s.changed.emit("done");
        if(this.entries.get(s.id)===s){
          const t=setTimeout(()=>{if(this.entries.get(s.id)===s)this.entries.delete(s.id);},600000);
          t.unref();
          s.pruneTimer=t;
        }
        const finished=Array.from(this.entries.values()).filter(x=>x.done).sort((a,b)=>(a.finished??0)-(b.finished??0));
        let cachedBytes=finished.reduce((sum,x)=>sum+x.size,0);
        while(finished.length>1 && cachedBytes>24*1024*1024){
          const oldest=finished.shift()!;
          cachedBytes-=oldest.size;
          this.clearTimers(oldest);
          this.entries.delete(oldest.id);
        }
      }
    })();
    return this.page(s.id,0,defaultSearchPage);
  }
  async waitPage(id:string,offset:number,limit:number,wait:number,signal:AbortSignal,until:"first"|"page"|"done"="first"){
    const s=this.entries.get(id)??reject("Unknown or expired search.");
    if(wait>0){
      const waiting=AbortSignal.any([signal,AbortSignal.timeout(wait)]);
      const wanted=until==="page"?limit:1;
      const minimum=offset<0?Math.min(-offset,wanted):offset+wanted;
      while(!s.done && !waiting.aborted && (until==="done" || s.rows.length<minimum)){
        await once(s.changed,until==="done"?"done":"changed",{signal:waiting}).catch(()=>{});
      }
    }
    signal.throwIfAborted();
    return this.page(id,offset,limit);
  }
  page(id:string,offset:number,limit:number) {
    const s=this.entries.get(id)??reject("Unknown or expired search.");
    const results:object[]=[];
    let size=0;
    const startIdx=offset<0?Math.max(0,s.rows.length+offset):offset;
    const endIdx=Math.min(s.rows.length,startIdx+limit);
    for(let i=startIdx;i<endIdx;i++){
      const cost=s.costs[i]!;
      if(size+cost>90000)break;
      size+=cost;results.push(JSON.parse(s.rows[i]!));
    }
    const next=s.done && startIdx+results.length>=s.rows.length?null:startIdx+results.length;
    const exclusionHint=!s.hasExclusions&&s.stats.scanned>=5000&&(!s.done||s.truncated)?" Pass exclude_directories (for example [\"node_modules\", \".git\", \"dist\"]) to narrow large trees.":"";
    return {search:id,resultLimit:s.resultLimit,results,offset:startIdx,next,available:s.rows.length,done:s.done,truncated:s.truncated,error:s.error,...s.stats,...searchTiming(s),
      note:(s.done?(s.truncated?"Search incomplete. Check result, time and memory limits, regex truncation and skipped or encrypted documents.":"Search finished; skipped and oversize files are reported separately."):"Search running. Use get_more_search_results with next and wait_ms.")+exclusionHint};
  }
  list(){return Array.from(this.entries.values(),s=>({search:s.id,available:s.rows.length,done:s.done,truncated:s.truncated,error:s.error,...s.stats,...searchTiming(s),created:new Date(s.created).toISOString()}));}
  stop(id:string){const s=this.entries.get(id)??reject("Unknown search.");this.clearTimers(s);s.controller.abort();this.entries.delete(id);return {stopped:id};}
  close(){for(const s of this.entries.values()){this.clearTimers(s);s.controller.abort();}this.entries.clear();}
}
function archiveFormat(archivePath:string):"zip"|"tar"|"targz"{
  const lower=archivePath.toLowerCase();
  if(lower.endsWith(".tar.gz")||lower.endsWith(".tgz"))return "targz";
  if(lower.endsWith(".tar"))return "tar";
  if(lower.endsWith(".zip"))return "zip";
  reject("Supported archive formats: .zip, .tar, .tar.gz, .tgz.");
}
type ArchiveOptions={target?:string;entries?:string[];offset?:number;limit?:number;sha256?:string;max_mib?:number;max_files?:number;background?:boolean};
export const archiveMaxMiB=1024,archiveMaxFiles=10000;
// Creation and extraction already share the serial write queue. Bound concurrent
// read-only listings by the maximum temporary space they can reserve together.
let listingBytes=0;
export async function archiveOp(action:"list"|"create"|"extract",archivePath:string,options:ArchiveOptions,signal:AbortSignal){
  const fmt=archiveFormat(archivePath);
  const maxBytes=(options.max_mib??128)*1024*1024,maxFiles=options.max_files??1000;
  if(!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>archiveMaxMiB*1024*1024||
      !Number.isInteger(maxFiles)||maxFiles<1||maxFiles>archiveMaxFiles)reject("Invalid archive limits.");
  const stage=join(base,".runtime","archive-stage-"+randomUUID());
  signal.throwIfAborted();
  const reservation=action==="list"?maxBytes:0;
  if(listingBytes+reservation>archiveMaxMiB*1024*1024)reject("Archive listing space is busy. Finish another list first.");
  listingBytes+=reservation;
  let created=false;
  try{
    await mkdir(stage,{mode:0o700});
    created=true;
    return await guard([stage],()=>stagedArchive(action,archivePath,fmt,options,stage,maxBytes,maxFiles,signal),signal);
  }finally{
    if(created)await rm(stage,{recursive:true,force:true,maxRetries:4}).catch(()=>{}); // Crash leftovers are swept by start.ts.
    listingBytes-=reservation;
  }
}
async function stagedArchive(action:"list"|"create"|"extract",archivePath:string,fmt:string,options:ArchiveOptions,
    stage:string,archiveCap:number,maxFiles:number,signal:AbortSignal){
  const bundle=join(stage,"bundle");
  const timeoutMs=options.background?900000:45000;
  const request={format:fmt,op:action,stage:basename(stage),maxBytes:archiveCap,maxFiles};
  if(action==="list"){
    const {sha256}=await copyResolved(file(archivePath),bundle,archivePath,signal,{maxBytes:archiveCap,digest:options.sha256});
    const result=await runFormatWorker({...request,sha256,offset:options.offset??0,limit:options.limit??100},signal);
    return {path:archivePath,format:fmt,sha256,...result};
  }
  if(action==="create"){
    if(!options.entries?.length)reject("Supply entries to archive.");
    const packed:{arcname:string;sha256:string;bytes:number}[]=[];
    let total=0,metadataBytes=0;
    const seen=new Set<string>();
    const addFile=async(itemPath:string,arcname:string)=>{
      signal.throwIfAborted();
      if(packed.length>=maxFiles)reject("Archive creation exceeds the requested file count.");
      const cleanName=arcname.replaceAll("\\","/").replace(/^(?:~\/|@[^/]+\/|[A-Za-z]:\/)+/,"").replace(/^(?:\.\/)+/,"").replace(/^\/+/,"");
      if(!cleanName||cleanName==="."||cleanName.split("/").includes("..")||seen.has(cleanName.toLowerCase()))reject("Archive entry names must be unique and relative.");
      metadataBytes+=Buffer.byteLength(cleanName);
      if(metadataBytes>4*1024*1024)reject("Archive entry names exceed the metadata budget.");
      const {bytes,sha256}=await copyResolved(file(itemPath),join(stage,String(packed.length)),itemPath,signal,{maxBytes:archiveCap-total});
      total+=bytes;
      seen.add(cleanName.toLowerCase());
      packed.push({arcname:cleanName,bytes,sha256});
    };
    const walkEntry=async(entryPath:string,arcPrefix?:string)=>{
      signal.throwIfAborted();
      const abs=file(entryPath,true);
      const st=await lstat(abs);
      if(st.isSymbolicLink())reject("Symlinks cannot be added to archives.");
      if(st.isDirectory()){
        const basePrefix=(arcPrefix??entryPath.replace(/[\\/]+$/,"").split(/[\\/]/).at(-1)??"dir");
        if(abs.toLowerCase()===stage.toLowerCase())return;
        for await(const child of await opendir(abs)){
          signal.throwIfAborted();
          if(child.isSymbolicLink())continue;
          const childRel=entryPath.replace(/[\\/]+$/,"")+"/"+child.name;
          await walkEntry(childRel,basePrefix+"/"+child.name);
        }
        return;
      }
      await addFile(entryPath,arcPrefix??entryPath);
    };
    for(const item of options.entries){
      await walkEntry(item);
    }
    const result=await runFormatWorker({...request,entries:packed},signal,timeoutMs);
    if(typeof result?.sha256!=="string")reject("Missing archive output.");
    const written=await copyResolved(bundle,file(archivePath),archivePath,signal,{maxBytes:archiveCap,expected:options.sha256,digest:result.sha256});
    return {...written,format:fmt,entryCount:packed.length};
  }
  if(!options.target)reject("Supply target directory for extraction.");
  const targetDir=file(options.target,true);
  const trimmedTarget=options.target.replace(/[\\/]+$/,"");
  const targetPrefix=/^[A-Za-z]:$/.test(trimmedTarget)?trimmedTarget+"/":(trimmedTarget?trimmedTarget+"/":"");
  const targetNorm=trimmedTarget||".";
  const {sha256:sha}=await copyResolved(file(archivePath),bundle,archivePath,signal,{maxBytes:archiveCap,digest:options.sha256});
  const result=await runFormatWorker({...request,sha256:sha},signal,timeoutMs);
  if(!Array.isArray(result?.files)||result.files.length>maxFiles)reject("Invalid archive extraction output.");
  // Validate every entry path and check for existing targets, case-insensitive duplicates,
  // reserved Windows device names, and file/directory overlaps before creating directories.
  const reserved=/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
  const validated:{destPath:string;parent:string;source:string;digest:string}[]=[];
  const seenFiles=new Set<string>();
  for(const [index,entry] of result.files.entries()){
    signal.throwIfAborted();
    if(typeof entry?.name!=="string"||typeof entry?.sha256!=="string"||!/^[0-9a-f]{64}$/.test(entry.sha256))reject("Invalid archive entry.");
    const cleanedEntry:string=entry.name.replace(/^(?:\.\/)+/,"");
    if(!cleanedEntry||cleanedEntry===".")continue;
    const parts=cleanedEntry.split("/").filter(Boolean);
    if(cleanedEntry.length>8192||!parts.length||parts.some(p=>p==="."||p===".."||p.includes(":")||p.includes("\\")||/[. ]$/.test(p)||reserved.test(p)||/[\x00-\x1f<>\"|?*]/.test(p)))
      reject("Refused unsafe archive entry path.");
    const relTarget=parts.join("/");
    const relKey=relTarget.toLowerCase();
    if(seenFiles.has(relKey))reject("Archive contains conflicting entry paths.");
    seenFiles.add(relKey);
    const destFull=join(targetDir,...parts);
    const check=relative(targetDir,destFull);
    if(!check||check.startsWith("..")||isAbsolute(check))reject("Archive entry escapes target directory.");
    const destPath=targetPrefix+relTarget;
    file(destPath);
    if(await lstat(destFull).catch(()=>null))reject("Extraction refused because destination exists: "+relTarget);
    validated.push({destPath,parent:dirname(destPath),source:join(stage,String(index)),digest:entry.sha256});
  }
  // Compare adjacent paths with trailing separators to detect file/child
  // collisions without retaining every prefix of deeply nested paths.
  const keys=Array.from(seenFiles,key=>key+"/").sort();
  for(let i=1;i<keys.length;i++){
    if(keys[i]!.startsWith(keys[i-1]!))reject("Archive contains conflicting file and directory paths.");
  }
  await makeTree(options.target,signal);
  const extracted:string[]=[];
  const createdDirs=new Set<string>();
  let remaining=archiveCap;
  try{
    for(const item of validated){
      signal.throwIfAborted();
      if(!createdDirs.has(item.parent.toLowerCase())&&item.parent.toLowerCase()!==targetNorm.toLowerCase()){
        await makeTree(item.parent,signal);
        createdDirs.add(item.parent.toLowerCase());
      }
      const written=await copyResolved(item.source,file(item.destPath),item.destPath,signal,{maxBytes:remaining,digest:item.digest});
      remaining-=written.bytes;
      extracted.push(item.destPath);
    }
  }catch(err){
    if(!extracted.length)throw err;
    reject("Extraction stopped after committing "+extracted.length+" files. Existing files were retained. Check the target before retrying.");
  }
  const files:string[]=[];
  let cost=0;
  for(const name of extracted){
    cost+=JSON.stringify(name).length+1;
    if(files.length>=100||cost>80000)break;
    files.push(name);
  }
  return {path:archivePath,sha256:sha,target:options.target,extractedCount:extracted.length,files,truncated:extracted.length>files.length};
}
export async function localDriveInfo(){
  const unrestricted=isUnrestricted();
  const letters=unrestricted
    ?Array.from({length:26},(_,i)=>String.fromCharCode(65+i))
    :[...new Set(policy.ordinaryDrives)];
  const drives=(await Promise.all(letters.map(async drive=>{
    const path=drive+":\\";
    try{
      const v=await statfs(path,{bigint:true});
      return {drive:path,totalBytes:Number(v.blocks*v.bsize),freeBytes:Number(v.bfree*v.bsize),availableBytes:Number(v.bavail*v.bsize)};
    }catch{return unrestricted?undefined:{drive:path,unavailable:true};}
  }))).filter(d=>d!==undefined);
  return {drives,note:unrestricted?"All accessible local drives.":"Locally authorized ordinary drives only."};
}
export function systemInfo(){return {hostname:hostname(),platform:platform(),architecture:arch(),memoryBytes:totalmem(),freeMemoryBytes:freemem(),uptimeSeconds:uptime()};}
const sqliteExtensions=new Set([".sqlite",".sqlite3",".db",".db3"]);
export async function readSqlite(path:string,options:{action?:"tables"|"schema"|"query";table?:string;query?:string;offset?:number;limit?:number;include_internal?:boolean},signal:AbortSignal){
  const ext=extname(path).toLowerCase();
  if(!sqliteExtensions.has(ext))reject("Supported SQLite extensions: .sqlite, .sqlite3, .db, .db3.");
  const p=file(path);
  return guard([dirname(p)],async()=>{
    const st=await lstat(p);
    if(!st.isFile()||st.isSymbolicLink())reject("Expected a regular SQLite database file.");
    const timeout=AbortSignal.timeout(10000);
    const response=await runPipeResult(python,["-I",join(base,"src","read-sqlite.py")],
      JSON.stringify({path:p,action:options.action??"tables",table:options.table,query:options.query,offset:options.offset,limit:options.limit,include_internal:Boolean(options.include_internal)}),
      AbortSignal.any([signal,timeout]),262144);
    signal.throwIfAborted();
    if(response.overflow)reject("SQLite output exceeded size limit.");
    let parsed;
    try { parsed=JSON.parse(response.stdout); }
    catch { reject("Could not read SQLite database."); }
    if(response.code!==0||parsed?.error)reject(typeof parsed?.error==="string"?parsed.error:"Could not read SQLite database.");
    return {path,...parsed};
  },signal);
}

const execFileAsync=promisify(execFile);
const pwsh=resolvePowerShell(env);
export async function processInfo(pid:number,signal:AbortSignal) {
  try{
    const {stdout}=await execFileAsync(helper,["process-info",String(pid)],{env,windowsHide:true,signal,timeout:8000});
    return JSON.parse(stdout);
  }catch(e:any){
    signal.throwIfAborted();
    if(e?.code===3)reject("Process not found or already exited.");
    if(e?.code===4)reject("Windows denied access to this process's details.");
    throw e;
  }
}
export async function killReviewedProcess(pid:number,name:string,started:string,signal:AbortSignal) {
  if(pid===process.pid || pid<5 || !/^[a-zA-Z0-9_. -]{1,120}$/.test(name) || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z$/.test(started))
    reject("Invalid or protected process.");
  if(!isUnrestricted() && /^(?:system|idle|lsass|csrss|smss|wininit|winlogon|services|svchost|explorer|node|pwsh|powershell|cmd|privatepc(?:-v[0-9]+)?|tunnel-client|desktop.?commander)$/i.test(name))
    reject("Protected process. Use the owned-session controls.");
  const command='$ErrorActionPreference="Stop"; $p=Get-Process -Id '+pid+'; $null=$p.Handle; if($p.ProcessName -cne "'+name+'" -or $p.StartTime.ToUniversalTime().ToString("o") -cne "'+started+'"){throw "Process changed"}; $c=Get-CimInstance Win32_Process -Filter "ProcessId = '+pid+'"; $o=Invoke-CimMethod -InputObject $c -MethodName GetOwner; if($o.ReturnValue -ne 0 -or ($o.Domain+"\\"+$o.User) -ne [Security.Principal.WindowsIdentity]::GetCurrent().Name){throw "Different owner"}; $p.Kill(); $p.WaitForExit(5000)';
  try{
    const {stdout}=await execFileAsync(pwsh,["-NoProfile","-NonInteractive","-Command",command],{env,windowsHide:true,signal,timeout:10000});
    return {pid,exited:stdout.trim().toLowerCase()==="true"};
  }catch(e:any){
    signal.throwIfAborted();
    const err=String(e?.stderr??e?.message??"");
    if(/cannot find a process/i.test(err))reject("Process not found or already exited.");
    if(/Process changed/i.test(err))reject("Process identity changed since inspection. Run list_processes with the exact pid again.");
    if(/Different owner/i.test(err))reject("Process belongs to a different Windows user.");
    if(/access is denied/i.test(err))reject("Windows denied termination of this process.");
    throw e;
  }
}
let editingConfig=false;
export async function setLocalLimit(key:"outputKiB"|"editMiB"|"maxSessions"|"sessionMinutes",value:number) {
  const field=policySchema.shape[key];
  const {minValue:min,maxValue:max}=field;
  if(!field.safeParse(value).success)reject(`Setting "${key}" must be an integer between ${min} and ${max}.`);
  if(editingConfig)reject("Another config change is pending.");
  editingConfig=true;
  const p=join(base,"settings.json"),temp=join(base,".runtime","settings-"+randomUUID()+".tmp");
  try {
    const st=await lstat(p);
    if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1)reject("Protected settings path.");
    const config=JSON.parse(await readFile(p,"utf8"));
    config[key]=value;
    await writeFile(temp,JSON.stringify(config,null,2)+"\n",{flag:"wx"});
    const now=await lstat(p);
    if(now.ino!==st.ino||now.mtimeMs!==st.mtimeMs||now.size!==st.size)reject("Settings changed concurrently.");
    await renameWithRetry(temp,p);
    return {key,value,applies:"next connection"};
  }finally{editingConfig=false;await unlink(temp).catch(()=>{});}
}
