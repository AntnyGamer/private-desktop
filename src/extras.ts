import { spawn, execFile } from "node:child_process";
import {EventEmitter,once} from "node:events";
import { promisify } from "node:util";
import { readFile, writeFile, rename, unlink, lstat, statfs } from "node:fs/promises";
import { createHash, randomUUID } from "node:crypto";
import { join, extname } from "node:path";
import { hostname, platform, arch, totalmem, freemem, uptime } from "node:os";
import { base, env, policy, reject, file, Refusal } from "./local.ts";
import { binary, putBinary, scanMatches, type ScanStats } from "./files.ts";

const cap=policy.editMiB*1024*1024;
const python=join(base,".runtime","formats-env","Scripts","python.exe");
export class ImageResult {
  readonly metadata:object;
  readonly data:string;
  readonly mimeType:"image/jpeg"|"image/png";
  constructor(metadata:object,data:string,mimeType:"image/jpeg"|"image/png"="image/jpeg"){this.metadata=metadata;this.data=data;this.mimeType=mimeType;}
}
export async function formatOp(path:string,format:string,op:string,args:object,signal:AbortSignal,expected?:string,outputPath?:string) {
  const ext=extname(path).toLowerCase();
  if(format==="image"?![".png",".jpg",".jpeg",".webp",".bmp",".gif",".tif",".tiff",".ico",".avif"].includes(ext):ext!=="."+format)
    reject("File extension does not match format.");
  if(outputPath && (format!=="pdf" || op!=="edit" || extname(outputPath).toLowerCase()!==".pdf"))
    reject("A separate output path must be a new PDF for an edit.");
  let data="";
  let sha:string|undefined;
  if(op!=="create") {
    const readCap=(format==="pdf"&&(op==="read"||op==="render")||format==="image")?Math.max(cap,32*1024*1024):cap;
    const {b}=await binary(path,0,readCap,true);
    data=b.toString("base64");
    sha=createHash("sha256").update(b).digest("hex");
    if(expected && expected!==sha) reject("File changed.");
  }
  const timeout=AbortSignal.timeout(45000);
  const result=await new Promise<any>((resolve,rejectPromise)=>{
    const child=spawn(python,["-I",join(base,"src","formats.py")],
      {cwd:base,env,windowsHide:true,signal:AbortSignal.any([signal,timeout])});
    const chunks:Buffer[]=[];
    let size=0,overflow=false;
    child.stdout.on("data",(chunk:Buffer)=>{
      size+=chunk.length;
      if(size>Math.ceil(cap*4/3)+512000){overflow=true;child.kill();rejectPromise(new Refusal("Document output exceeds the configured size limit."));}
      else chunks.push(chunk);
    });
    child.stderr.resume();
    child.stdin.on("error",()=>{});
    child.on("error",(err:NodeJS.ErrnoException)=>rejectPromise(new Refusal(err.code==="ENOENT"?"Python formats environment is missing. Run Setup-Private-Desktop.ps1.":"Could not start the document worker.")));
    child.on("close",code=>{
      if(overflow)return;
      if(timeout.aborted){rejectPromise(new Refusal("Document processing timed out after 45 seconds."));return;}
      try { const value=JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if(code!==0 || value.error) {
          const msg=typeof value?.error==="string"&&value.error.length<=300?value.error:"Document processing failed. Check format, range, size, dependencies and encryption.";
          rejectPromise(new Refusal(msg));
        } else resolve(value);
      } catch{rejectPromise(new Refusal("Document worker returned invalid output. Check dependencies and file integrity."));}
    });
    child.stdin.end(JSON.stringify({...args,format,op,data}));
  }).catch(e=>{
    signal.throwIfAborted();
    if(e instanceof Refusal)throw e;
    reject("Document processing failed or exceeded limits. Check dependencies and file format.");
  });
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
  return {path,sha256:sha,...result};
}

export async function pdfSource(path:string,expected:string,remaining:number,signal:AbortSignal){
  if(extname(path).toLowerCase()!==".pdf")reject("Inserted source must be a PDF.");
  if(remaining<=0)reject("Combined source PDF size exceeds the limit.");
  signal.throwIfAborted();
  const {b}=await binary(path,0,remaining,true);
  if(createHash("sha256").update(b).digest("hex")!==expected)reject("Inserted source PDF changed.");
  signal.throwIfAborted();
  return b;
}

type Search={id:string;resultLimit:number;controller:AbortController;rows:object[];costs:number[];size:number;done:boolean;truncated:boolean;error?:string;created:number;first?:number;finished?:number;stats:ScanStats;changed:EventEmitter};
function searchTiming(s:Search){
  return {elapsedMs:(s.finished??Date.now())-s.created,firstResultMs:s.first===undefined?null:s.first-s.created};
}
export class Searches {
  private entries=new Map<string,Search>();
  start(path:string,query:string,contents:boolean,filters:Parameters<typeof scanMatches>[5]={},resultLimit=3000) {
    file(path,true);
    if(this.entries.size>=12){
      const oldest=Array.from(this.entries.values()).find(s=>s.done);
      if(!oldest)reject("All search slots are active. Stop a search first.");
      this.entries.delete(oldest.id);
    }
    const s:Search={id:randomUUID(),resultLimit,controller:new AbortController(),rows:[],costs:[],size:0,done:false,truncated:false,created:Date.now(),stats:{scanned:0,skipped:0,oversize:0},changed:new EventEmitter()};
    this.entries.set(s.id,s);
    void (async()=>{
      try{
        const complete=await scanMatches(path,query,contents,AbortSignal.any([s.controller.signal,AbortSignal.timeout(300000)]),s.stats,{...filters,resultLimit},row=>{
          if(s.rows.length>=s.resultLimit)return false;
          const cost=Buffer.byteLength(JSON.stringify(row))+1;
          if(s.size+cost>8*1024*1024){s.error="Result memory limit reached. Reduce context or narrow the path.";return false;}
          s.first??=Date.now();
          s.size+=cost;s.costs.push(cost);s.rows.push(row);
          s.changed.emit("changed");
          return s.resultLimit===3000||s.rows.length<s.resultLimit;
        });
        s.truncated=!complete||!!s.stats.regexTruncated;
      } catch(e) {s.truncated=true;s.error=s.controller.signal.aborted?"Cancelled":e instanceof Refusal?e.message:
        e instanceof Error&&e.name==="TimeoutError"?"Search reached five minutes. Narrow the path or exclude generated folders.":"Search stopped. Check the folder path and access permissions.";}
      finally {s.done=true;s.finished=Date.now();s.changed.emit("changed");s.changed.emit("done");if(this.entries.get(s.id)===s){const t=setTimeout(()=>{if(this.entries.get(s.id)===s)this.entries.delete(s.id);},600000);t.unref();}}
    })();
    return this.page(s.id,0,50);
  }
  async waitPage(id:string,offset:number,limit:number,wait:number,signal:AbortSignal,until:"first"|"page"|"done"="first"){
    const s=this.entries.get(id)??reject("Unknown or expired search.");
    if(wait>0){
      const waiting=AbortSignal.any([signal,AbortSignal.timeout(wait)]);
      while(!s.done && !waiting.aborted && (until==="done" || (until==="page"?offset+limit>s.rows.length:offset>=s.rows.length))){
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
    for(let i=offset;i<s.rows.length&&i<offset+limit;i++){
      const cost=s.costs[i]!;
      if(size+cost>90000)break;
      size+=cost;results.push(s.rows[i]!);
    }
    return {search:id,resultLimit:s.resultLimit,results,next:s.done && offset+results.length>=s.rows.length?null:offset+results.length,available:s.rows.length,done:s.done,truncated:s.truncated,error:s.error,...s.stats,...searchTiming(s),
      note:s.done?(s.truncated?"Search ended at a limit or a regex output was incomplete. Narrow the search for exhaustive results.":"Search finished; skipped and oversize files are reported separately."):"Search running. Use get_more_search_results with next and wait_ms."};
  }
  list(){return Array.from(this.entries.values(),s=>({search:s.id,available:s.rows.length,done:s.done,truncated:s.truncated,error:s.error,...s.stats,...searchTiming(s),created:new Date(s.created).toISOString()}));}
  stop(id:string){const s=this.entries.get(id)??reject("Unknown search.");s.controller.abort();this.entries.delete(id);return {stopped:id};}
  close(){for(const s of this.entries.values())s.controller.abort();this.entries.clear();}
}
export async function localDriveInfo(){
  const drives=await Promise.all([...new Set(policy.ordinaryDrives)].map(async drive=>{
    const path=drive+":\\";
    try{
      const v=await statfs(path,{bigint:true});
      return {drive:path,totalBytes:Number(v.blocks*v.bsize),freeBytes:Number(v.bfree*v.bsize),availableBytes:Number(v.bavail*v.bsize)};
    }catch{return {drive:path,unavailable:true};}
  }));
  return {drives,note:"Locally authorized ordinary drives only."};
}
export function systemInfo(){return {hostname:hostname(),platform:platform(),architecture:arch(),memoryBytes:totalmem(),freeMemoryBytes:freemem(),uptimeSeconds:uptime()};}

const pwsh="C:\\Program Files\\PowerShell\\7\\pwsh.exe";
export async function processInfo(pid:number,signal:AbortSignal) {
  const cmd='$p=Get-Process -Id '+pid+' -ErrorAction Stop; [pscustomobject]@{pid=$p.Id;name=$p.ProcessName;started=$p.StartTime.ToUniversalTime().ToString("o");memoryBytes=$p.WorkingSet64;cpuSeconds=if($null -ne $p.CPU){[math]::Round($p.CPU,2)}else{$null}}|ConvertTo-Json -Compress';
  try{
    const {stdout}=await promisify(execFile)(pwsh,["-NoProfile","-NonInteractive","-Command",cmd],{env,windowsHide:true,signal,timeout:8000});
    return JSON.parse(stdout);
  }catch(e:any){
    signal.throwIfAborted();
    const err=String(e?.stderr??e?.message??"");
    if(/cannot find a process|not found/i.test(err))reject("Process not found or already exited.");
    if(/access is denied/i.test(err))reject("Windows denied access to this process's details.");
    throw e;
  }
}
export async function killReviewedProcess(pid:number,name:string,started:string,signal:AbortSignal) {
  if(pid===process.pid || pid<5 || !/^[a-zA-Z0-9_. -]{1,120}$/.test(name) || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z$/.test(started))
    reject("Invalid or protected process.");
  if(/^(?:system|idle|lsass|csrss|smss|wininit|winlogon|services|svchost|explorer|node|pwsh|powershell|cmd|privatepc(?:-v[0-9]+)?|tunnel-client|desktop.?commander)$/i.test(name))
    reject("Protected process. Use the owned-session controls.");
  const command='$ErrorActionPreference="Stop"; $p=Get-Process -Id '+pid+'; $null=$p.Handle; if($p.ProcessName -cne "'+name+'" -or $p.StartTime.ToUniversalTime().ToString("o") -cne "'+started+'"){throw "Process changed"}; $c=Get-CimInstance Win32_Process -Filter "ProcessId = '+pid+'"; $o=Invoke-CimMethod -InputObject $c -MethodName GetOwner; if($o.ReturnValue -ne 0 -or ($o.Domain+"\\"+$o.User) -ne [Security.Principal.WindowsIdentity]::GetCurrent().Name){throw "Different owner"}; $p.Kill(); $p.WaitForExit(5000)';
  try{
    const {stdout}=await promisify(execFile)(pwsh,["-NoProfile","-NonInteractive","-Command",command],{env,windowsHide:true,signal,timeout:10000});
    return {pid,exited:stdout.trim().toLowerCase()==="true"};
  }catch(e:any){
    signal.throwIfAborted();
    const err=String(e?.stderr??e?.message??"");
    if(/cannot find a process/i.test(err))reject("Process not found or already exited.");
    if(/Process changed/i.test(err))reject("Process identity changed since inspection. Run process_info again.");
    if(/Different owner/i.test(err))reject("Process belongs to a different Windows user.");
    if(/access is denied/i.test(err))reject("Windows denied termination of this process.");
    throw e;
  }
}
let editingConfig=false;
export async function setLocalLimit(key:"outputKiB"|"editMiB"|"maxSessions"|"sessionMinutes",value:number) {
  const max={outputKiB:65536,editMiB:64,maxSessions:64,sessionMinutes:30000}[key];
  const min={outputKiB:16,editMiB:1,maxSessions:1,sessionMinutes:1}[key];
  if(!Number.isInteger(value)||value<min||value>max)reject("Setting outside allowed range.");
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
    await rename(temp,p);
    return {key,value,applies:"next connection"};
  }finally{editingConfig=false;await unlink(temp).catch(()=>{});}
}
