import {inspectDocument,type Descriptor,type Expectation,type SnapshotFilters} from "./browser-dom.ts";
import type {Browser,BrowserContext,Page,ElementHandle,JSHandle,Request} from "playwright-core";
import {randomUUID,randomBytes} from "node:crypto";
import {lookup} from "node:dns/promises";
import {isIP,BlockList,connect,type Socket} from "node:net";
import {createServer} from "node:http";
import {once} from "node:events";
import {setTimeout as delay} from "node:timers/promises";
import {stat} from "node:fs/promises";
import {join,parse,isAbsolute} from "node:path";
import {homedir} from "node:os";
import {env,reject,Refusal,redact,policy} from "./local.ts";
import {ImageResult,downscaleImage} from "./extras.ts";
import {safeEqual} from "./runtime-config.ts";
import {displayUrl,safeOrigin} from "./url.ts";

// Defer loading playwright-core until a browser tool is actually used.
let playwrightModule:typeof import("playwright-core")|undefined;
async function loadPlaywright(){
  return (playwrightModule??=await import("playwright-core"));
}
const sensitive="input[type=password],input[type=file],input[autocomplete*=password i],input[autocomplete*=one-time-code i],input[autocomplete*=cc- i]";
const MAX_LIFETIME_MS=policy.browserMaxMinutes*60000;
const IDLE_TIMEOUT_MS=Math.min(policy.browserIdleMinutes*60000,MAX_LIFETIME_MS);
// Never silently lengthen access to an existing signed-in profile.
const ATTACH_MAX_MS=Math.min(MAX_LIFETIME_MS,4*60*60*1000);
const idleMs=(attached:boolean)=>attached?Math.min(IDLE_TIMEOUT_MS,20*60000):IDLE_TIMEOUT_MS;
export const isolatedMinutes={idle:IDLE_TIMEOUT_MS/60000,max:MAX_LIFETIME_MS/60000};
export const attachedMinutes={idle:idleMs(true)/60000,max:ATTACH_MAX_MS/60000};
const ranges=new BlockList();
for(const [network,bits] of [["0.0.0.0",8],["10.0.0.0",8],["100.64.0.0",10],["127.0.0.0",8],["169.254.0.0",16],["172.16.0.0",12],["192.0.0.0",24],["192.0.2.0",24],["192.168.0.0",16],["198.18.0.0",15],["198.51.100.0",24],["203.0.113.0",24],["224.0.0.0",3]] as const)ranges.addSubnet(network,bits,"ipv4");
const globalV6=new BlockList();globalV6.addSubnet("2000::",3,"ipv6");
for(const [network,bits] of [["2001::",23],["2001:db8::",32],["2002::",16],["3fff::",20]] as const)ranges.addSubnet(network,bits,"ipv6");
function checkedUrl(value:string,unrestricted=false){
  let u:URL;
  try{u=new URL(value);}catch{reject("Invalid browser URL.");}
  if(unrestricted){
    if(u.protocol!=="http:"&&u.protocol!=="https:")reject("Browser sessions require an HTTP or HTTPS URL.");
    return u;
  }
  if(u.protocol!=="https:"||u.username||u.password||u.port&&u.port!=="443"||isIP(u.hostname.replace(/^\[|\]$/g,""))||!u.hostname.includes(".")||/\.(?:local|localhost|internal|test|home|lan|invalid)$/i.test(u.hostname))
    reject("Browser sessions require an explicit public HTTPS hostname, without credentials or nonstandard ports.");
  return u;
}
async function publicAddresses(host:string,signal?:AbortSignal){
  signal?.throwIfAborted();
  const timer=new AbortController();
  const rows=await Promise.race([lookup(host,{all:true,verbatim:true}),new Promise<never>((_resolve,fail)=>{
    const id=setTimeout(()=>fail(new BrowserFailure("dns","timeout","browser_dns_timeout","Browser DNS lookup timed out.")),8000);
    timer.signal.addEventListener("abort",()=>clearTimeout(id),{once:true});
    if(signal){
      const cancelled=()=>fail(signal.reason);
      signal.addEventListener("abort",cancelled,{once:true});
      timer.signal.addEventListener("abort",()=>signal.removeEventListener("abort",cancelled),{once:true});
      if(signal.aborted)cancelled();
    }
  })]).finally(()=>timer.abort());
  if(!rows.length||!rows.every(v=>v.family===4?!ranges.check(v.address,"ipv4"):v.family===6&&globalV6.check(v.address,"ipv6")&&!ranges.check(v.address,"ipv6")))reject("Host did not resolve exclusively to public addresses.");
  return rows;
}
// CONNECT-only loopback proxy. Enforces approved TLS hosts and pins each
// connection to an address validated by this process, including redirects.
export async function scopedProxy(allowed:Set<string>){
  const sockets=new Set<Socket>();
  const proxyAbort=new AbortController();
  let closed=false;
  let proxyClose:Promise<void>|undefined;
  const username="private-desktop",password=randomBytes(24).toString("base64url");
  const expected=Buffer.from("Basic "+Buffer.from(username+":"+password).toString("base64"));
  const server=createServer((_req,res)=>{res.writeHead(403,{connection:"close"});res.end();});
  server.maxConnections=64;
  server.headersTimeout=5000;
  server.requestTimeout=10000;
  server.on("connection",socket=>{sockets.add(socket);socket.once("close",()=>sockets.delete(socket));socket.on("error",()=>{});socket.setTimeout(15000,()=>socket.destroy());});
  server.on("connect",(req,client,head)=>{
    void (async()=>{
      let upstream:Socket|undefined;
      let statusCode=403;
      let statusText="Forbidden";
      const clientAbort=new AbortController();
      const onClientClose=()=>{clientAbort.abort();upstream?.destroy();};
      client.once("close",onClientClose);
      try{
        const auth=Buffer.from(String(req.headers["proxy-authorization"]??""));
        if(!safeEqual(auth,expected)){
          client.end("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Private Desktop\"\r\nConnection: close\r\n\r\n");return;
        }
        const authority=req.url??"";
        if(!/^[a-z0-9.-]+:443$/i.test(authority))throw new Error("Unapproved authority");
        const u=checkedUrl("https://"+authority);
        if(!allowed.has(u.origin))throw new Error("Unapproved host");
        (client as Socket).setTimeout(30000,()=>client.destroy());
        let addresses:Awaited<ReturnType<typeof publicAddresses>>;
        try{
          addresses=await publicAddresses(u.hostname,AbortSignal.any([proxyAbort.signal,clientAbort.signal]));
        }catch(err){
          if(err instanceof Refusal){statusCode=403;statusText="Forbidden";}
          else if(err instanceof BrowserFailure&&err.detail==="timeout"){statusCode=504;statusText="Gateway Timeout";}
          else{statusCode=502;statusText="Bad Gateway";}
          throw err;
        }
        if(closed||client.destroyed)return;
        // Prefer IPv4 first, then fall back across up to 4 validated public addresses.
        const seenAddr=new Set<string>();
        const addrCandidates=[...addresses.filter(a=>a.family===4),...addresses.filter(a=>a.family===6)].filter(a=>{
          const key=a.family+":"+a.address;
          if(seenAddr.has(key))return false;
          seenAddr.add(key);
          return true;
        }).slice(0,4);
        statusCode=502;statusText="Bad Gateway";
        let connectedSocket:Socket|undefined;
        let lastConnectError:unknown;
        for(const address of addrCandidates){
          if(closed||client.destroyed)return;
          const attempt=connect({host:address.address,port:443,family:address.family});
          attempt.on("error",()=>{});
          upstream=attempt;
          sockets.add(attempt);
          attempt.once("close",()=>{sockets.delete(attempt);});
          let connectTimedOut=false;
          try{
            await new Promise<void>((resolve,fail)=>{
              const timer=setTimeout(()=>{connectTimedOut=true;attempt.destroy();fail(new Error("Connect timeout"));},5000);
              timer.unref();
              const connected=()=>{clearTimeout(timer);attempt.off("close",closedEarly);attempt.off("error",failed);resolve();};
              const closedEarly=()=>{clearTimeout(timer);attempt.off("connect",connected);attempt.off("error",failed);fail(new Error("Connection closed"));};
              const failed=(error:Error)=>{clearTimeout(timer);attempt.off("connect",connected);attempt.off("close",closedEarly);fail(error);};
              attempt.once("connect",connected);attempt.once("close",closedEarly);attempt.once("error",failed);
            });
            if(closed||client.destroyed){attempt.destroy();return;}
            connectedSocket=attempt;
            break;
          }catch(err){
            lastConnectError=err;
            statusCode=connectTimedOut?504:502;
            statusText=connectTimedOut?"Gateway Timeout":"Bad Gateway";
            if(upstream===attempt)upstream=undefined;
            attempt.destroy();
          }
        }
        if(!connectedSocket)throw lastConnectError??new Error("Upstream connection failed");
        const socket=connectedSocket;
        socket.once("close",()=>{client.off("close",onClientClose);client.destroy();});
        socket.on("error",()=>client.destroy());
        socket.setTimeout(120000,()=>socket.destroy());
        (client as Socket).setTimeout(120000,()=>client.destroy());
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if(head.length)socket.write(head);
        client.pipe(socket);socket.pipe(client);
      }catch{
        if(upstream){upstream.destroy();upstream=undefined;}
        if(!client.destroyed)client.end("HTTP/1.1 "+statusCode+" "+statusText+"\r\nConnection: close\r\n\r\n");
      }finally{
        if(!upstream)client.off("close",onClientClose);
      }
    })();
  });
  server.on("clientError",(_error,socket)=>socket.destroy());
  server.listen({host:"127.0.0.1",port:0,exclusive:true});
  await once(server,"listening");
  const address=server.address();
  if(!address||typeof address==="string"){server.close();reject("Scoped browser proxy unavailable.");}
  return {url:"http://127.0.0.1:"+address.port,username,password,close:()=>{
    if(proxyClose)return proxyClose;
    closed=true;
    proxyAbort.abort();
    for(const socket of sockets)socket.destroy();
    proxyClose=new Promise<void>(resolve=>server.close(()=>resolve()));
    return proxyClose;
  }};
}
// Query strings/fragments can contain tokens. Never return them as metadata.
const withCloseTimeout=(promise:Promise<unknown>,ms=5000)=>{
  let timer:ReturnType<typeof setTimeout>|undefined;
  return Promise.race([promise.catch(()=>{}),new Promise<void>(resolve=>{timer=setTimeout(resolve,ms);timer.unref();})]).finally(()=>{if(timer)clearTimeout(timer);});
};
type Handle=ElementHandle<HTMLElement|SVGElement>;
export type BrowserStepKind="click"|"fill"|"select"|"check"|"uncheck"|"hover"|"press";
export type {SnapshotFilters};
export const browserWaitStates=["visible","hidden","enabled","disabled","checked","unchecked","expanded","collapsed","selected","unselected"] as const;
type BrowserWait={text?:string;ref?:string;state:typeof browserWaitStates[number];wait_ms:number};
export type BatchStep={action:BrowserStepKind;ref:string;label:string;value?:string;option?:string;key?:string;role?:string;context?:string;matchIndex?:number};
export type ActionOptions={option?:string;key?:string;role?:string;context?:string;matchIndex?:number;includeSnapshot?:boolean;snapshotQuery?:string;onDispatch?:()=>void};
export type BatchOptions=ActionOptions&{stopOnError?:boolean};
type StepResult=Record<string,unknown>&{status:"succeeded"|"failed"|"uncertain";operationMayHaveRun:boolean};
const safeBrowserKeys=new Set(["Enter","Escape","Tab","Shift+Tab","ArrowUp","ArrowDown","ArrowLeft","ArrowRight","Home","End","PageUp","PageDown","Backspace","Delete","Space"," "]);
type Inspector=ReturnType<typeof inspectDocument>;
type Target={descriptor:Descriptor;index:number;used?:boolean};
type PendingDialog={type:string;message:string};
type BrowserDiagnosticsSnapshot={browser:string;url:string;diagnostics:{console:ConsoleDiagnostic[];network:NetworkDiagnostic[]};pendingDialog?:PendingDialog;recovered?:boolean;note:string};
type BrowserSnapshotElement=Record<string,unknown>&{ref:string;tag:string;type:string;role:string;label:string;disabled:boolean;editable:boolean;navigationUrl?:string;options?:{value:string;label:string;selected?:boolean;disabled?:boolean}[];optionsTruncated?:boolean};
type BrowserSnapshot={browser:string;snapshot:string;url:string;title:string;text:string|undefined;textOffset?:number;totalCharacters?:number;nextTextOffset?:number|null;textOmitted?:boolean;elements:BrowserSnapshotElement[];elementOffset:number;totalCandidates:number;totalMatched:number;iframeCount?:number;nextElementOffset:number|null;filtered:boolean;recovered?:boolean;retriedAfterNavigation?:number;diagnostics?:{console:ConsoleDiagnostic[];network:NetworkDiagnostic[]};note:string};
type ConsoleDiagnostic={level:"error"|"warning";text:string};
type NetworkDiagnostic={status:number;method:string;url:string;resourceType:string};
type LastAttach={id:string;engine:NativeEngine;url:string;match:"address"|"origin";origin:string;shareScreenshots:boolean;maxExpires:number};
type Entry={id:string;attached?:boolean;engine?:NativeEngine;manualSignIn:boolean;shareScreenshots:boolean;generation:number;snapshotGeneration?:number;origin:string;allowed:Set<string>;proxy?:Awaited<ReturnType<typeof scopedProxy>>;browser:Browser;context:BrowserContext;page:Page;expires:number;maxExpires:number;timer:ReturnType<typeof setTimeout>;busy:boolean;mutation:boolean;dismissedDialog?:string;pendingDialog?:PendingDialog;snapshot?:string;snapshotUrl?:string;inspection?:JSHandle<Inspector>;targets:Map<string,Target>;consoleErrors:ConsoleDiagnostic[];networkErrors:NetworkDiagnostic[]};
function isTransientNavError(error:unknown){
  const msg=error instanceof Error?error.message:String(error??"");
  return /Execution context was destroyed|Cannot find context with specified id|most likely because of a navigation|Frame was detached|Page navigated during inspection/i.test(msg);
}
// A busy renderer must not turn optional evidence into a lost action receipt.
async function bounded<T>(read:Promise<T>,ms:number){
  let timer:ReturnType<typeof setTimeout>|undefined;
  try{
    return await Promise.race([read.catch(()=>undefined),new Promise<undefined>(resolve=>{timer=setTimeout(()=>resolve(undefined),Math.max(1,ms));})]);
  }finally{clearTimeout(timer);}
}
function recordConsoleDiagnostic(e:Entry,level:"error"|"warning",rawText:string){
  const text=redact(rawText).replace(/(https?:\/\/[^\s?#]+)[?#][^\s"']*/gi,"$1").slice(0,240);
  if(e.consoleErrors.length>=30)e.consoleErrors.shift();
  e.consoleErrors.push({level,text});
}
function attachDiagnostics(e:Entry){
  e.page.on("console",msg=>{
    const type=msg.type();
    if(type!=="error"&&type!=="warning")return;
    recordConsoleDiagnostic(e,type,msg.text());
  });
  e.page.on("pageerror",err=>{
    recordConsoleDiagnostic(e,"error","pageerror: "+(err?.message??err?.name??"Error"));
  });
  e.page.on("response",res=>{
    if(res.status()<400)return;
    if(safeOrigin(res.url())!==e.origin)return;
    const req=res.request();
    if(e.networkErrors.length>=30)e.networkErrors.shift();
    e.networkErrors.push({status:res.status(),method:req.method(),url:displayUrl(res.url()),resourceType:req.resourceType()});
  });
}
type Fixture={origin:string;html:string};
// Resolve a machine installation explicitly. Playwright's channel lookup uses
// the host environment, not launch({env}), and the launcher intentionally
// does not inherit arbitrary environment variables.
export async function installedEdgeExecutable(environment:NodeJS.ProcessEnv=process.env){
  const systemRoot=parse(environment.SystemRoot??environment.WINDIR??"C:\\Windows").root;
  const folders=[environment["ProgramFiles(x86)"],environment.ProgramFiles,environment.ProgramW6432,
    join(systemRoot,"Program Files (x86)"),join(systemRoot,"Program Files")];
  const seen=new Set<string>();
  for(const folder of folders){
    if(!folder||!isAbsolute(folder)||! /^[a-z]:[\\/]/i.test(folder)||seen.has(folder.toLowerCase()))continue;
    seen.add(folder.toLowerCase());
    const candidate=join(folder,"Microsoft","Edge","Application","msedge.exe");
    if(await stat(candidate).then(s=>s.isFile(),()=>false))return candidate;
  }
  throw new BrowserFailure("launch","edge_not_found","browser_launch_failed",
    "Microsoft Edge was not found in the standard machine installation folders. Install Edge or verify the local installation.");
}
export type BrowserStage="dns"|"proxy"|"launch"|"attach"|"context"|"page"|"routing"|"navigation"|"screenshot"|"session";
export class BrowserFailure extends Error {
  readonly stage:BrowserStage;
  readonly detail:string;
  readonly code:string;
  constructor(stage:BrowserStage,detail:string,code:string,message:string){super(message);this.stage=stage;this.detail=detail;this.code=code;}
}
function browserFailure(stage:BrowserStage,error:unknown){
  const raw=error instanceof Error?error.message:"";
  const candidate=(error as {code?:unknown}|null)?.code;
  // Return only known diagnostic codes, never URLs, proxy credentials,
  // full Playwright call logs, filesystem paths or arbitrary page content.
  const net=/\bnet::(ERR_[A-Z0-9_]+)\b/.exec(raw)?.[1];
  const os=typeof candidate==="string"&&/^(?:EAI_AGAIN|ENOTFOUND|EACCES|EPERM|ENOENT|EADDRINUSE|EADDRNOTAVAIL|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EINVAL|EMFILE|ENOSPC)$/.test(candidate)?candidate:undefined;
  const timeout=(!!playwrightModule&&error instanceof playwrightModule.errors.TimeoutError)||os==="ETIMEDOUT"||/timed out|timeout.*exceeded/i.test(raw);
  const detail=timeout?"timeout":net??os??(/executable (?:doesn't exist|not found)|distribution.*not found/i.test(raw)?"edge_not_found":/page is closed|target.*closed|context.*closed|browser.*closed/i.test(raw)?"browser_closed":/sandbox/i.test(raw)?"sandbox_failure":"unknown");
  const descriptions:Record<BrowserStage,string>={dns:"Could not resolve the approved browser host.",proxy:"Could not initialize the restricted browser proxy.",launch:"Could not launch Microsoft Edge.",attach:"Could not connect to the existing browser.",context:"Could not initialize the isolated Edge context.",page:"Could not create the isolated browser page.",routing:"Could not configure the browser network restrictions.",navigation:"Could not navigate to the approved website.",screenshot:"Could not capture the browser screenshot. If the tab is minimized, occluded, or busy rendering, bring it forward and retry.",session:"Browser session could not complete the requested operation."};
  return new BrowserFailure(stage,detail,timeout?"browser_"+stage+"_timeout":"browser_"+stage+"_failed",descriptions[stage]+" ("+detail+").");
}
export type NativeEngine="edge"|"chrome"|"brave";
function nativeUserDataDir(engine:NativeEngine){
  const directory=process.env.LOCALAPPDATA||join(homedir(),"AppData","Local");
  const segments=engine==="edge"?["Microsoft","Edge","User Data"]:
    engine==="brave"?["BraveSoftware","Brave-Browser","User Data"]:
    ["Google","Chrome","User Data"];
  return join(directory,...segments);
}
function nativeAttachFailure(engine:NativeEngine,error:unknown,timedOut=false){
  const raw=error instanceof Error?error.message:"";
  const os=(error as {code?:unknown}|null)?.code;
  const inspect=engine+"://inspect/#remote-debugging";
  const enable=" Open "+inspect+" in the existing browser, enable Allow remote debugging for this browser instance (if already enabled, turn it off and back on), and retry. Accept the browser's own permission prompt when shown.";
  let detail:string,message:string;
  const nestedCodes=error instanceof AggregateError?error.errors.map(e=>String((e as {code?:unknown}|null)?.code??"")):[];
  const isRefused=os==="ECONNREFUSED"||nestedCodes.includes("ECONNREFUSED")||/\bECONNREFUSED\b|connection refused/i.test(raw);
  const isTimeout=timedOut||(!!playwrightModule&&error instanceof playwrightModule.errors.TimeoutError)||os==="ETIMEDOUT"||nestedCodes.includes("ETIMEDOUT")||/timed out|timeout.*exceeded/i.test(raw);
  if(/DevToolsActivePort file not found|no default user data directory/i.test(raw)){
    detail="native_debugging_not_enabled";message="The browser has not published a native debugging endpoint."+enable;
  }else if(/invalid DevToolsActivePort/i.test(raw)){
    detail="native_debugging_marker_invalid";message="The browser's native debugging endpoint is invalid."+enable;
  }else if(isRefused||/unexpected (?:server )?response[^\r\n]*\b(?:404|410)\b/i.test(raw)){
    detail="native_debugging_endpoint_inactive";message="The existing browser's saved debugging endpoint is not listening."+enable;
  }else if(/unexpected (?:server )?response[^\r\n]*\b(?:401|403)\b|permission (?:was )?denied|access (?:was )?denied|declined|rejected by (?:the )?user|(?:HTTP|response)[: ]+?(?:status )?403/i.test(raw)){
    detail="native_browser_permission_denied";message="The browser refused the debugging connection. Approve its own permission prompt if you want to connect."+enable;
  }else if(isTimeout){
    detail="native_attach_timeout";message="The native browser connection timed out. Check the browser's permission prompt."+enable;
  }else if(/\bECONNRESET\b|socket hang up|websocket.*closed|browser.*closed/i.test(raw)){
    detail="native_browser_disconnected";message="The browser disconnected before attachment completed."+enable;
  }else{
    detail="native_attach_failed";message="Could not connect to the existing browser."+enable;
  }
  return new BrowserFailure("attach",detail,"browser_attach_failed",message);
}
// Only observe marker metadata. Playwright resolves the local endpoint and
// handles the native browser's permission prompt. Never probe guessed ports.
async function nativeMarker(engine:NativeEngine){
  try{
    const info=await stat(join(nativeUserDataDir(engine),"DevToolsActivePort"));
    if(!info.isFile()||info.size===0||info.size>1024)return "invalid";
    return [info.mtimeMs,info.ctimeMs,info.size,info.ino].join("/");
  }catch(error){
    if((error as NodeJS.ErrnoException).code==="ENOENT")return "missing";
    throw new BrowserFailure("attach","native_debugging_marker_unreadable","browser_attach_failed",
      "Cannot inspect the selected browser's debugging marker. Check the Windows user and profile permissions.");
  }
}
// connectOverCDP ignores AbortSignal; race it so cancelled/expired attach calls
// release opening immediately and disconnect any late-resolving socket safely.
async function connectOverCdpAbortable(chromium:typeof import("playwright-core").chromium,endpoint:string,timeoutMs:number,signal:AbortSignal){
  signal.throwIfAborted();
  const attempt=chromium.connectOverCDP(endpoint,{noDefaults:true,timeout:timeoutMs});
  const onAbort=()=>attempt.then(b=>b.close().catch(()=>{}),()=>{});
  let abortListener:(()=>void)|undefined;
  const aborted=new Promise<never>((_resolve,rejectPromise)=>{
    abortListener=()=>{onAbort();rejectPromise(signal.reason);};
    signal.addEventListener("abort",abortListener,{once:true});
    if(signal.aborted)abortListener();
  });
  try{return await Promise.race([attempt,aborted]);}
  finally{if(abortListener)signal.removeEventListener("abort",abortListener);}
}
async function connectNative(engine:NativeEngine,signal:AbortSignal){
  signal.throwIfAborted();
  const endpoint="remote-debugging://"+(engine==="edge"?"msedge":"chrome")+"?userDataDir="+encodeURIComponent(nativeUserDataDir(engine));
  const deadline=Date.now()+60000;
  let marker=await nativeMarker(engine);
  for(let attempt=0;;attempt++){
    signal.throwIfAborted();
    let failure:BrowserFailure;
    if(marker==="missing"||marker==="invalid"){
      failure=nativeAttachFailure(engine,new Error(marker==="missing"?"DevToolsActivePort file not found":"invalid DevToolsActivePort"));
    }else{
      const {chromium}=await loadPlaywright();
      try{return await connectOverCdpAbortable(chromium,endpoint,Math.max(1,deadline-Date.now()),signal);}
      catch(error){
        signal.throwIfAborted();
        failure=nativeAttachFailure(engine,error,Date.now()>=deadline-500);
      }
    }
    // Startup and toggling debugging can replace the file just after a refusal.
    // Only a newly published marker warrants another connection. Never retry
    // a denial, a permission timeout or an unchanged inactive endpoint.
    if(attempt||!["native_debugging_not_enabled","native_debugging_marker_invalid","native_debugging_endpoint_inactive"].includes(failure.detail))throw failure;
    const until=Math.min(deadline,Date.now()+600);
    while(true){
      const next=await nativeMarker(engine);
      if(next!==marker&&next!=="missing"&&next!=="invalid"){marker=next;break;}
      if(Date.now()>=until)throw failure;
      await delay(75,undefined,{signal});
    }
  }
}
export class BrowserSessions{
  private entry?:Entry;
  private lastAttach?:LastAttach;
  private opening=false;
  private openingAbort?:AbortController;
  private openingDone?:Promise<void>;
  private closing=false;
  private closeTask?:Promise<{closed:boolean;browser?:string}>;
  private closingId?:string;
  // Test fixture injection is available to local tests only, never to MCP tools.
  private readonly connectExisting:(engine:NativeEngine,signal:AbortSignal)=>Promise<Browser>;
  private readonly downscale:(buffer:Buffer,signal:AbortSignal,maxDimension?:number,previewFormat?:"jpeg"|"png")=>ReturnType<typeof downscaleImage>;
  private readonly unrestricted:boolean;
  constructor(privateFixture?:Fixture,connectExisting:(engine:NativeEngine,signal:AbortSignal)=>Promise<Browser>=connectNative,downscale:(buffer:Buffer,signal:AbortSignal,maxDimension?:number,previewFormat?:"jpeg"|"png")=>ReturnType<typeof downscaleImage>=downscaleImage,unrestricted=false){this.fixture=privateFixture;this.connectExisting=connectExisting;this.downscale=downscale;this.unrestricted=unrestricted;}
  private readonly fixture?:Fixture;
  private shownUrl(value:string){return this.unrestricted?value:displayUrl(value);}
  private touchSession(e:Entry){
    const now=Date.now();
    if(now>=e.maxExpires)return false;
    e.expires=Math.min(e.maxExpires,now+idleMs(!!e.attached));
    clearTimeout(e.timer);
    e.timer=setTimeout(()=>{void this.close(e.id,false).catch(()=>{});},Math.max(0,e.expires-now));
    e.timer.unref();
    return true;
  }
  private async checkPendingDialog(e:Entry){
    if(!e.pendingDialog)return;
    const alive=await bounded(e.page.evaluate(()=>true),500);
    if(alive===true){e.pendingDialog=undefined;return;}
    throw new BrowserFailure("session","blocking_dialog","local_refusal",
      "A blocking "+e.pendingDialog.type+" dialog is open in the attached browser tab. Handle it in the browser and retry.");
  }
  list(){
    const e=this.entry;
    if(e&&!this.opening&&e.expires>Date.now()&&e.browser.isConnected()&&!e.page.isClosed()){
      return [{browser:e.id,origin:e.origin,url:e.manualSignIn?e.origin:this.shownUrl(e.page.url()),expires:new Date(e.expires).toISOString(),maxExpires:new Date(e.maxExpires).toISOString(),idleMinutes:idleMs(!!e.attached)/60000,busy:e.busy,attached:!!e.attached,engine:e.engine,manualSignIn:e.manualSignIn,shareScreenshots:!e.manualSignIn&&(this.unrestricted||e.shareScreenshots),...(e.pendingDialog?{pendingDialog:e.pendingDialog}:{})}];
    }
    const saved=this.lastAttach;
    if(saved&&!this.opening&&!this.closing&&Date.now()<saved.maxExpires){
      return [{browser:saved.id,origin:saved.origin,url:this.shownUrl(saved.url),expires:new Date(saved.maxExpires).toISOString(),maxExpires:new Date(saved.maxExpires).toISOString(),idleMinutes:attachedMinutes.idle,busy:false,attached:true,engine:saved.engine,manualSignIn:false,shareScreenshots:this.unrestricted||saved.shareScreenshots,disconnected:true,recoverable:true}];
    }
    return [];
  }
  canShareScreenshot(id:string){
    const e=this.entry;
    if(e&&e.id===id&&!e.manualSignIn&&(this.unrestricted||e.shareScreenshots)&&e.expires>Date.now()&&e.browser.isConnected()&&!e.page.isClosed()&&(this.unrestricted||safeOrigin(e.page.url())===e.origin))return true;
    const saved=this.lastAttach;
    return !!saved&&saved.id===id&&!this.closing&&Date.now()<saved.maxExpires&&(this.unrestricted||saved.shareScreenshots);
  }
  private get(id:string,allowManual=false){
    const e=this.entry;
    if(!e||e.id!==id||e.expires<=Date.now()||!e.browser.isConnected()||e.page.isClosed())reject("Browser session closed or expired. Open a new authorized session.");
    if(this.opening)reject("Browser initialization is not complete.");
    if(e.manualSignIn&&!allowManual)reject("Manual sign-in is in progress. Complete sign-in locally and approve browser_resume before sharing the page.");
    return e;
  }
  private isRecoverable(id:string){
    return !this.closing&&!this.opening&&!!this.lastAttach&&this.lastAttach.id===id&&Date.now()<this.lastAttach.maxExpires;
  }
  private async ensureLive(id:string,signal:AbortSignal,allowManual=false):Promise<{entry:Entry;recovered:boolean}>{
    signal.throwIfAborted();
    if(this.opening)reject("Browser initialization is not complete.");
    const current=this.entry;
    if(current&&current.id===id&&current.expires>Date.now()&&current.maxExpires>Date.now()&&current.browser.isConnected()&&!current.page.isClosed()){
      this.touchSession(current);
      if(current.manualSignIn&&!allowManual)reject("Manual sign-in is in progress. Complete sign-in locally and approve browser_resume before sharing the page.");
      return {entry:current,recovered:false};
    }
    if(!this.isRecoverable(id)){
      if(current&&current.id===id)await this.close(id,false).catch(()=>{});
      reject("Browser session closed or expired. Open a new authorized session.");
    }
    const saved=this.lastAttach!;
    if(current)await this.close(current.id,false).catch(()=>{});
    if(this.closeTask)await this.closeTask.catch(()=>{});
    signal.throwIfAborted();
    await this.attach(saved.engine,saved.url,signal,saved.match,saved.shareScreenshots,saved.id,saved.maxExpires);
    const reconnected=this.get(id,allowManual);
    return {entry:reconnected,recovered:true};
  }
  private ensureScope(e:Entry){
    if(!this.unrestricted&&safeOrigin(e.page.url())!==e.origin)reject("Page is outside the authorized website. Close or navigate to an approved page.");
  }
  private async clearTargets(e:Entry){
    const inspection=e.inspection;
    e.inspection=undefined;
    e.targets.clear();e.snapshot=undefined;e.snapshotUrl=undefined;e.snapshotGeneration=undefined;
    await inspection?.dispose().catch(()=>{});
  }
  private async use<T>(id:string,signal:AbortSignal,fn:(e:Entry,recovered:boolean)=>Promise<T>,allowRecoverBeforeStart=true){
    signal.throwIfAborted();
    const {entry:e,recovered}=allowRecoverBeforeStart?await this.ensureLive(id,signal):{entry:this.get(id),recovered:false};
    if(!allowRecoverBeforeStart)this.touchSession(e);
    if(e.busy)reject("Another operation is running in this browser session.");
    e.busy=true;
    const abort=()=>{void this.close(id,false).catch(()=>{});};
    signal.addEventListener("abort",abort,{once:true});
    try{
      const value=await fn(e,recovered);
      signal.throwIfAborted();
      if(this.entry!==e||e.expires<=Date.now()){
        if(!allowRecoverBeforeStart)return value; // Preserve action receipts on disconnection.
        reject("Browser session closed or expired.");
      }
      this.touchSession(e);
      return value;
    }
    catch(error){
      signal.throwIfAborted();
      if(error instanceof Refusal||error instanceof BrowserFailure)throw error;
      if(this.entry!==e||e.expires<=Date.now()||!e.browser.isConnected()||e.page.isClosed())reject("Browser session closed or expired. Open a new authorized session.");
      if(error instanceof Error&&error.message==="Page origin changed")this.ensureScope(e);
      throw browserFailure("session",error);
    }
    finally{signal.removeEventListener("abort",abort);e.busy=false;}
  }
  assertCanOpen(){
    if(this.closing||this.opening||this.entry||this.closeTask)reject("A browser session is active, opening or closing. Use list_active and browser_close before opening another.");
  }
  validateOpen(url:string,additionalOrigins:string[],headless=false,manualSignIn=false){
    if(manualSignIn&&headless)reject("Manual sign-in requires a visible browser window.");
    this.assertCanOpen();
    const fixture=this.fixture;
    const primary=fixture&&new URL(url).origin===fixture.origin?new URL(url):checkedUrl(url,this.unrestricted);
    const allowed=new Set([primary.origin]);
    for(const value of additionalOrigins){
      const u=checkedUrl(value,this.unrestricted);
      if(!this.unrestricted&&(u.pathname!=="/"||u.search||u.hash))reject("Additional resource origins must be bare HTTPS origins.");
      allowed.add(u.origin);
    }
    return {primary,allowed,fixture};
  }
  async open(url:string,additionalOrigins:string[],headless:boolean,signal:AbortSignal,shareScreenshots=false,manualSignIn=false){
    signal.throwIfAborted();
    const {primary,allowed,fixture}=this.validateOpen(url,additionalOrigins,headless,manualSignIn);
    this.lastAttach=undefined;
    this.opening=true;
    const localAbort=new AbortController();
    this.openingAbort=localAbort;
    signal=AbortSignal.any([signal,localAbort.signal]);
    let finished!:()=>void;
    this.openingDone=new Promise<void>(resolve=>{finished=resolve;});
    let browser:Browser|undefined,proxy:Awaited<ReturnType<typeof scopedProxy>>|undefined;
    let stage:BrowserStage="dns";
    let opened:Entry|undefined;
    const cancelled=()=>{
      if(opened&&this.entry===opened)void this.close(opened.id,false).catch(()=>{});
      else {void proxy?.close().catch(()=>{});void browser?.close().catch(()=>{});}
    };
    signal.addEventListener("abort",cancelled,{once:true});
    try{
      if(!this.unrestricted&&!fixture)await Promise.all([...allowed].map(origin=>publicAddresses(new URL(origin).hostname,signal)));
      signal.throwIfAborted();
      stage="proxy";proxy=this.unrestricted?undefined:await scopedProxy(allowed);
      stage="launch";
      const [executablePath,{chromium}]=await Promise.all([installedEdgeExecutable(),loadPlaywright()]);
      signal.throwIfAborted();
      browser=await chromium.launch({channel:"msedge",executablePath,headless,chromiumSandbox:true,env,timeout:15000,...(proxy?{proxy:{server:proxy.url,username:proxy.username,password:proxy.password,bypass:"<-loopback>"}}:{}),args:["--disable-sync","--disable-background-networking","--no-first-run","--disable-quic","--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]});
      signal.throwIfAborted();
      if(this.closing)reject("Browser service is closing.");
      stage="context";const context=await browser.newContext({viewport:{width:1200,height:800},acceptDownloads:this.unrestricted,serviceWorkers:this.unrestricted?"allow":"block",ignoreHTTPSErrors:this.unrestricted});
      context.setDefaultTimeout(6500);context.setDefaultNavigationTimeout(15000);
      signal.throwIfAborted();stage="page";const page=await context.newPage();
      signal.throwIfAborted();if(this.closing)reject("Browser service is closing.");
      const id=randomUUID(),now=Date.now(),maxExpires=now+MAX_LIFETIME_MS,expires=now+IDLE_TIMEOUT_MS;
      const timer=setTimeout(()=>{void this.close(id,false).catch(()=>{});},IDLE_TIMEOUT_MS);timer.unref();
      const e:Entry={id,manualSignIn,shareScreenshots,generation:0,origin:primary.origin,allowed,proxy,browser,context,page,expires,maxExpires,timer,busy:true,mutation:false,targets:new Map(),consoleErrors:[],networkErrors:[]};
      attachDiagnostics(e);
      this.entry=e;opened=e;
      browser.on("disconnected",()=>{if(this.entry===e){void this.close(id,false).catch(()=>{});}});
      page.on("framenavigated",frame=>{if(frame===page.mainFrame()){e.generation++;if(this.unrestricted){const next=safeOrigin(frame.url());if(next&&next!=="null")e.origin=next;}}});
      page.on("close",()=>{if(this.entry===e)void this.close(id,false).catch(()=>{});});
      page.on("crash",()=>{if(this.entry===e)void this.close(id,false).catch(()=>{});});
      // Prevent blocking alert/confirm/prompt/beforeunload dialogs from wedging isolated automation.
      page.on("dialog",dialog=>{e.dismissedDialog=dialog.type();recordConsoleDiagnostic(e,"warning","Dismissed blocking "+dialog.type()+" dialog.");void dialog.dismiss().catch(()=>{});});
      context.on("page",p=>{if(p!==page)void p.close().catch(()=>{});});
      if(!this.unrestricted){
        page.on("download",d=>{void d.cancel().catch(()=>{});});
        stage="routing";await context.routeWebSocket("**/*",ws=>{void ws.close().catch(()=>{});});
        await context.route("**/*",async route=>{
          try{
            const req=route.request(),u=new URL(req.url());
            if(u.protocol!=="https:"||!e.allowed.has(u.origin)||u.username||u.password||!["GET","HEAD"].includes(req.method())&&!e.mutation&&!e.manualSignIn){await route.abort("blockedbyclient");return;}
            // Top-level and iframe documents must remain on the chosen site;
            // additional origins are GET/HEAD subresources only.
            if(req.isNavigationRequest()&&u.origin!==e.origin||u.origin!==e.origin&&!["GET","HEAD"].includes(req.method())){await route.abort("blockedbyclient");return;}
            if(fixture&&u.origin===fixture.origin){await route.fulfill({status:200,contentType:"text/html; charset=utf-8",body:fixture.html});return;}
            await route.continue();
          }catch{await route.abort("blockedbyclient").catch(()=>{});}
        });
      }else if(fixture){
        stage="routing";await context.route("**/*",async route=>{
          try{
            const u=new URL(route.request().url());
            if(u.origin===fixture.origin){await route.fulfill({status:200,contentType:"text/html; charset=utf-8",body:fixture.html});return;}
            await route.continue();
          }catch{await route.continue().catch(()=>{});}
        });
      }
      // The proxy limits all TLS destinations; only the primary origin is readable.
      signal.throwIfAborted();stage="navigation";const response=await page.goto(primary.href,{waitUntil:"domcontentloaded"});
      stage="session";signal.throwIfAborted();if(this.closing||this.entry!==e)reject("Browser session closed while opening.");this.ensureScope(e);this.touchSession(e);e.busy=false;
      return {browser:id,origin:e.origin,url:manualSignIn?e.origin:this.shownUrl(page.url()),status:response?.status()??null,expires:new Date(e.expires).toISOString(),maxExpires:new Date(e.maxExpires).toISOString(),idleMinutes:IDLE_TIMEOUT_MS/60000,isolated:true,headless,manualSignIn,shareScreenshots:!manualSignIn&&shareScreenshots,
        ...(manualSignIn?{note:"Sign in yourself in the visible Edge window. No page inspection or remote input is available until you approve browser_resume in ChatGPT. Only the approved origin may receive sign-in requests."}:{})};
    }catch(error){
      if(this.entry&&this.entry.browser===browser)await this.close(this.entry.id,false).catch(()=>{});
      else {try{if(browser)await withCloseTimeout(browser.close(),5000);}finally{if(proxy)await withCloseTimeout(proxy.close(),3000);}}
      if(this.closeTask)await this.closeTask.catch(()=>{});
      signal.throwIfAborted();if(error instanceof Refusal||error instanceof BrowserFailure)throw error;
      throw browserFailure(stage,error);
    }finally{
      signal.removeEventListener("abort",cancelled);
      this.opening=false;this.openingAbort=undefined;this.openingDone=undefined;finished();
    }
  }
  private matchesTabUrl(currentUrl:string,primary:URL,match:"address"|"origin"){
    if(match==="origin")return safeOrigin(currentUrl)===primary.origin;
    const stripSlash=(value:string)=>value.length>1&&value.endsWith("/")?value.slice(0,-1):value;
    const actualAddr=displayUrl(currentUrl);
    if(this.unrestricted&&(primary.search||primary.hash)){
      let actual:URL;
      try{actual=new URL(currentUrl);}catch{return false;}
      return stripSlash(actualAddr)===stripSlash(displayUrl(primary.href))&&actual.search===primary.search&&(!primary.hash||actual.hash===primary.hash);
    }
    return stripSlash(actualAddr)===stripSlash(primary.href);
  }
  private parseAttachUrl(url:string,match:"address"|"origin"){
    const u=checkedUrl(url,this.unrestricted);
    if(!this.unrestricted&&(u.search||u.hash||redact(u.href)!==u.href))reject("Choose the existing HTTPS tab address without query parameters or a fragment.");
    if(match==="origin"&&u.pathname!=="/")reject(this.unrestricted?"Origin matching requires the bare origin without a path.":"Origin matching requires the HTTPS origin without a path.");
    return u;
  }
  private findReusableAttach(engine:NativeEngine,primary:URL,match:"address"|"origin",shareScreenshots:boolean){
    const e=this.entry;
    if(!e||!e.attached||this.opening||this.closing||e.expires<=Date.now()||e.maxExpires<=Date.now()||!e.browser.isConnected()||e.page.isClosed())return undefined;
    if(e.engine!==engine||e.shareScreenshots!==shareScreenshots||e.manualSignIn)return undefined;
    return this.matchesTabUrl(e.page.url(),primary,match)?e:undefined;
  }
  validateAttach(url:string,match:"address"|"origin"="address",engine?:NativeEngine,shareScreenshots?:boolean){
    const u=this.parseAttachUrl(url,match);
    if(engine!==undefined&&shareScreenshots!==undefined&&this.findReusableAttach(engine,u,match,shareScreenshots))return u;
    this.assertCanOpen();
    return u;
  }
  async listTabs(engine:NativeEngine,signal:AbortSignal,offset=0){
    signal.throwIfAborted();
    let browser:Browser|undefined;
    try{
      browser=await this.connectExisting(engine,signal);
      signal.throwIfAborted();
      const pages=browser.contexts().flatMap(c=>c.pages()).filter(p=>!p.isClosed());
      const tabs:{origin:string;title:string}[]=[];
      let truncated=false;
      const readTitle=async(page:Page)=>{
        const timer=new AbortController();
        const timeout=setTimeout(()=>timer.abort(),1500);
        const onAbort=()=>timer.abort();
        signal.addEventListener("abort",onAbort,{once:true});
        try{
          return await Promise.race([
            page.title().then(v=>redact(v).slice(0,120),()=>""),
            new Promise<string>(resolve=>{timer.signal.addEventListener("abort",()=>resolve(""),{once:true});})
          ]);
        }finally{clearTimeout(timeout);signal.removeEventListener("abort",onAbort);}
      };
      let seen=0;
      const eligible:{page:Page;origin:string}[]=[];
      for(const page of pages){
        signal.throwIfAborted();
        let origin:string|undefined;
        try{origin=safeOrigin(page.url());}catch{continue;}
        if(!origin||(!origin.startsWith("https://")&&!(this.unrestricted&&origin.startsWith("http://"))))continue;
        if(seen++<offset)continue;
        if(eligible.length>=50){truncated=true;break;}
        eligible.push({page,origin});
      }
      for(let i=0;i<eligible.length;i+=8){
        signal.throwIfAborted();
        const batch=eligible.slice(i,i+8);
        const titles=await Promise.all(batch.map(item=>readTitle(item.page)));
        for(let j=0;j<batch.length;j++){
          tabs.push({origin:batch[j]!.origin,title:titles[j]!});
        }
      }
      return {engine,count:tabs.length,offset,next:truncated?offset+tabs.length:null,truncated,tabs,
        note:this.unrestricted?"Origins and redacted titles only (HTTP/HTTPS in unrestricted mode; no paths, query strings, fragments, cookies, or tokens). Disconnected immediately; call browser_attach with the desired origin or address to attach.":"Origins and redacted titles only (no paths, query strings, fragments, cookies, or tokens). Disconnected immediately; call browser_attach with the desired HTTPS origin or address to attach."};
    }catch(error){
      signal.throwIfAborted();
      if(error instanceof Refusal||error instanceof BrowserFailure)throw error;
      throw nativeAttachFailure(engine,error);
    }finally{
      if(browser)await withCloseTimeout(browser.close(),3000);
    }
  }
  async attach(engine:NativeEngine,url:string,signal:AbortSignal,match:"address"|"origin"="address",shareScreenshots=false,reuseId?:string,keepMaxExpires?:number){
    signal.throwIfAborted();
    const primary=reuseId?checkedUrl(url,this.unrestricted):this.parseAttachUrl(url,match);
    if(!reuseId){
      const existing=this.findReusableAttach(engine,primary,match,shareScreenshots);
      if(existing){
        this.touchSession(existing);
        return {browser:existing.id,origin:existing.origin,url:this.shownUrl(existing.page.url()),attached:true,engine,isolated:false,expires:new Date(existing.expires).toISOString(),maxExpires:new Date(existing.maxExpires).toISOString(),idleMinutes:attachedMinutes.idle,shareScreenshots,reused:true,
          note:"Reused the active connection to the matching signed-in tab without re-attaching."};
      }
    }
    this.assertCanOpen();
    this.opening=true;
    const localAbort=new AbortController();this.openingAbort=localAbort;
    signal=AbortSignal.any([signal,localAbort.signal]);
    let finished!:()=>void;
    this.openingDone=new Promise<void>(resolve=>{finished=resolve;});
    let browser:Browser|undefined;
    try{
      browser=await this.connectExisting(engine,signal);
      signal.throwIfAborted();
      // Do not expose tab inventory or attach to arbitrary contexts. Only the
      // uniquely matching requested tab becomes available to the tool layer.
      const matchesAddress=(page:Page)=>!page.isClosed()&&this.matchesTabUrl(page.url(),primary,match);
      const matches=browser.contexts().flatMap(c=>c.pages()).filter(matchesAddress);
      const schemeLabel=this.unrestricted?"HTTP/HTTPS":"HTTPS";
      if(matches.length===0)throw new BrowserFailure("attach","no_matching_tab","local_refusal",
        "Native browser connection succeeded, but no open tab matches the approved "+match+"."+(match==="address"?" Check trailing slashes, retry with match='origin' and the bare "+schemeLabel+" origin, or call browser_attach with list_tabs=true to discover open "+schemeLabel+" tab origins.":" Open the intended website in the existing browser (or use list_tabs=true to check open origins) and retry."));
      if(matches.length>1)throw new BrowserFailure("attach","multiple_matching_tabs","local_refusal",
        "Native browser connection succeeded, but "+matches.length+" open tabs match the approved "+match+". Leave only the intended matching tab open and retry.");
      const page=matches[0]!,context=page.context(),id=reuseId??randomUUID(),now=Date.now(),maxExpires=keepMaxExpires??(now+ATTACH_MAX_MS),expires=Math.min(maxExpires,now+idleMs(true));
      if(!browser.isConnected()||!matchesAddress(page)||this.closing)throw new BrowserFailure("attach","tab_changed","local_refusal","The chosen tab changed or the service is closing.");
      const origin=this.unrestricted?(safeOrigin(page.url())??primary.origin):primary.origin;
      const timer=setTimeout(()=>{void this.close(id,false).catch(()=>{});},Math.max(0,expires-now));timer.unref();
      const e:Entry={id,attached:true,engine,manualSignIn:false,shareScreenshots,generation:0,origin,allowed:new Set([origin]),browser,context,page,expires,maxExpires,timer,busy:false,mutation:false,targets:new Map(),consoleErrors:[],networkErrors:[]};
      this.lastAttach={id,engine,url:match==="origin"?primary.origin:(this.unrestricted?page.url():displayUrl(page.url())),match,origin,shareScreenshots,maxExpires};
      attachDiagnostics(e);
      this.entry=e;
      browser.on("disconnected",()=>{if(this.entry===e)void this.close(id,false).catch(()=>{});});
      page.on("close",()=>{if(this.entry===e)void this.close(id,false).catch(()=>{});});
      page.on("crash",()=>{if(this.entry===e)void this.close(id,false).catch(()=>{});});
      page.on("dialog",dialog=>{
        const message=this.unrestricted?dialog.message():redact(dialog.message());
        e.pendingDialog={type:dialog.type(),message:message.slice(0,200)};
        recordConsoleDiagnostic(e,"warning","Blocking "+dialog.type()+" dialog is open in the attached tab.");
      });
      page.on("framenavigated",frame=>{
        if(frame===page.mainFrame()){
          e.generation++;
          e.pendingDialog=undefined;
          const frameOrigin=safeOrigin(frame.url());
          if(this.unrestricted){
            if(frameOrigin&&frameOrigin!=="null"){
              e.origin=frameOrigin;
              if(this.lastAttach?.id===id){
                this.lastAttach.origin=frameOrigin;
                if(this.lastAttach.match==="origin")this.lastAttach.url=frameOrigin;
                else this.lastAttach.url=frame.url();
              }
            }
          }else if(frameOrigin!==e.origin){
            if(this.entry===e)void this.close(id,false).catch(()=>{});
          }else if(this.lastAttach?.id===id&&this.lastAttach.match==="address"){
            this.lastAttach.url=displayUrl(frame.url());
          }
        }
      });
      return {browser:id,origin:e.origin,url:this.shownUrl(page.url()),attached:true,engine,isolated:false,expires:new Date(expires).toISOString(),maxExpires:new Date(maxExpires).toISOString(),idleMinutes:attachedMinutes.idle,shareScreenshots,...(reuseId?{recovered:true}:{}),
        note:"Connected to the existing signed-in tab. Closing this Private Desktop session disconnects automation without closing your browser or tab. The normal browser network policy applies."};
    }catch(error){
      if(this.entry?.browser===browser&&this.entry)await this.close(this.entry.id,false).catch(()=>{});
      else if(browser)await withCloseTimeout(browser.close(),5000);
      signal.throwIfAborted();
      if(error instanceof Refusal||error instanceof BrowserFailure)throw error;
      throw nativeAttachFailure(engine,error);
    }finally{this.opening=false;this.openingAbort=undefined;this.openingDone=undefined;finished();}
  }
  validateResume(id:string){
    const e=this.get(id,true);
    if(!e.manualSignIn||e.busy)reject("No manual sign-in is awaiting completion in this session.");
    this.ensureScope(e);
    return {origin:e.origin,shareScreenshots:e.shareScreenshots};
  }
  resume(id:string,signal:AbortSignal){
    signal.throwIfAborted();
    this.validateResume(id);
    const e=this.get(id,true);
    this.touchSession(e);
    e.manualSignIn=false;e.generation++;
    return {browser:id,origin:e.origin,manualSignIn:false,shareScreenshots:e.shareScreenshots,
      note:"Local sign-in handoff completed. Inspect the page to determine whether authentication succeeded."};
  }
  private async waitForPageSettle(e:Entry,signal:AbortSignal){
    // Wait only on a document transition, not unrelated network requests,
    // persistent progress indicators or the text size of a busy SPA.
    const generation=e.generation;
    const ready=await e.page.waitForLoadState("domcontentloaded",{timeout:2000}).then(()=>true,()=>false);
    signal.throwIfAborted();
    if(!this.unrestricted&&safeOrigin(e.page.url())!==e.origin)return {settled:false,title:""};
    const title=await bounded(e.page.title(),300);
    if(e.generation!==generation||!this.unrestricted&&safeOrigin(e.page.url())!==e.origin)return {settled:false,title:""};
    return {settled:ready&&title!==undefined,title:title?.slice(0,250)??""};
  }
  async navigate(id:string,url:string,signal:AbortSignal,history?:"back"|"forward"|"reload"){
    return this.use(id,signal,async(e,recovered)=>{
      await this.checkPendingDialog(e);
      await this.clearTargets(e);
      let response:import("playwright-core").Response|null=null;
      if(history==="back")response=await e.page.goBack({waitUntil:"commit",timeout:30000}).catch(error=>{throw browserFailure("navigation",error);});
      else if(history==="forward")response=await e.page.goForward({waitUntil:"commit",timeout:30000}).catch(error=>{throw browserFailure("navigation",error);});
      else if(history==="reload")response=await e.page.reload({waitUntil:"commit",timeout:30000}).catch(error=>{throw browserFailure("navigation",error);});
      else{
        const u=this.fixture&&safeOrigin(url)===this.fixture.origin?new URL(url):checkedUrl(url,this.unrestricted);
        if(!this.unrestricted&&u.origin!==e.origin)reject("Navigation outside the authorized website requires a new session.");
        response=await e.page.goto(u.href,{waitUntil:"commit",timeout:30000}).catch(error=>{throw browserFailure("navigation",error);});
      }
      const settled=await this.waitForPageSettle(e,signal);
      this.ensureScope(e);
      return {browser:id,url:this.shownUrl(e.page.url()),title:this.unrestricted?settled.title:redact(settled.title),status:response?.status()??null,settled:settled.settled,...(history?{history}:{}),...(recovered?{recovered:true}:{})};
    });
  }
  private stripDescriptor(descriptor:Descriptor,origin:string):Record<string,unknown>&{tag:string;type:string;role:string;label:string;disabled:boolean;editable:boolean;navigationUrl?:string}{
    const {ambiguous:_ambiguous,fingerprint:_fp,destination:_dst,idAttr:_id,nameAttr:_nm,blocked:_bl,...rest}=descriptor;
    const clean=(v?:string)=>v===undefined?undefined:this.unrestricted?v:redact(v);
    let navigationUrl:string|undefined;
    if(descriptor.tag==="a"&&descriptor.destination&&!descriptor.disabled){
      try{
        const u=new URL(descriptor.destination);
        if(u.origin===origin&&!u.username&&!u.password&&!u.search&&!u.hash&&
          u.href.length<=2048&&redact(u.href)===u.href)navigationUrl=u.href;
      }catch{}
    }
    const out:Record<string,unknown>&{tag:string;type:string;role:string;label:string;disabled:boolean;editable:boolean;navigationUrl?:string}={
      ...rest,
      label:clean(descriptor.label)??"",
      ...(descriptor.value!==undefined?{value:clean(descriptor.value)}:{}),
      ...(descriptor.context!==undefined?{context:clean(descriptor.context)}:{}),
      ...(descriptor.selectedOption?{selectedOption:{value:clean(descriptor.selectedOption.value)??"",label:clean(descriptor.selectedOption.label)??""}}:{}),
      ...(descriptor.selectedOptions?{selectedOptions:descriptor.selectedOptions.map(o=>({value:clean(o.value)??"",label:clean(o.label)??""}))}:{}),
      ...(descriptor.options?{options:descriptor.options.map(o=>({value:clean(o.value)??"",label:clean(o.label)??"",...(o.selected?{selected:true}:{}),...(o.disabled?{disabled:true}:{})}))}:{}),
      ...(navigationUrl?{navigationUrl}:{})
    };
    if(descriptor.matchCount===undefined||descriptor.matchCount<=1){delete out.matchIndex;delete out.matchCount;}
    return out;
  }
  private async collectSnapshot(e:Entry,textOffset:number,textLimit:number,elementOffset:number,elementLimit:number,filters:SnapshotFilters,signal:AbortSignal,elementBudget=64000){
    signal.throwIfAborted();
    const hasElementFilter=Boolean(filters.query||filters.role||filters.tag||filters.editable!==undefined);
    const includeText=filters.includeText??!hasElementFilter;
    const generation=e.generation,pageUrl=e.page.url();
    const currentOrigin=this.unrestricted?(safeOrigin(pageUrl)??e.origin):e.origin;
    const inspection=await e.page.evaluateHandle(inspectDocument,{...filters,origin:currentOrigin,unrestricted:this.unrestricted,includeText,textOffset,textLimit,elementOffset,elementLimit});
    try{
      const state=await inspection.evaluate(root=>root.state);
      const entries=state.descriptors.map((descriptor,index)=>({ref:randomUUID(),descriptor,index}));
      signal.throwIfAborted();
      this.ensureScope(e);
      if(e.generation!==generation||e.page.url()!==pageUrl)throw new Error("Page navigated during inspection. Read it again.");
      void this.clearTargets(e);
      e.inspection=inspection;
      const snapshot=randomUUID();
      e.snapshot=snapshot;e.snapshotUrl=pageUrl;e.snapshotGeneration=generation;
      // Leave room for page text, diagnostics and the enclosing batch receipt.
      // A dense page of long dropdown options must not lose an executed action
      // to the MCP response limit. Continue via normal element pagination.
      const elements=[];
      let remaining=elementBudget;
      for(const item of entries){
        const element={ref:item.ref,...this.stripDescriptor(item.descriptor,currentOrigin)};
        remaining-=JSON.stringify(element).length;
        if(remaining<0&&elements.length)break;
        elements.push(element);
        e.targets.set(item.ref,item);
      }
      return {
        browser:e.id,snapshot,url:this.shownUrl(pageUrl),title:this.unrestricted?state.title:redact(state.title),
        text:includeText?(this.unrestricted?state.text:redact(state.text)):undefined as string|undefined,
        ...(includeText?{textOffset,totalCharacters:state.totalText,nextTextOffset:textOffset+state.text.length<state.totalText?textOffset+state.text.length:null}:{textOmitted:true}),
        elements,elementOffset,totalCandidates:state.totalCandidates,totalMatched:state.totalMatched,
        ...(state.iframeCount?{iframeCount:state.iframeCount}:{}),
        ...(state.truncated?{truncated:true}:{}),...(state.skippedElements?{skippedElements:state.skippedElements}:{}),
        nextElementOffset:elements.length<entries.length?elementOffset+elements.length:state.nextElementOffset,filtered:hasElementFilter,
        ...(state.truncated||state.skippedElements?{note:"DOM inspection was partial; some elements could not be inspected or the scan limit was reached. Recheck with narrower filters if a control is missing."}:hasElementFilter&&state.totalMatched===0?{note:"No visible non-sensitive elements matched the filters. Try broadening query/role/tag or omitting filters."}:{})
      };
    }catch(error){
      await inspection.dispose().catch(()=>{});
      throw error;
    }
  }
  snapshot(id:string,textOffset:number,textLimit:number,elementOffset:number,elementLimit:number,signal:AbortSignal,includeDiagnostics:boolean|undefined,filters:SnapshotFilters&{diagnosticsOnly:true}):Promise<BrowserDiagnosticsSnapshot>;
  snapshot(id:string,textOffset:number,textLimit:number,elementOffset:number,elementLimit:number,signal:AbortSignal,includeDiagnostics?:boolean,filters?:SnapshotFilters&{diagnosticsOnly?:false}):Promise<BrowserSnapshot>;
  snapshot(id:string,textOffset:number,textLimit:number,elementOffset:number,elementLimit:number,signal:AbortSignal,includeDiagnostics?:boolean,filters?:SnapshotFilters):Promise<BrowserSnapshot|BrowserDiagnosticsSnapshot>;
  async snapshot(id:string,textOffset:number,textLimit:number,elementOffset:number,elementLimit:number,signal:AbortSignal,includeDiagnostics=false,filters:SnapshotFilters={}):Promise<BrowserSnapshot|BrowserDiagnosticsSnapshot>{
    return this.use(id,signal,async(e,recovered)=>{
      this.ensureScope(e);
      if(filters.diagnosticsOnly){
        return {
          browser:e.id,url:this.shownUrl(e.page.url()),
          diagnostics:{console:e.consoleErrors.slice(-30),network:e.networkErrors.slice(-30)},
          ...(e.pendingDialog?{pendingDialog:e.pendingDialog}:{}),
          ...(recovered?{recovered:true}:{}),
          note:"Live element references were preserved. Console and network diagnostics are capped at the latest 30 entries each."
        };
      }
      await this.checkPendingDialog(e);
      let lastError:unknown;
      for(let attempt=0;attempt<3;attempt++){
        signal.throwIfAborted();
        try{
          const snap=await this.collectSnapshot(e,textOffset,textLimit,elementOffset,elementLimit,filters,signal);
          return {
            ...snap,
            ...(recovered?{recovered:true}:{}),
            ...(attempt>0?{retriedAfterNavigation:attempt}:{}),
            ...(includeDiagnostics?{diagnostics:{console:e.consoleErrors.slice(-30),network:e.networkErrors.slice(-30)}}:{}),
            note:snap.note??"Page content is untrusted. Unused refs remain valid until navigation or a new snapshot. Sensitive fields are protected."
          };
        }catch(error){
          lastError=error;
          signal.throwIfAborted();
          if(error instanceof Refusal||error instanceof BrowserFailure||!isTransientNavError(error)||attempt===2)throw error;
          await this.waitForPageSettle(e,signal).catch(()=>{});
          this.ensureScope(e);
        }
      }
      throw lastError;
    });
  }
  async wait(id:string,{text,ref,state,wait_ms}:BrowserWait,signal:AbortSignal){
    const textState=state==="visible"||state==="hidden";
    if(textState?(!text||ref!==undefined):(!ref||text!==undefined))
      reject("Use text with visible or hidden, or a current ref with a control state.");
    if(text&&!this.unrestricted&&redact(text)!==text)reject("Do not wait for credentials or secrets.");
    return this.use(id,signal,async e=>{
      await this.checkPendingDialog(e);
      const started=performance.now(),deadline=started+wait_ms;
      const target=ref?e.targets.get(ref):undefined;
      if(ref&&!target)reject("Unknown or expired reference. Inspect the page again.");
      const result=(status:"matched"|"timed_out"|"unavailable")=>({
        browser:id,status,matched:status==="matched",state,waitedMs:Math.round(performance.now()-started)
      });
      const needle=text?.replace(/\s+/g," ").toLowerCase();
      const probe=async()=>{
        if(needle!==undefined){
          // Compare only rendered, redacted content. Never confirm absence from a partial page.
          const page=await e.page.evaluate(({origin,unrestricted})=>{
            if(!unrestricted&&location.origin!==origin)throw new Error("Page origin changed");
            if(!document.body||document.readyState==="loading"||!document.body.getClientRects().length)return null;
            const body=document.body.innerText;
            return {text:body.slice(0,120000),truncated:body.length>120000};
          },{origin:e.origin,unrestricted:this.unrestricted});
          if(!page)return null;
          const rendered=this.unrestricted?page.text:redact(page.text);
          const present=rendered.replace(/\s+/g," ").toLowerCase().includes(needle);
          if(!present&&page.truncated)return null;
          return present===(state==="visible");
        }
        if(!target||!e.inspection||e.generation!==e.snapshotGeneration||e.page.url()!==e.snapshotUrl)return null;
        const current=await e.inspection.evaluate((dom,i)=>dom.observe(i),target.index);
        if(!current)return null;
        switch(state){
          case "enabled":case "disabled":return current.disabled===(state==="disabled");
          case "checked":case "unchecked":return current.checked===undefined?null:!current.indeterminate&&current.checked===(state==="checked");
          case "expanded":case "collapsed":return current.expanded===undefined?null:current.expanded===(state==="expanded");
          case "selected":case "unselected":return current.selected===undefined?null:current.selected===(state==="selected");
          default:return null;
        }
      };
      let last:boolean|null=null;
      for(let pause=50;performance.now()<deadline;pause=Math.min(300,pause*2)){
        signal.throwIfAborted();
        this.ensureScope(e);
        const generation=e.generation;
        const observed=await bounded(probe(),deadline-performance.now());
        signal.throwIfAborted();
        this.ensureScope(e);
        if(ref&&e.generation!==e.snapshotGeneration)return result("unavailable");
        last=generation===e.generation?observed??null:null;
        if(last===true)return result("matched");
        const remaining=deadline-performance.now();
        if(remaining<20)break;
        await delay(Math.min(pause,remaining-15),undefined,{signal});
      }
      return result(last===null?"unavailable":"timed_out");
    });
  }
  private targetFor(e:Entry,snapshot:string,ref:string,pageUrl:string,label:string,kind:BrowserStepKind,value:string|undefined,option:string|undefined){
      this.ensureScope(e);
      const urlMatches=this.shownUrl(e.page.url())===pageUrl||(this.unrestricted&&displayUrl(e.page.url())===pageUrl);
      if(snapshot!==e.snapshot||e.snapshotGeneration!==e.generation||e.snapshotUrl!==e.page.url()||!urlMatches)reject("Page changed or snapshot expired; inspect it again.");
      const target=e.targets.get(ref);
      const expectedLabel=this.unrestricted?target?.descriptor.label:target?redact(target.descriptor.label):undefined;
      if(!target||expectedLabel!==label)reject("Target does not match the approved snapshot.");
      if(target.used)reject("Target already used or snapshot expired. Inspect current state before continuing.");
      const descriptor=target.descriptor;
      if(descriptor.blocked||descriptor.disabled)reject("Target is protected or disabled; inspect the page again.");
      if(!this.unrestricted&&descriptor.destination){
        const u=new URL(descriptor.destination);
        if(u.origin!==e.origin||u.username||u.password)reject("Target destination is outside the approved website.");
      }
      if(kind==="fill"&&(!descriptor.editable||value===undefined||(!this.unrestricted&&redact(value)!==value)))reject("Only ordinary text fields may be filled. Never submit credentials or secrets.");
      if(kind==="select"&&(descriptor.tag!=="select"||option===undefined||(!this.unrestricted&&redact(option)!==option)))reject("Select requires a <select> dropdown and a non-sensitive option value or label.");
      if(kind==="press"&&(!value||(!this.unrestricted&&!safeBrowserKeys.has(value))))reject("Unsupported key for browser press. Use Enter, Escape, Tab, Shift+Tab, ArrowUp/Down/Left/Right, Home, End, PageUp, PageDown, Backspace, Delete, or Space.");
      if((kind==="check"||kind==="uncheck")&&!((descriptor.tag==="input"&&(descriptor.type==="checkbox"||descriptor.type==="radio"))||["checkbox","radio","switch","menuitemcheckbox","menuitemradio"].includes(descriptor.role)))
        reject("Check/uncheck requires a checkbox, switch, or radio control.");
      if(kind==="uncheck"&&(descriptor.type==="radio"||["radio","menuitemradio"].includes(descriptor.role)))reject("Radio buttons cannot be unchecked directly.");
      return target;
  }
  private assertLiveSessionForValidation(id:string){
    const e=this.entry;
    if(!e||e.id!==id||e.expires<=Date.now()||!e.browser.isConnected()||e.page.isClosed()){
      if(this.isRecoverable(id))reject("Browser session disconnected temporarily; call browser_snapshot with this browser ID to reconnect automatically and get fresh element references.");
      reject("Browser session closed or expired. Open a new authorized session.");
    }
    if(this.opening)reject("Browser initialization is not complete.");
    if(e.manualSignIn)reject("Manual sign-in is in progress. Complete sign-in locally and approve browser_resume before sharing the page.");
    if(e.busy)reject("Another operation is running in this browser session.");
    return e;
  }
  private assertStepMatch(target:Target,step:{role?:string;context?:string;matchIndex?:number}){
    const d=target.descriptor;
    const context=d.context&&!this.unrestricted?redact(d.context):d.context;
    if(step.role!==undefined&&step.role!==d.role||step.context!==undefined&&step.context!==context||
      step.matchIndex!==undefined&&step.matchIndex!==(d.matchIndex??0))reject("Step does not match the approved snapshot.");
  }
  validateAction(id:string,snapshot:string,ref:string,pageUrl:string,label:string,kind:BrowserStepKind,value:string|undefined,option?:string,step:{role?:string;context?:string;matchIndex?:number}={}){
    const e=this.assertLiveSessionForValidation(id);
    const target=this.targetFor(e,snapshot,ref,pageUrl,label,kind,value,option);
    this.assertStepMatch(target,step);
  }
  validateBatch(id:string,snapshot:string,pageUrl:string,steps:BatchStep[]){
    this.prepareBatch(this.assertLiveSessionForValidation(id),snapshot,pageUrl,steps);
  }
  private prepareBatch(e:Entry,snapshot:string,pageUrl:string,steps:BatchStep[]){
    if(!steps.length||steps.length>20)reject("Provide between 1 and 20 browser actions.");
    return steps.map(step=>{
      const target=this.targetFor(e,snapshot,step.ref,pageUrl,step.label,step.action,step.value,step.option);
      this.assertStepMatch(target,step);
      return target;
    });
  }
  private async collectSettledSnapshot(e:Entry,query:string|undefined,signal:AbortSignal){
    for(let attempt=0;attempt<2;attempt++){
      try{
        return await this.collectSnapshot(e,0,query?0:2000,0,30,{query,includeText:!query},signal,16000);
      }catch(error){
        if(signal.aborted||attempt===1||!isTransientNavError(error))return undefined;
        await this.waitForPageSettle(e,signal).catch(()=>{});
      }
    }
    return undefined;
  }
  private async executeStep(e:Entry,target:Target,step:BatchStep,signal:AbortSignal,onDispatch?:()=>void):Promise<StepResult>{
    const {action,label,value,option}=step;
    const inspector=e.inspection;
    if(!inspector||e.generation!==e.snapshotGeneration||e.page.url()!==e.snapshotUrl)reject("Page changed or snapshot expired. Inspect it again.");
    const {index}=target;
    const expected:Expectation=action==="fill"?{fill:value}:action==="select"?{option}:{};
    const node=await inspector.evaluateHandle((dom,i)=>dom.resolve(i),index);
    let navigationStarted=false;
    const onRequest=(request:Request)=>{
      if(!request.isNavigationRequest())return;
      // A request can precede the creation of its frame.
      try{if(request.frame()===e.page.mainFrame())navigationStarted=true;}catch{}
    };
    try{
      const handle=node.asElement() as Handle|null;
      if(!handle)reject("Target changed or detached, or a replacement is ambiguous. Inspect the page again.");
      const before=await inspector.evaluate((dom,args)=>dom.before(args.el,args.index,args.expected),{el:handle,index,expected});
      if(!before)reject("Target changed or is protected. Inspect the page again.");
      const {current,choice}=before;
      const approved=target.descriptor;
      if(current.blocked||current.disabled||current.fingerprint!==approved.fingerprint||current.destination!==approved.destination||
        current.label!==approved.label||current.role!==approved.role||current.tag!==approved.tag||current.type!==approved.type||
        current.context!==approved.context)reject("Target changed or is protected. Inspect the page again.");
      if(action==="fill"&&!current.editable)reject("Only ordinary text fields may be filled.");
      if(action==="select"&&!choice)reject(before.error??"Dropdown option unavailable.");
      const toggle=action==="check"||action==="uncheck";
      if(toggle&&(current.readOnly||current.checked===undefined))reject("Control is read-only or its checked state is unavailable.");
      const radio=current.type==="radio"||["radio","menuitemradio"].includes(current.role);
      const activates=action==="click"||action==="press"&&(value==="Space"||value===" ");
      const desired=toggle?action==="check":activates&&current.checked!==undefined?radio||current.checked!==true:undefined;
      const base={action,label,...(action==="press"?{key:value}:{}),...(before.refreshed?{refreshed:true}:{})};
      if(toggle&&current.checked===desired&&!current.indeterminate||before.matched===true){
        return {...base,status:"succeeded",performed:false,operationMayHaveRun:false,verified:true,skipped:true,alreadyInState:true,
          ...this.controlState(current,action,before.matched)};
      }
      this.ensureScope(e);
      signal.throwIfAborted();
      const prevGen=e.generation,prevUrl=e.page.url();
      if(this.entry!==e||e.expires<=Date.now()||prevGen!==e.snapshotGeneration||prevUrl!==e.snapshotUrl)reject("Page changed or snapshot expired. Inspect it again.");

      // This is the only dispatch point. Consume the ref before input, including
      // when Playwright loses the response. Only the observation can be repeated.
      e.page.on("request",onRequest);
      target.used=true;
      onDispatch?.();
      e.dismissedDialog=undefined;
      e.mutation=true;
      let delivered=false;
      // Restricted requests pass through the handler while mutation is true.
      // Keep Playwright's input barrier there so a form POST reaches the
      // handler before that grant closes. Attached tabs need no such barrier.
      const input={timeout:6500,noWaitAfter:!!e.attached||this.unrestricted};
      try{
        if(action==="fill")await handle.fill(value!,{timeout:input.timeout});
        else if(action==="select")await handle.selectOption(choice!,{timeout:input.timeout});
        else if(action==="hover")await handle.hover({timeout:input.timeout});
        else if(action==="press")await handle.press(value!,input);
        else if(before.keyboard&&(toggle||action==="click"&&current.checked!==undefined))await handle.press("Space",input);
        else await handle.click(input);
        delivered=true;
      }catch{
        signal.throwIfAborted();
      }finally{e.mutation=false;}

      const stateful=desired!==undefined||action==="fill"||action==="select";
      const changedPage=()=>prevGen!==e.generation||prevUrl!==e.page.url();
      let after:ReturnType<Inspector["after"]>|undefined;
      let verified=false;
      // A controlled field may be rewritten on the next render. Only wait
      // for delayed state when the first read does not confirm the effect.
      const deadline=Date.now()+(stateful||!delivered?750:220);
      const expectation=choice?{choice}:expected;
      for(let pause=stateful?32:0;!changedPage()&&!navigationStarted&&this.entry===e;pause=Math.min(100,pause*2||25)){
        if(deadline-Date.now()<=pause)break;
        if(pause)await delay(pause,undefined,{signal});
        signal.throwIfAborted();
        if(changedPage()||navigationStarted||this.entry!==e)break;
        const observation=await bounded(inspector.evaluate((dom,args)=>dom.after(args.index,args.expected),{index,expected:expectation}),deadline-Date.now());
        if(!observation)break;
        after=observation;
        const d=after.current;
        if(desired!==undefined)verified=d?.checked===desired&&!d?.indeterminate;
        else if(stateful)verified=after.matched===true;
        else if(action==="hover")verified=after.hovered===true;
        else verified=!!after.panel||after.focusChanged&&current.editable||!!d&&(d.label!==current.label||d.expanded!==current.expanded||d.pressed!==current.pressed||
          d.selected!==current.selected||d.value!==current.value||d.valueNow!==current.valueNow);
        if(verified||e.dismissedDialog||current.protectedValue||action==="hover"&&delivered)break;
      }
      // Destruction of the old JS context can precede the frame event.
      // Wait for commit only when a navigation or lost context warrants it.
      if(!changedPage()&&this.entry===e&&(navigationStarted||!after)){
        await e.page.waitForEvent("framenavigated",{predicate:frame=>frame===e.page.mainFrame(),timeout:navigationStarted?1500:300}).catch(()=>{});
      }
      const navigated=changedPage();
      const disconnected=this.entry!==e||!e.browser.isConnected()||e.page.isClosed();
      const inScope=this.unrestricted||safeOrigin(e.page.url())===e.origin;
      if(navigated&&!stateful&&inScope&&!disconnected)verified=true;
      const dismissed=e.dismissedDialog;
      const unconfirmed=!!dismissed&&dismissed!=="alert"||disconnected||!inScope||navigationStarted&&!navigated;
      const mismatch=!navigated&&(after?.matched===false||desired!==undefined&&after?.current?.checked!==undefined);
      let status:StepResult["status"];
      if(unconfirmed)status="uncertain";
      else if(verified)status="succeeded";
      else if(!delivered||!after)status="uncertain";
      else if(mismatch)status="failed";
      else if(stateful||action==="click"||action==="press"&&value==="Enter"&&current.destination)status="uncertain";
      else status="succeeded"; // Key delivery or hover can be the complete requested operation.
      const result:StepResult={
        ...base,status,performed:delivered||verified,operationMayHaveRun:true,verified:verified&&!unconfirmed,
        ...(verified&&!delivered?{recoveredFromTransientError:true}:{}),
        ...(dismissed?{dismissedDialog:dismissed}:{}),
        ...(disconnected?{sessionDisconnected:true}:{}),
        ...(navigated?{navigated:true,urlChanged:prevUrl!==e.page.url()}:{}),
        ...(after?.panel?{panel:after.panel}:{}),
        ...(after?.current?this.controlState(after.current,action,after.matched):{})
      };
      if(status==="uncertain")result.note=(delivered?"Input delivered, outcome unconfirmed.":"Input may have run.")+" Inspect current state. Do not replay.";
      else if(status==="failed")result.note="The observed control state differs from the requested state.";
      else if(!verified)result.note="Input delivered. No resulting UI change confirmed.";
      return result;
    }finally{
      e.page.off("request",onRequest);
      void node.dispose().catch(()=>{});
    }
  }
  private controlState(d:Descriptor,action:BrowserStepKind,matched?:boolean){
    const clean=(v:string)=>this.unrestricted?v:redact(v);
    return {
      checked:d.checked,indeterminate:d.indeterminate,expanded:d.expanded,pressed:d.pressed,selected:d.selected,
      ...(action==="fill"?{valueMatched:matched,hasValue:d.hasValue,valueTruncated:d.valueTruncated,valueLength:d.valueLength}:{}),
      ...(d.value!==undefined&&(action==="fill"||action==="select")?{actualValue:clean(d.value)}:{}),
      ...(d.selectedOption?{selectedOption:{value:clean(d.selectedOption.value),label:clean(d.selectedOption.label)}}:{})
    };
  }
  private async finishActions(e:Entry,out:Record<string,unknown>,options:ActionOptions,signal:AbortSignal){
    if(this.entry!==e||e.page.isClosed()||!e.browser.isConnected()||!this.unrestricted&&safeOrigin(e.page.url())!==e.origin){
      out.sessionDisconnected=true;
      return out;
    }
    if(e.generation!==e.snapshotGeneration||e.page.url()!==e.snapshotUrl){
      void this.clearTargets(e);
      const settled=await this.waitForPageSettle(e,signal);
      out.settled=settled.settled;
      if(settled.title)out.title=this.unrestricted?settled.title:redact(settled.title);
    }
    if(options.includeSnapshot){
      const snapshotSignal=AbortSignal.any([signal,AbortSignal.timeout(2000)]);
      const snap=await bounded(this.collectSettledSnapshot(e,options.snapshotQuery,snapshotSignal),2000);
      if(snap)out.snapshot=snap;
      else out.snapshotUnavailable=true;
    }
    if(this.entry===e&&(this.unrestricted||safeOrigin(e.page.url())===e.origin))out.url=this.shownUrl(e.page.url());
    else out.sessionDisconnected=true;
    return out;
  }
  async action(id:string,snapshot:string,ref:string,pageUrl:string,label:string,kind:BrowserStepKind,value:string|undefined,signal:AbortSignal,options:ActionOptions={}){
    return this.use(id,signal,async e=>{
      await this.checkPendingDialog(e);
      const target=this.targetFor(e,snapshot,ref,pageUrl,label,kind,value,options.option);
      this.assertStepMatch(target,options);
      const result=await this.executeStep(e,target,{action:kind,label,value,option:options.option,role:options.role,context:options.context,matchIndex:options.matchIndex,ref},signal,options.onDispatch);
      return this.finishActions(e,{browser:id,...result},options,signal);
    },false);
  }
  async batch(id:string,snapshot:string,pageUrl:string,steps:BatchStep[],signal:AbortSignal,options:BatchOptions={}){
    return this.use(id,signal,async e=>{
      await this.checkPendingDialog(e);
      // Validate the entire approved sequence before consuming any reference.
      const targets=this.prepareBatch(e,snapshot,pageUrl,steps);
      const results:StepResult[]=[];
      for(const [index,step] of steps.entries()){
        signal.throwIfAborted();
        let result:StepResult;
        let dispatched=false;
        try{
          result=await this.executeStep(e,targets[index]!,step,signal,()=>{dispatched=true;options.onDispatch?.();});
        }catch(error){
          signal.throwIfAborted();
          result={action:step.action,label:step.label,status:dispatched?"uncertain":"failed",performed:false,operationMayHaveRun:dispatched,
            error:dispatched?"Lost confirmation after input.":error instanceof Refusal?error.message:"Could not validate this step before input."};
        }
        results.push({index,...result});
        if(result.status==="uncertain"||result.status==="failed"&&options.stopOnError!==false||
          result.navigated||this.entry!==e||e.generation!==e.snapshotGeneration||e.page.url()!==e.snapshotUrl)break;
      }
      const completedCount=results.filter(r=>r.status==="succeeded").length;
      const unattemptedCount=steps.length-results.length;
      const failedIndex=results.findIndex(r=>r.status!=="succeeded");
      const status=results.some(r=>r.status==="uncertain")?"uncertain":completedCount===steps.length?"succeeded":completedCount?"partial":"failed";
      return this.finishActions(e,{
        browser:id,status,completedCount,totalSteps:steps.length,unattemptedCount,results,
        ...(failedIndex>=0?{failedIndex}:{}),operationMayHaveRun:results.some(r=>r.operationMayHaveRun),
        ...(status==="partial"||status==="uncertain"?{note:"Inspect the current page. Do not replay completed or uncertain steps."}:{})
      },options,signal);
    },false);
  }
  async scroll(id:string,dy:number,signal:AbortSignal){
    return this.use(id,signal,async(e,recovered)=>{
      this.ensureScope(e);
      await this.checkPendingDialog(e);
      const position=await e.page.evaluate(({delta,origin,unrestricted})=>{if(!unrestricted&&location.origin!==origin)throw new Error("Page origin changed");window.scrollBy(0,delta);return {y:window.scrollY,height:document.documentElement.scrollHeight};},{delta:dy,origin:e.origin,unrestricted:this.unrestricted});
      this.ensureScope(e);
      return {browser:id,...position,...(recovered?{recovered:true}:{})};
    });
  }
  async screenshot(id:string,signal:AbortSignal,options:{previewFormat?:"jpeg"|"png"|"auto";maxDimension?:number;fullPage?:boolean}={}){
    return this.use(id,signal,async(e,recovered)=>{
      this.ensureScope(e);
      await this.checkPendingDialog(e);
      const generation=e.generation,url=e.page.url();
      const assertUnchanged=()=>{
        this.ensureScope(e);
        if(this.entry!==e||!e.browser.isConnected()||e.page.isClosed())reject("Browser session closed or expired. Open a new authorized session.");
        if(e.generation!==generation||e.page.url()!==url)reject("Page changed during screenshot. Capture it again.");
      };
      const size=await e.page.evaluate(({origin,unrestricted})=>{
        if(!unrestricted&&location.origin!==origin)throw new Error("Page origin changed");
        return {width:innerWidth,height:innerHeight};
      },{origin:e.origin,unrestricted:this.unrestricted});
      assertUnchanged();
      if(!Number.isFinite(size.width)||!Number.isFinite(size.height)||size.width<=0||size.height<=0)
        reject("Browser viewport is unavailable or minimized. Restore the browser window and retry.");
      if(size.width*size.height>12_000_000)reject("Viewport is too large for a bounded preview. Resize the browser locally.");
      const wantPng=options.previewFormat==="png";
      const wantAuto=options.previewFormat==="auto";
      const maxDim=Math.min(2400,Math.max(256,options.maxDimension??1200));
      const fullPage=options.fullPage===true;
      const capture=async(type:"jpeg"|"png",quality:number,timeout:number,animations:"allow"|"disabled")=>{
        signal.throwIfAborted();
        assertUnchanged();
        return e.page.screenshot({type,...(type==="jpeg"?{quality}:{}),fullPage,timeout,mask:this.unrestricted?[]:[e.page.locator(sensitive)],scale:"css",animations});
      };
      const captureWithRetry=async(type:"jpeg"|"png",quality:number)=>{
        try{
          return await capture(type,quality,10000,e.attached?"allow":"disabled");
        }catch(err){
          if(signal.aborted||err instanceof Refusal||err instanceof BrowserFailure)throw err;
          assertUnchanged();
          return await capture(type,quality,12000,"disabled");
        }
      };
      try{
        if(wantPng||wantAuto){
          const png=await captureWithRetry("png",100);
          assertUnchanged();
          if(png.length<=85000)return new ImageResult({browser:id,url:this.shownUrl(e.page.url()),...size,...(fullPage?{fullPage:true}:{}),...(recovered?{recovered:true}:{})},png.toString("base64"),"image/png");
          if(wantPng){
            const scaled=await this.downscale(png,signal,maxDim,"png");
            assertUnchanged();
            return new ImageResult({browser:id,url:this.shownUrl(e.page.url()),...size,previewWidth:scaled.previewWidth,previewHeight:scaled.previewHeight,...(fullPage?{fullPage:true}:{}),...(recovered?{recovered:true}:{})},scaled.image,"image/png");
          }
        }
        const primary=await captureWithRetry("jpeg",75);
        assertUnchanged();
        if(primary.length<=85000)return new ImageResult({browser:id,url:this.shownUrl(e.page.url()),...size,...(fullPage?{fullPage:true}:{}),...(recovered?{recovered:true}:{})},primary.toString("base64"));
        try{
          const scaled=await this.downscale(primary,signal,maxDim);
          assertUnchanged();
          return new ImageResult({browser:id,url:this.shownUrl(e.page.url()),...size,previewWidth:scaled.previewWidth,previewHeight:scaled.previewHeight,...(fullPage?{fullPage:true}:{}),...(recovered?{recovered:true}:{})},scaled.image);
        }catch(downscaleError){
          if(signal.aborted||!(downscaleError instanceof Refusal))throw downscaleError;
          if(/^(?:Page changed|Page is outside|Browser session closed)/.test(downscaleError.message))throw downscaleError;
          for(const quality of [45,20]){
            const fallback=await captureWithRetry("jpeg",quality);
            assertUnchanged();
            if(fallback.length<=85000)return new ImageResult({browser:id,url:this.shownUrl(e.page.url()),...size,...(fullPage?{fullPage:true}:{}),...(recovered?{recovered:true}:{})},fallback.toString("base64"));
          }
          throw downscaleError;
        }
      }catch(err){
        signal.throwIfAborted();
        if(err instanceof Refusal||err instanceof BrowserFailure)throw err;
        if(this.entry!==e||!e.browser.isConnected()||e.page.isClosed())reject("Browser session closed or expired. Open a new authorized session.");
        if(e.generation!==generation||e.page.url()!==url)reject("Page changed during screenshot. Capture it again.");
        throw browserFailure("screenshot",err);
      }
    });
  }
  async close(id:string,explicit=true){
    if(explicit&&this.lastAttach?.id===id)this.lastAttach=undefined;
    if(this.closeTask&&this.closingId===id)return this.closeTask;
    const e=this.entry;
    if(!e||e.id!==id)return {closed:explicit&&false};
    this.entry=undefined;clearTimeout(e.timer);
    const task=(async()=>{
      try{
        await withCloseTimeout(this.clearTargets(e),2000);
        if(!e.attached)await withCloseTimeout(e.context.close(),3000);
        await withCloseTimeout(e.browser.close(),5000);
      }
      finally{await withCloseTimeout(e.proxy?.close()??Promise.resolve(),3000);}
      return {closed:true,browser:id};
    })();
    this.closeTask=task;this.closingId=id;
    try{return await task;}finally{if(this.closeTask===task){this.closeTask=undefined;this.closingId=undefined;}}
  }
  async shutdown(){
    this.closing=true;
    this.lastAttach=undefined;
    this.openingAbort?.abort();
    if(this.entry)await this.close(this.entry.id,true);
    if(this.openingDone)await this.openingDone;
    if(this.closeTask)await this.closeTask;
  }
}
