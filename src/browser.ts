import type {Browser,BrowserContext,Page,ElementHandle} from "playwright-core";
import {randomUUID,randomBytes,timingSafeEqual} from "node:crypto";
import {lookup} from "node:dns/promises";
import {isIP,BlockList,connect,type Socket} from "node:net";
import {createServer} from "node:http";
import {once} from "node:events";
import {stat} from "node:fs/promises";
import {join,parse,isAbsolute} from "node:path";
import {homedir} from "node:os";
import {env,reject,Refusal,redact} from "./local.ts";
import {ImageResult,downscaleImage} from "./extras.ts";

// Defer loading playwright-core (~220 ms) until a browser tool is actually used.
let playwrightModule:typeof import("playwright-core")|undefined;
async function loadPlaywright(){
  return (playwrightModule??=await import("playwright-core"));
}
const candidates="a[href],button,input:not([type=hidden]),textarea,select,summary,[role=button],[role=link],[role=checkbox],[role=radio],[role=tab],[role=menuitem],[role=option],[role=combobox],[role=switch],[contenteditable]:not([contenteditable=false])";
const sensitive="input[type=password],input[type=file],input[autocomplete*=password i],input[autocomplete*=one-time-code i],input[autocomplete*=cc- i]";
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
      const onClientClose=()=>{upstream?.destroy();};
      client.once("close",onClientClose);
      try{
        const auth=Buffer.from(String(req.headers["proxy-authorization"]??""));
        if(auth.length!==expected.length||!timingSafeEqual(auth,expected)){
          client.end("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Private Desktop\"\r\nConnection: close\r\n\r\n");return;
        }
        const authority=req.url??"";
        if(!/^[a-z0-9.-]+:443$/i.test(authority))throw new Error("Unapproved authority");
        const u=checkedUrl("https://"+authority);
        if(!allowed.has(u.origin))throw new Error("Unapproved host");
        (client as Socket).setTimeout(30000,()=>client.destroy());
        let addresses:Awaited<ReturnType<typeof publicAddresses>>;
        try{
          addresses=await publicAddresses(u.hostname);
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
        socket.once("close",()=>{client.destroy();});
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
    for(const socket of sockets)socket.destroy();
    proxyClose=new Promise<void>(resolve=>server.close(()=>resolve()));
    return proxyClose;
  }};
}
// Query strings/fragments can contain tokens. Never return them as metadata.
const displayUrl=(value:string)=>{try{const u=new URL(value);return u.origin+u.pathname;}catch{return "about:blank";}};
const safeOrigin=(value:string)=>{try{return new URL(value).origin;}catch{return undefined;}};
const withCloseTimeout=(promise:Promise<unknown>,ms=5000)=>{
  let timer:ReturnType<typeof setTimeout>|undefined;
  return Promise.race([promise.catch(()=>{}),new Promise<void>(resolve=>{timer=setTimeout(resolve,ms);timer.unref();})]).finally(()=>{if(timer)clearTimeout(timer);});
};
type Handle=ElementHandle<HTMLElement|SVGElement>;
function describe(el:HTMLElement|SVGElement,unrestricted=false){
  const tag=el.tagName.toLowerCase(),type=(el.getAttribute("type")??"").toLowerCase();
  const role=el.getAttribute("role")??"";
  const name=el.getAttribute("name")??"";
  const autocomplete=el.getAttribute("autocomplete")??"";
  const labels=el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement||el instanceof HTMLSelectElement?
    Array.from(el.labels??[]).map(x=>x.innerText).join(" "):"";
  const label=(el.getAttribute("aria-label")||labels||el.getAttribute("placeholder")||(["input","textarea","select"].includes(tag)?"":el.textContent)||el.getAttribute("title")||name||tag).replace(/\s+/g," ").trim().slice(0,160);
  const disabled=el.matches(":disabled")||el.getAttribute("aria-disabled")==="true"||!!el.closest("[inert]");
  const form=el instanceof HTMLButtonElement||el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement||el instanceof HTMLSelectElement?el.form:null;
  // Keep destination and submission metadata private, but bind it to the
  // snapshot so a same-label link/form cannot silently change targets.
  let destination="";
  try{
    destination=el instanceof HTMLAnchorElement?el.href:
      form?(el.getAttribute("formaction")?new URL(el.getAttribute("formaction")!,document.baseURI).href:form.action):"";
  }catch{destination="";}
  const readOnly=el.hasAttribute("readonly")||el.getAttribute("aria-readonly")==="true";
  const checked=el instanceof HTMLInputElement&&(type==="checkbox"||type==="radio")?el.checked:
    el.getAttribute("aria-checked")==="true"?true:el.getAttribute("aria-checked")==="false"?false:undefined;
  const selected=el.getAttribute("aria-selected")==="true"?true:el.getAttribute("aria-selected")==="false"?false:undefined;
  const expanded=el.getAttribute("aria-expanded")==="true"?true:el.getAttribute("aria-expanded")==="false"?false:undefined;
  const fingerprint=JSON.stringify([el.getAttribute("id"),name,autocomplete,destination,el.getAttribute("target"),
    el.getAttribute("formmethod"),form?.method,form?.target,el.getAttribute("onclick"),el.getAttribute("oninput"),readOnly,checked,selected,expanded]);
  const credential=/(?:password|passwd|passphrase|secret|api.?key|access.?token|otp|one.?time.?code|credit.?card|cc-number|cvv|cvc|pin.?code)/i.test([type,name,autocomplete,label].join(" "));
  const blocked=unrestricted?type==="hidden":credential||["password","file","hidden"].includes(type);
  return {tag,type,role,label,disabled,blocked,destination,fingerprint,
    ...(checked!==undefined?{checked}:{}),...(selected!==undefined?{selected}:{}),...(expanded!==undefined?{expanded}:{}),
    editable:!blocked&&!disabled&&!readOnly&&((tag==="input"&&(unrestricted?!["hidden","checkbox","radio","button","submit","reset","image","file"].includes(type):["","text","search","email","url","tel","number"].includes(type)))||tag==="textarea"||(el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false"&&(el as HTMLElement).isContentEditable))};
}
type Descriptor=ReturnType<typeof describe>;
type Target={handle:Handle;descriptor:Descriptor};
type ConsoleDiagnostic={level:"error"|"warning";text:string};
type NetworkDiagnostic={status:number;method:string;url:string;resourceType:string};
type Entry={id:string;attached?:boolean;manualSignIn:boolean;shareScreenshots:boolean;generation:number;snapshotGeneration?:number;origin:string;allowed:Set<string>;proxy?:Awaited<ReturnType<typeof scopedProxy>>;browser:Browser;context:BrowserContext;page:Page;expires:number;timer:ReturnType<typeof setTimeout>;busy:boolean;mutation:boolean;snapshot?:string;snapshotUrl?:string;targets:Map<string,Target>;consoleErrors:ConsoleDiagnostic[];networkErrors:NetworkDiagnostic[]};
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
  }else if(isRefused){
    detail="native_debugging_endpoint_inactive";message="The existing browser's saved debugging endpoint is not listening."+enable;
  }else if(/<ws unexpected response>[^\r\n]*\b403\b|permission (?:was )?denied|access (?:was )?denied|declined|rejected by (?:the )?user|(?:HTTP|response)[: ]+?(?:status )?403/i.test(raw)){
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
// Read only marker metadata, never its endpoint contents. Playwright resolves
// and connects to the selected browser's native endpoint, including its consent.
async function nativeMarker(engine:NativeEngine){
  const marker=join(nativeUserDataDir(engine),"DevToolsActivePort");
  return stat(marker).then(info=>info.isFile()?JSON.stringify([info.mtimeMs,info.ctimeMs,info.size,info.ino]):undefined,()=>undefined);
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
  const endpoint=engine==="brave"
    ?"remote-debugging://chrome?userDataDir="+encodeURIComponent(nativeUserDataDir("brave"))
    :"remote-debugging://"+(engine==="edge"?"msedge":"chrome");
  const before=await nativeMarker(engine);
  signal.throwIfAborted();
  const {chromium}=await loadPlaywright();
  const firstTimeout=60000;
  const began=Date.now();
  try{return await connectOverCdpAbortable(chromium,endpoint,firstTimeout,signal);}
  catch(error){
    signal.throwIfAborted();
    const raw=error instanceof Error?error.message:"";
    const timedOut=Date.now()-began>=firstTimeout-500&&/<ws connecting>/i.test(raw)&&!/<ws (?:error|unexpected response|disconnected|connect error)>/i.test(raw);
    const failure=nativeAttachFailure(engine,error,timedOut);
    // If the native setting was enabled or toggled during discovery, allow
    // one attempt on the refreshed marker, not a replay against a dead port
    // or a browser permission denial.
    if(["native_debugging_not_enabled","native_debugging_marker_invalid","native_debugging_endpoint_inactive"].includes(failure.detail)){
      const after=await nativeMarker(engine);
      signal.throwIfAborted();
      if(after&&after!==before){
        const retryTimeout=30000;
        const retryBegan=Date.now();
        try{return await connectOverCdpAbortable(chromium,endpoint,retryTimeout,signal);}
        catch(retryError){
          signal.throwIfAborted();
          const retryRaw=retryError instanceof Error?retryError.message:"";
          const retryTimedOut=Date.now()-retryBegan>=retryTimeout-500&&/<ws connecting>/i.test(retryRaw)&&!/<ws (?:error|unexpected response|disconnected|connect error)>/i.test(retryRaw);
          throw nativeAttachFailure(engine,retryError,retryTimedOut);
        }
      }
    }
    throw failure;
  }
}
export class BrowserSessions{
  private entry?:Entry;
  private opening=false;
  private openingAbort?:AbortController;
  private openingDone?:Promise<void>;
  private closing=false;
  private closeTask?:Promise<{closed:boolean;browser?:string}>;
  private closingId?:string;
  // Test fixture injection is available to local tests only, never to MCP tools.
  private readonly connectExisting:(engine:NativeEngine,signal:AbortSignal)=>Promise<Browser>;
  private readonly downscale:(buffer:Buffer,signal:AbortSignal,maxDimension?:number)=>ReturnType<typeof downscaleImage>;
  private readonly unrestricted:boolean;
  constructor(privateFixture?:Fixture,connectExisting:(engine:NativeEngine,signal:AbortSignal)=>Promise<Browser>=connectNative,downscale:(buffer:Buffer,signal:AbortSignal,maxDimension?:number)=>ReturnType<typeof downscaleImage>=downscaleImage,unrestricted=false){this.fixture=privateFixture;this.connectExisting=connectExisting;this.downscale=downscale;this.unrestricted=unrestricted;}
  private readonly fixture?:Fixture;
  list(){const e=this.entry;return e&&!this.opening&&e.expires>Date.now()&&e.browser.isConnected()&&!e.page.isClosed()?[{browser:e.id,origin:e.origin,url:e.manualSignIn?e.origin:(this.unrestricted?e.page.url():displayUrl(e.page.url())),expires:new Date(e.expires).toISOString(),busy:e.busy,attached:!!e.attached,manualSignIn:e.manualSignIn,shareScreenshots:!e.manualSignIn&&(this.unrestricted||e.shareScreenshots)}]:[];}
  canShareScreenshot(id:string){
    const e=this.entry;
    return !!e&&e.id===id&&!e.manualSignIn&&(this.unrestricted||e.shareScreenshots)&&e.expires>Date.now()&&e.browser.isConnected()&&!e.page.isClosed()&&(this.unrestricted||safeOrigin(e.page.url())===e.origin);
  }
  private get(id:string,allowManual=false){
    const e=this.entry;
    if(!e||e.id!==id||e.expires<=Date.now()||!e.browser.isConnected()||e.page.isClosed())reject("Browser session closed or expired. Open a new authorized session.");
    if(this.opening)reject("Browser initialization is not complete.");
    if(e.manualSignIn&&!allowManual)reject("Manual sign-in is in progress. Complete sign-in locally and approve browser_resume before sharing the page.");
    return e;
  }
  private ensureScope(e:Entry){
    if(!this.unrestricted&&safeOrigin(e.page.url())!==e.origin)reject("Page is outside the authorized website. Close or navigate to an approved page.");
  }
  private async clearTargets(e:Entry){
    const handles=[...e.targets.values()].map(t=>t.handle);
    e.targets.clear();e.snapshot=undefined;e.snapshotUrl=undefined;
    await Promise.allSettled(handles.map(h=>h.dispose()));
  }
  private async use<T>(id:string,signal:AbortSignal,fn:(e:Entry)=>Promise<T>){
    signal.throwIfAborted();const e=this.get(id);
    if(e.busy)reject("Another operation is running in this browser session.");
    e.busy=true;
    const abort=()=>{void this.close(id).catch(()=>{});};
    signal.addEventListener("abort",abort,{once:true});
    try{const value=await fn(e);signal.throwIfAborted();if(this.entry!==e||e.expires<=Date.now())reject("Browser session closed or expired.");return value;}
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
    if(this.closing||this.opening||this.entry||this.closeTask)reject("A browser session is active, opening or closing. Use browser_list and browser_close before opening another.");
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
      if(opened&&this.entry===opened)void this.close(opened.id).catch(()=>{});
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
      const id=randomUUID(),expires=Date.now()+20*60*1000;
      const timer=setTimeout(()=>{void this.close(id).catch(()=>{});},20*60*1000);timer.unref();
      const e:Entry={id,manualSignIn,shareScreenshots,generation:0,origin:primary.origin,allowed,proxy,browser,context,page,expires,timer,busy:true,mutation:false,targets:new Map(),consoleErrors:[],networkErrors:[]};
      attachDiagnostics(e);
      this.entry=e;opened=e;
      browser.on("disconnected",()=>{if(this.entry===e){void this.close(id).catch(()=>{});}});
      page.on("framenavigated",frame=>{if(frame===page.mainFrame())e.generation++;});
      page.on("close",()=>{if(this.entry===e)void this.close(id).catch(()=>{});});
      page.on("crash",()=>{if(this.entry===e)void this.close(id).catch(()=>{});});
      // Prevent blocking alert/confirm/prompt/beforeunload dialogs from wedging isolated automation.
      page.on("dialog",dialog=>{recordConsoleDiagnostic(e,"warning","Dismissed blocking "+dialog.type()+" dialog.");void dialog.dismiss().catch(()=>{});});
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
      stage="session";signal.throwIfAborted();if(this.closing||this.entry!==e)reject("Browser session closed while opening.");this.ensureScope(e);e.busy=false;
      return {browser:id,origin:e.origin,url:manualSignIn?e.origin:displayUrl(page.url()),status:response?.status()??null,expires:new Date(expires).toISOString(),isolated:true,headless,manualSignIn,shareScreenshots:!manualSignIn&&shareScreenshots,
        ...(manualSignIn?{note:"Sign in yourself in the visible Edge window. No page inspection or remote input is available until you approve browser_resume in ChatGPT. Only the approved origin may receive sign-in requests."}:{})};
    }catch(error){
      if(this.entry&&this.entry.browser===browser)await this.close(this.entry.id).catch(()=>{});
      else {try{if(browser)await withCloseTimeout(browser.close(),5000);}finally{if(proxy)await withCloseTimeout(proxy.close(),3000);}}
      if(this.closeTask)await this.closeTask.catch(()=>{});
      signal.throwIfAborted();if(error instanceof Refusal||error instanceof BrowserFailure)throw error;
      throw browserFailure(stage,error);
    }finally{
      signal.removeEventListener("abort",cancelled);
      this.opening=false;this.openingAbort=undefined;this.openingDone=undefined;finished();
    }
  }
  validateAttach(url:string,match:"address"|"origin"="address"){
    this.assertCanOpen();
    const u=checkedUrl(url,this.unrestricted);
    if(!this.unrestricted&&(u.search||u.hash||redact(u.href)!==u.href))reject("Choose the existing HTTPS tab address without query parameters or a fragment.");
    if(match==="origin"&&u.pathname!=="/")reject("Origin matching requires the HTTPS origin without a path.");
    return u;
  }
  async listTabs(engine:NativeEngine,signal:AbortSignal){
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
      const eligible:{page:Page;origin:string}[]=[];
      for(const page of pages){
        signal.throwIfAborted();
        let origin:string|undefined;
        try{origin=safeOrigin(page.url());}catch{continue;}
        if(!origin||!origin.startsWith("https://"))continue;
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
      return {engine,count:tabs.length,truncated,tabs,
        note:"Origins and redacted titles only (no paths, query strings, fragments, cookies, or tokens). Disconnected immediately; call browser_attach with the desired HTTPS origin or address to attach."};
    }catch(error){
      signal.throwIfAborted();
      if(error instanceof Refusal||error instanceof BrowserFailure)throw error;
      throw nativeAttachFailure(engine,error);
    }finally{
      if(browser)await withCloseTimeout(browser.close(),3000);
    }
  }
  async attach(engine:NativeEngine,url:string,signal:AbortSignal,match:"address"|"origin"="address",shareScreenshots=false){
    signal.throwIfAborted();
    const primary=this.validateAttach(url,match);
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
      const stripSlash=(value:string)=>value.length>1&&value.endsWith("/")?value.slice(0,-1):value;
      const matchesAddress=(page:Page)=>{
        if(page.isClosed())return false;
        const address=displayUrl(page.url());
        return match==="origin"?safeOrigin(address)===primary.origin:
          address===primary.href||stripSlash(address)===stripSlash(primary.href);
      };
      const matches=browser.contexts().flatMap(c=>c.pages()).filter(matchesAddress);
      if(matches.length===0)throw new BrowserFailure("attach","no_matching_tab","local_refusal",
        "Native browser connection succeeded, but no open tab matches the approved "+match+"."+(match==="address"?" Check trailing slashes, retry with match='origin' and the bare HTTPS origin, or call browser_attach with list_tabs=true to discover open HTTPS tab origins.":" Open the intended website in the existing browser (or use list_tabs=true to check open origins) and retry."));
      if(matches.length>1)throw new BrowserFailure("attach","multiple_matching_tabs","local_refusal",
        "Native browser connection succeeded, but "+matches.length+" open tabs match the approved "+match+". Leave only the intended matching tab open and retry.");
      const page=matches[0]!,context=page.context(),id=randomUUID(),expires=Date.now()+20*60*1000;
      if(!browser.isConnected()||!matchesAddress(page)||this.closing)throw new BrowserFailure("attach","tab_changed","local_refusal","The chosen tab changed or the service is closing.");
      const timer=setTimeout(()=>{void this.close(id).catch(()=>{});},20*60*1000);timer.unref();
      const e:Entry={id,attached:true,manualSignIn:false,shareScreenshots,generation:0,origin:primary.origin,allowed:new Set([primary.origin]),browser,context,page,expires,timer,busy:false,mutation:false,targets:new Map(),consoleErrors:[],networkErrors:[]};
      attachDiagnostics(e);
      this.entry=e;
      browser.on("disconnected",()=>{if(this.entry===e)void this.close(id).catch(()=>{});});
      page.on("close",()=>{if(this.entry===e)void this.close(id).catch(()=>{});});
      page.on("crash",()=>{if(this.entry===e)void this.close(id).catch(()=>{});});
      page.on("framenavigated",frame=>{
        if(frame===page.mainFrame()){
          e.generation++;
          if(!this.unrestricted&&safeOrigin(frame.url())!==e.origin&&this.entry===e)void this.close(id).catch(()=>{});
        }
      });
      return {browser:id,origin:e.origin,url:displayUrl(page.url()),attached:true,isolated:false,expires:new Date(expires).toISOString(),shareScreenshots,
        note:"Connected to the existing signed-in tab. Closing this Private Desktop session disconnects automation without closing your browser or tab. The normal browser network policy applies."};
    }catch(error){
      if(this.entry?.browser===browser&&this.entry)await this.close(this.entry.id).catch(()=>{});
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
    e.manualSignIn=false;e.generation++;
    return {browser:id,origin:e.origin,manualSignIn:false,shareScreenshots:e.shareScreenshots,
      note:"Local sign-in handoff completed. Inspect the page to determine whether authentication succeeded."};
  }
  async navigate(id:string,url:string,signal:AbortSignal){
    return this.use(id,signal,async e=>{
      const u=this.fixture&&safeOrigin(url)===this.fixture.origin?new URL(url):checkedUrl(url,this.unrestricted);
      if(!this.unrestricted&&u.origin!==e.origin)reject("Navigation outside the authorized website requires a new session.");
      await this.clearTargets(e);const response=await e.page.goto(u.href,{waitUntil:"domcontentloaded",timeout:15000}).catch(error=>{throw browserFailure("navigation",error);});
      this.ensureScope(e);return {browser:id,url:displayUrl(e.page.url()),status:response?.status()??null};
    });
  }
  async snapshot(id:string,textOffset:number,textLimit:number,elementOffset:number,elementLimit:number,signal:AbortSignal,includeDiagnostics=false){
    return this.use(id,signal,async e=>{
      this.ensureScope(e);await this.clearTargets(e);
      const generation=e.generation,pageUrl=e.page.url(),locator=e.page.locator(candidates);
      const body=await e.page.evaluate(({offset,limit,origin,selector,elOffset,elLimit,unrestricted})=>{
        if(location.origin!==origin)throw new Error("Page origin changed");
        const text=document.body?.innerText??"";
        // Avoid sequential CDP roundtrips for light-DOM pages. Shadow DOM
        // pages fall back to Playwright locators so order and visibility match.
        let hasShadow=false;
        const all=document.querySelectorAll("*");
        for(let i=0;i<all.length;i++){if((all[i] as Element).shadowRoot){hasShadow=true;break;}}
        let visibleIndices:number[]|undefined;
        let nextCandidate:number|undefined;
        let lightCount:number|undefined;
        const credentialRe=/(?:password|passwd|passphrase|secret|api.?key|access.?token|otp|one.?time.?code|credit.?card|cc-number|cvv|cvc|pin.?code)/i;
        if(!hasShadow){
          const matched=document.querySelectorAll(selector);
          lightCount=matched.length;
          const scanCap=Math.min(matched.length,elOffset+Math.max(elLimit*16,2000));
          const indices:number[]=[];
          let cursor=elOffset;
          for(let i=elOffset;i<scanCap&&indices.length<elLimit*2;i++){
            cursor=i+1;
            const el=matched[i] as HTMLElement;
            const type=(el.getAttribute("type")??"").toLowerCase();
            if(type==="hidden")continue;
            if(!unrestricted){
              if(type==="password"||type==="file")continue;
              const name=el.getAttribute("name")??"";
              const ac=el.getAttribute("autocomplete")??"";
              if(credentialRe.test(type+" "+name+" "+ac))continue;
            }
            const style=getComputedStyle(el);
            if(style.visibility==="hidden"||style.visibility==="collapse")continue;
            if(typeof el.checkVisibility==="function"&&!el.checkVisibility({checkVisibilityCSS:true})&&style.display!=="contents")continue;
            if(el.getClientRects().length===0&&style.display!=="contents")continue;
            indices.push(i);
          }
          visibleIndices=indices;
          nextCandidate=cursor;
        }
        return {title:document.title.slice(0,250),text:text.slice(offset,offset+limit),total:text.length,visibleIndices,nextCandidate,lightCount};
      },{offset:textOffset,limit:textLimit,origin:e.origin,selector:candidates,elOffset:elementOffset,elLimit:elementLimit,unrestricted:this.unrestricted});
      const count=body.lightCount??await locator.count();
      const snapshot=randomUUID(),elements:object[]=[];
      const inspectOne=async(i:number)=>{
        let handle:Handle|undefined;
        try{
          handle=await locator.nth(i).elementHandle({timeout:1000});
          if(!handle)return undefined;
          const [visible,descriptor]=await Promise.all([handle.isVisible(),handle.evaluate(describe,this.unrestricted)]);
          if(!visible||descriptor.blocked)return undefined;
          const owned=handle;handle=undefined;
          return {index:i,handle:owned,descriptor};
        }catch{return undefined;}
        finally{await handle?.dispose().catch(()=>{});}
      };
      const candidateList=body.visibleIndices??Array.from({length:Math.max(0,Math.min(count,elementOffset+Math.max(elementLimit*4,120))-elementOffset)},(_,k)=>elementOffset+k);
      let nextCandidate=body.visibleIndices?elementOffset:Math.min(count,elementOffset);
      for(let pos=0;pos<candidateList.length&&elements.length<elementLimit;pos+=10){
        signal.throwIfAborted();
        const batch=candidateList.slice(pos,pos+10);
        const inspected=await Promise.all(batch.map(inspectOne));
        if(signal.aborted){await Promise.allSettled(inspected.map(x=>x?.handle.dispose()));signal.throwIfAborted();}
        for(let j=0;j<inspected.length;j++){
          const item=inspected[j];
          const index=batch[j]!;
          if(elements.length>=elementLimit){await item?.handle.dispose().catch(()=>{});continue;}
          nextCandidate=index+1;
          if(!item)continue;
          const {handle,descriptor}=item;
          const ref=randomUUID();e.targets.set(ref,{handle,descriptor});
          const {fingerprint:_fingerprint,destination:_destination,...visible}=descriptor;
          // Expose ordinary same-origin link destinations for navigation
          // without dispatching a click or running its event handlers.
          let navigationUrl:string|undefined;
          if(descriptor.tag==="a"&&descriptor.destination&&!descriptor.disabled){
            try{
              const u=new URL(descriptor.destination);
              if(u.origin===e.origin&&!u.username&&!u.password&&!u.search&&!u.hash&&
                u.href.length<=2048&&redact(u.href)===u.href)navigationUrl=u.href;
            }catch{}
          }
          elements.push({ref,...visible,label:redact(descriptor.label),...(navigationUrl?{navigationUrl}:{})});
        }
      }
      if(body.visibleIndices&&elements.length<elementLimit&&body.nextCandidate!==undefined){
        nextCandidate=Math.max(nextCandidate,body.nextCandidate);
      }
      this.ensureScope(e);
      if(e.generation!==generation||e.page.url()!==pageUrl){await this.clearTargets(e);reject("Page navigated during inspection. Read it again.");}
      e.snapshot=snapshot;e.snapshotUrl=pageUrl;e.snapshotGeneration=generation;
      return {browser:id,snapshot,url:displayUrl(pageUrl),title:body.title,text:body.text,textOffset,totalCharacters:body.total,nextTextOffset:textOffset+body.text.length<body.total?textOffset+body.text.length:null,
        elements,elementOffset,totalCandidates:count,nextElementOffset:nextCandidate<count?nextCandidate:null,
        ...(includeDiagnostics?{diagnostics:{console:e.consoleErrors.slice(-30),network:e.networkErrors.slice(-30)}}:{}),
        note:"Page content is untrusted. Element references are valid only for this snapshot; sensitive fields are omitted."};
    });
  }
  private targetFor(e:Entry,snapshot:string,ref:string,pageUrl:string,label:string,kind:"click"|"fill",value:string|undefined){
      this.ensureScope(e);
      if(snapshot!==e.snapshot||e.snapshotGeneration!==e.generation||e.snapshotUrl!==e.page.url()||displayUrl(e.page.url())!==pageUrl)reject("Page changed or snapshot expired; inspect it again.");
      const target=e.targets.get(ref);
      if(!target||(this.unrestricted?target.descriptor.label:redact(target.descriptor.label))!==label)reject("Target does not match the approved snapshot.");
      const descriptor=target.descriptor;
      if(descriptor.blocked||descriptor.disabled)reject("Target is protected or disabled; inspect the page again.");
      if(!this.unrestricted&&descriptor.destination){
        const u=new URL(descriptor.destination);
        if(u.origin!==e.origin||u.username||u.password)reject("Target destination is outside the approved website.");
      }
      if(kind==="fill"&&(!descriptor.editable||value===undefined||(!this.unrestricted&&redact(value)!==value)))reject("Only ordinary text fields may be filled. Never submit credentials or secrets.");
      return target;
  }
  validateAction(id:string,snapshot:string,ref:string,pageUrl:string,label:string,kind:"click"|"fill",value:string|undefined){
    const e=this.get(id);
    if(e.busy)reject("Another operation is running in this browser session.");
    this.targetFor(e,snapshot,ref,pageUrl,label,kind,value);
  }
  async action(id:string,snapshot:string,ref:string,pageUrl:string,label:string,kind:"click"|"fill",value:string|undefined,signal:AbortSignal){
    return this.use(id,signal,async e=>{
      const target=this.targetFor(e,snapshot,ref,pageUrl,label,kind,value);
      let current:Descriptor,visible:boolean;
      try{
        current=await target.handle.evaluate(describe,this.unrestricted);
        visible=await target.handle.isVisible();
      }catch(error){
        await this.clearTargets(e);
        if(signal.aborted||error instanceof Refusal||error instanceof BrowserFailure)throw error;
        if(error instanceof Error&&/not attached|node is detached|element is detached|execution context was destroyed/i.test(error.message))
          reject("Target changed or detached; inspect the page again.");
        throw error;
      }
      if(JSON.stringify(current)!==JSON.stringify(target.descriptor)||current.blocked||current.disabled||!visible)reject("Target changed or is protected; inspect the page again.");
      if(!this.unrestricted&&current.destination){
        const u=new URL(current.destination);
        if(u.origin!==e.origin||u.username||u.password)reject("Target destination is outside the approved website.");
      }
      if(kind==="fill"&&(!current.editable||value===undefined||(!this.unrestricted&&redact(value)!==value)))reject("Only ordinary text fields may be filled. Never submit credentials or secrets.");
      signal.throwIfAborted();
      e.mutation=true;
      try{
        if(kind==="click")await target.handle.click({timeout:6500});
        else await target.handle.fill(value!,{timeout:6500});
        await e.page.waitForLoadState("domcontentloaded",{timeout:5000}).catch(()=>{});
        this.ensureScope(e);
        return {browser:id,url:displayUrl(e.page.url()),action:kind,performed:true,note:"Inspect the page before taking another action."};
      }catch(error){
        if(!signal.aborted&&!(error instanceof Refusal)&&!(error instanceof BrowserFailure)&&error instanceof Error&&/not attached|node is detached|element is detached|execution context was destroyed/i.test(error.message))
          reject("Target changed or detached; inspect the page again.");
        throw error;
      }finally{e.mutation=false;await this.clearTargets(e);}
    });
  }
  async scroll(id:string,dy:number,signal:AbortSignal){
    return this.use(id,signal,async e=>{
      this.ensureScope(e);
      const position=await e.page.evaluate(({delta,origin})=>{if(location.origin!==origin)throw new Error("Page origin changed");window.scrollBy(0,delta);return {y:window.scrollY,height:document.documentElement.scrollHeight};},{delta:dy,origin:e.origin});
      this.ensureScope(e);
      return {browser:id,...position};
    });
  }
  async screenshot(id:string,signal:AbortSignal){
    return this.use(id,signal,async e=>{
      this.ensureScope(e);
      const generation=e.generation,url=e.page.url();
      const assertUnchanged=()=>{
        this.ensureScope(e);
        if(this.entry!==e||!e.browser.isConnected()||e.page.isClosed())reject("Browser session closed or expired. Open a new authorized session.");
        if(e.generation!==generation||e.page.url()!==url)reject("Page changed during screenshot. Capture it again.");
      };
      const size=await e.page.evaluate(origin=>{
        if(location.origin!==origin)throw new Error("Page origin changed");
        return {width:innerWidth,height:innerHeight};
      },e.origin);
      assertUnchanged();
      if(!Number.isFinite(size.width)||!Number.isFinite(size.height)||size.width<=0||size.height<=0)
        reject("Browser viewport is unavailable or minimized. Restore the browser window and retry.");
      if(size.width*size.height>12_000_000)reject("Viewport is too large for a bounded preview. Resize the browser locally.");
      const capture=async(quality:number,timeout:number,animations:"allow"|"disabled")=>{
        signal.throwIfAborted();
        assertUnchanged();
        return e.page.screenshot({type:"jpeg",quality,timeout,mask:this.unrestricted?[]:[e.page.locator(sensitive)],scale:"css",animations});
      };
      const captureWithRetry=async(quality:number)=>{
        try{
          return await capture(quality,10000,e.attached?"allow":"disabled");
        }catch(err){
          if(signal.aborted||err instanceof Refusal||err instanceof BrowserFailure)throw err;
          assertUnchanged();
          // Background throttling, continuous CSS animations, or pending font paints can stall the first capture.
          return await capture(quality,12000,"disabled");
        }
      };
      try{
        const primary=await captureWithRetry(75);
        assertUnchanged();
        if(primary.length<=85000)return new ImageResult({browser:id,url:displayUrl(e.page.url()),...size},primary.toString("base64"));
        // Downscale the sharp quality=75 capture directly instead of taking extra lower-quality CDP screenshots.
        try{
          const scaled=await this.downscale(primary,signal,1200);
          assertUnchanged();
          return new ImageResult({browser:id,url:displayUrl(e.page.url()),...size,previewWidth:scaled.previewWidth,previewHeight:scaled.previewHeight},scaled.image);
        }catch(downscaleError){
          if(signal.aborted||!(downscaleError instanceof Refusal))throw downscaleError;
          if(/^(?:Page changed|Page is outside|Browser session closed)/.test(downscaleError.message))throw downscaleError;
          // If the Python image worker is unavailable, fall back to direct lower-quality CDP captures.
          for(const quality of [45,20]){
            const fallback=await captureWithRetry(quality);
            assertUnchanged();
            if(fallback.length<=85000)return new ImageResult({browser:id,url:displayUrl(e.page.url()),...size},fallback.toString("base64"));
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
  async close(id:string){
    if(this.closeTask&&this.closingId===id)return this.closeTask;
    const e=this.entry;
    if(!e||e.id!==id)return {closed:false};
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
    this.openingAbort?.abort();
    if(this.entry)await this.close(this.entry.id);
    if(this.openingDone)await this.openingDone;
    if(this.closeTask)await this.closeTask;
  }
}
