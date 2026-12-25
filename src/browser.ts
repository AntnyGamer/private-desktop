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
const candidates="a[href],button,input:not([type=hidden]),textarea,select,summary,[role=button],[role=link],[role=checkbox],[role=radio],[role=tab],[role=menuitem],[role=menuitemcheckbox],[role=menuitemradio],[role=option],[role=combobox],[role=switch],[role=textbox],[role=searchbox],[role=spinbutton],[role=slider],[contenteditable]:not([contenteditable=false])";
const sensitive="input[type=password],input[type=file],input[autocomplete*=password i],input[autocomplete*=one-time-code i],input[autocomplete*=cc- i]";
const IDLE_TIMEOUT_MS=20*60*1000;
const MAX_LIFETIME_MS=4*60*60*1000;
const MAX_VALUE_CHARS=300;
const MAX_SELECT_OPTIONS=20;
const MAX_CONTEXT_CHARS=120;
const MAX_SCAN_ELEMENTS=10000;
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
export type BrowserStepKind="click"|"fill"|"select"|"check"|"uncheck"|"hover"|"press";
export type SnapshotFilters={query?:string;role?:string;tag?:string;editable?:boolean;includeText?:boolean};
export type BatchStep={action:BrowserStepKind;ref:string;label:string;value?:string;option?:string;key?:string;role?:string;context?:string;matchIndex?:number};
export type ActionOptions={option?:string;key?:string;includeSnapshot?:boolean;snapshotQuery?:string};
export type BatchOptions={stopOnError?:boolean;includeSnapshot?:boolean;snapshotQuery?:string};
const safeBrowserKeys=new Set(["Enter","Escape","Tab","Shift+Tab","ArrowUp","ArrowDown","ArrowLeft","ArrowRight","Home","End","PageUp","PageDown","Backspace","Delete","Space"," "]);
type ElementOption={value:string;label:string;selected?:boolean;disabled?:boolean};
type Descriptor={
  tag:string;type:string;role:string;label:string;disabled:boolean;blocked:boolean;
  destination:string;fingerprint:string;idAttr:string;nameAttr:string;
  editable:boolean;readOnly?:boolean;required?:boolean;invalid?:boolean;
  value?:string;hasValue?:boolean;valueTruncated?:boolean;valueLength?:number;protectedValue?:boolean;
  selectedOption?:{value:string;label:string};selectedOptions?:{value:string;label:string}[];
  options?:ElementOption[];totalOptions?:number;optionsTruncated?:boolean;
  checked?:boolean|"mixed";indeterminate?:boolean;selected?:boolean;expanded?:boolean;pressed?:boolean|"mixed";valueNow?:number;
  context?:string;matchIndex?:number;matchCount?:number;
};
// Self-contained DOM descriptor executed inside Chromium (both light DOM and open Shadow DOM).
// Never mutates window or DOM attributes and never exposes password values even in unrestricted mode.
function describe(el:HTMLElement|SVGElement,unrestricted=false):Descriptor{
  const norm=(s:string)=>s.replace(/\s+/g," ").trim();
  const tag=el.tagName.toLowerCase(),type=(el.getAttribute("type")??"").toLowerCase();
  const explicitRole=(el.getAttribute("role")??"").trim().toLowerCase();
  const name=el.getAttribute("name")??"";
  const autocomplete=el.getAttribute("autocomplete")??"";
  const idAttr=el.getAttribute("id")??"";
  const root=el.getRootNode() as Document|ShadowRoot;
  const resolveIds=(ids:string|null)=>{
    if(!ids)return "";
    const parts:string[]=[];
    for(const token of ids.trim().split(/\s+/)){
      if(!token)continue;
      const node=(typeof root.getElementById==="function"?root.getElementById(token):null)??document.getElementById(token);
      if(node){const t=norm((node as HTMLElement).innerText||node.textContent||"");if(t)parts.push(t);}
    }
    return parts.join(" ");
  };
  const labels=el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement||el instanceof HTMLSelectElement?
    Array.from(el.labels??[]).map(x=>x.innerText||x.textContent||"").join(" "):"";
  const ariaLabel=el.getAttribute("aria-label")??"";
  const ariaLabelledBy=resolveIds(el.getAttribute("aria-labelledby"));
  const placeholder=el.getAttribute("placeholder")??"";
  const isFormControl=tag==="input"||tag==="textarea"||tag==="select";
  const ownText=isFormControl?"":((el as HTMLElement).innerText||el.textContent||"");
  const title=el.getAttribute("title")??"";
  const label=norm(ariaLabel||ariaLabelledBy||labels||placeholder||ownText||title||name||tag).slice(0,160);
  const implicitRole=tag==="a"?"link":tag==="button"||tag==="summary"?"button":tag==="textarea"?"textbox":
    tag==="select"?((el as HTMLSelectElement).multiple||(el as HTMLSelectElement).size>1?"listbox":"combobox"):
    tag==="input"?(type==="checkbox"?"checkbox":type==="radio"?"radio":["button","submit","reset","image"].includes(type)?"button":
      type==="number"?"spinbutton":type==="range"?"slider":type==="search"?"searchbox":
      ["","text","email","url","tel"].includes(type)?"textbox":""):
    el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false"&&(el as HTMLElement).isContentEditable?"textbox":"";
  const role=explicitRole||implicitRole;
  const disabled=el.matches(":disabled")||el.getAttribute("aria-disabled")==="true"||!!el.closest("[inert]");
  const form=el instanceof HTMLButtonElement||el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement||el instanceof HTMLSelectElement?el.form:null;
  let destination="";
  try{
    destination=el instanceof HTMLAnchorElement?el.href:
      form?(el.getAttribute("formaction")?new URL(el.getAttribute("formaction")!,document.baseURI).href:form.action):"";
  }catch{destination="";}
  const readOnly=el.hasAttribute("readonly")||el.getAttribute("aria-readonly")==="true";
  const required=el.hasAttribute("required")||el.getAttribute("aria-required")==="true";
  const invalid=el.getAttribute("aria-invalid")==="true"||(el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement||el instanceof HTMLSelectElement?Boolean(el.validity&&!el.validity.valid&&el.willValidate&&el.value!==""):false);
  const ariaChecked=el.getAttribute("aria-checked");
  const checked:boolean|"mixed"|undefined=el instanceof HTMLInputElement&&(type==="checkbox"||type==="radio")?el.checked:
    ariaChecked==="true"?true:ariaChecked==="false"?false:ariaChecked==="mixed"?"mixed":undefined;
  const indeterminate=el instanceof HTMLInputElement&&type==="checkbox"&&el.indeterminate?true:undefined;
  const selected=el.getAttribute("aria-selected")==="true"?true:el.getAttribute("aria-selected")==="false"?false:undefined;
  const expanded=el.getAttribute("aria-expanded")==="true"?true:el.getAttribute("aria-expanded")==="false"?false:undefined;
  const ariaPressed=el.getAttribute("aria-pressed");
  const pressed:boolean|"mixed"|undefined=ariaPressed==="true"?true:ariaPressed==="false"?false:ariaPressed==="mixed"?"mixed":undefined;
  const rawValueNow=el.getAttribute("aria-valuenow");
  const valueNow=rawValueNow!==null&&rawValueNow.trim()!==""&&Number.isFinite(Number(rawValueNow))?Number(rawValueNow):undefined;
  const isCredentialTarget=isFormControl||(el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false");
  const credentialRe=/(?:password|passwd|passphrase|secret|api.?key|access.?token|otp|one.?time.?code|credit.?card|cc-number|cvv|cvc|pin.?code)/i;
  const credential=isCredentialTarget&&credentialRe.test([type,name,autocomplete,label].join(" "));
  const isPassword=tag==="input"&&type==="password";
  const blocked=unrestricted?type==="hidden":credential||["password","file","hidden"].includes(type);
  const editable=!blocked&&!disabled&&!readOnly&&((tag==="input"&&(unrestricted?!["hidden","checkbox","radio","button","submit","reset","image","file"].includes(type):["","text","search","email","url","tel","number"].includes(type)))||tag==="textarea"||(el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false"&&(el as HTMLElement).isContentEditable));
  // Keep target identity private so a same-label link/form cannot silently change destination.
  // Exclude live checked/selected/expanded state from fingerprint so earlier batch steps do not
  // falsely invalidate unrelated controls while still binding navigation targets strictly.
  const fingerprint=JSON.stringify([idAttr,name,autocomplete,destination,el.getAttribute("target"),
    el.getAttribute("formmethod"),form?.method,form?.target,el.getAttribute("onclick"),el.getAttribute("oninput"),readOnly]);

  let value:string|undefined,hasValue:boolean|undefined,valueTruncated:boolean|undefined,valueLength:number|undefined,protectedValue:boolean|undefined;
  let selectedOption:{value:string;label:string}|undefined,selectedOptions:{value:string;label:string}[]|undefined;
  let options:ElementOption[]|undefined,totalOptions:number|undefined,optionsTruncated:boolean|undefined;
  if(isPassword){
    hasValue=(el as HTMLInputElement).value.length>0;
    protectedValue=true;
  }else if(!blocked){
    if(el instanceof HTMLTextAreaElement||(el instanceof HTMLInputElement&&!["checkbox","radio","button","submit","reset","image","file","hidden"].includes(type))){
      const raw=el.value;
      hasValue=raw.length>0;
      value=raw.slice(0,300);
      if(raw.length>300){valueTruncated=true;valueLength=raw.length;}
    }else if(el instanceof HTMLSelectElement){
      const allOpts=Array.from(el.options);
      const chosen=allOpts.filter(o=>o.selected).map(o=>({value:o.value.slice(0,120),label:norm(o.label||o.textContent||"").slice(0,120)}));
      totalOptions=allOpts.length;
      if(el.multiple){
        selectedOptions=chosen.slice(0,20);
        hasValue=chosen.length>0;
        value=chosen.map(o=>o.value||o.label).join(", ").slice(0,300);
      }else{
        selectedOption=chosen[0];
        const raw=el.value;
        hasValue=Boolean(selectedOption&&(selectedOption.value!==""||selectedOption.label!==""));
        value=raw.slice(0,300);
      }
      const picked=new Set<number>();
      for(let i=0;i<allOpts.length&&picked.size<20;i++)if(allOpts[i]!.selected)picked.add(i);
      for(let i=0;i<allOpts.length&&picked.size<20;i++)picked.add(i);
      const ordered=[...picked].sort((a,b)=>a-b);
      options=ordered.map(i=>{
        const o=allOpts[i]!;
        const opt:ElementOption={value:o.value.slice(0,120),label:norm(o.label||o.textContent||"").slice(0,120)};
        if(o.selected)opt.selected=true;
        if(o.disabled)opt.disabled=true;
        return opt;
      });
      if(allOpts.length>ordered.length)optionsTruncated=true;
    }else if(el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false"&&(el as HTMLElement).isContentEditable){
      const raw=((el as HTMLElement).innerText??el.textContent??"").replace(/\r\n/g,"\n").trimEnd();
      hasValue=raw.length>0;
      value=raw.slice(0,300);
      if(raw.length>300){valueTruncated=true;valueLength=raw.length;}
    }
  }

  // Extract concise surrounding section/row/form/dialog context without reading deep subtrees.
  let context="";
  const containerSelector='tr,[role="row"],fieldset,form,dialog,[role="dialog"],section,article,[role="region"],[role="tabpanel"],[role="listitem"],li';
  let cur:Element|null=el.parentElement;
  for(let depth=0;cur&&depth<6;depth++){
    if(cur.matches(containerSelector)){
      const cTag=cur.tagName.toLowerCase();
      const cRole=(cur.getAttribute("role")??"").toLowerCase();
      let candidate="";
      const cLabel=cur.getAttribute("aria-label");
      const cLabelled=resolveIds(cur.getAttribute("aria-labelledby"));
      if(cLabel)candidate=cLabel;
      else if(cLabelled)candidate=cLabelled;
      else if(cTag==="fieldset"){const leg=cur.querySelector(":scope > legend");if(leg)candidate=leg.textContent??"";}
      else if(cTag==="tr"||cRole==="row"||cRole==="listitem"||cTag==="li"){
        candidate=((cur as HTMLElement).innerText??cur.textContent??"").slice(0,220);
      }else{
        const heading=cur.querySelector("h1,h2,h3,h4,h5,h6,[role='heading']");
        if(heading)candidate=heading.textContent??"";
      }
      candidate=norm(candidate).slice(0,120);
      if(candidate&&candidate.toLowerCase()!==label.toLowerCase()){context=candidate;break;}
    }
    cur=cur.parentElement??(cur.getRootNode() instanceof ShadowRoot?(cur.getRootNode() as ShadowRoot).host:null);
  }

  const out:Descriptor={tag,type,role,label,disabled,blocked,destination,fingerprint,idAttr,nameAttr:name,editable};
  if(readOnly)out.readOnly=true;
  if(required)out.required=true;
  if(invalid)out.invalid=true;
  if(value!==undefined)out.value=value;
  if(hasValue!==undefined)out.hasValue=hasValue;
  if(valueTruncated){out.valueTruncated=true;out.valueLength=valueLength;}
  if(protectedValue)out.protectedValue=true;
  if(selectedOption)out.selectedOption=selectedOption;
  if(selectedOptions)out.selectedOptions=selectedOptions;
  if(options)out.options=options;
  if(totalOptions!==undefined)out.totalOptions=totalOptions;
  if(optionsTruncated)out.optionsTruncated=true;
  if(checked!==undefined)out.checked=checked;
  if(indeterminate)out.indeterminate=true;
  if(selected!==undefined)out.selected=selected;
  if(expanded!==undefined)out.expanded=expanded;
  if(pressed!==undefined)out.pressed=pressed;
  if(valueNow!==undefined)out.valueNow=valueNow;
  if(context)out.context=context;
  return out;
}
type Target={handle:Handle;descriptor:Descriptor};
type ConsoleDiagnostic={level:"error"|"warning";text:string};
type NetworkDiagnostic={status:number;method:string;url:string;resourceType:string};
type LastAttach={id:string;engine:NativeEngine;url:string;match:"address"|"origin";origin:string;shareScreenshots:boolean;maxExpires:number};
type Entry={id:string;attached?:boolean;engine?:NativeEngine;manualSignIn:boolean;shareScreenshots:boolean;generation:number;snapshotGeneration?:number;origin:string;allowed:Set<string>;proxy?:Awaited<ReturnType<typeof scopedProxy>>;browser:Browser;context:BrowserContext;page:Page;expires:number;maxExpires:number;timer:ReturnType<typeof setTimeout>;busy:boolean;mutation:boolean;snapshot?:string;snapshotUrl?:string;targets:Map<string,Target>;consoleErrors:ConsoleDiagnostic[];networkErrors:NetworkDiagnostic[]};
function isTransientNavError(error:unknown){
  const msg=error instanceof Error?error.message:String(error??"");
  return /Execution context was destroyed|Cannot find context with specified id|most likely because of a navigation|Frame was detached|Page navigated during inspection/i.test(msg);
}
function isDetachedError(error:unknown){
  const msg=error instanceof Error?error.message:String(error??"");
  return /not attached|node is detached|element is detached|Execution context was destroyed|Cannot find context|Handle is disposed|ElementHandle is disposed/i.test(msg);
}
function isSessionLostError(error:unknown){
  const msg=error instanceof Error?error.message:String(error??"");
  return /Target page, context or browser has been closed|page is closed|browser has been closed|Target closed|Session closed|WebSocket.*closed|Connection closed/i.test(msg);
}
function normalizeMatchText(value:string){
  return value.replace(/\s+/g," ").trim().toLowerCase();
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
    e.expires=Math.min(e.maxExpires,now+IDLE_TIMEOUT_MS);
    clearTimeout(e.timer);
    e.timer=setTimeout(()=>{void this.close(e.id,false).catch(()=>{});},Math.max(0,e.expires-now));
    e.timer.unref();
    return true;
  }
  list(){
    const e=this.entry;
    if(e&&!this.opening&&e.expires>Date.now()&&e.browser.isConnected()&&!e.page.isClosed()){
      return [{browser:e.id,origin:e.origin,url:e.manualSignIn?e.origin:this.shownUrl(e.page.url()),expires:new Date(e.expires).toISOString(),maxExpires:new Date(e.maxExpires).toISOString(),idleMinutes:IDLE_TIMEOUT_MS/60000,busy:e.busy,attached:!!e.attached,engine:e.engine,manualSignIn:e.manualSignIn,shareScreenshots:!e.manualSignIn&&(this.unrestricted||e.shareScreenshots)}];
    }
    const saved=this.lastAttach;
    if(saved&&!this.opening&&!this.closing&&Date.now()<saved.maxExpires){
      return [{browser:saved.id,origin:saved.origin,url:this.shownUrl(saved.url),expires:new Date(saved.maxExpires).toISOString(),maxExpires:new Date(saved.maxExpires).toISOString(),idleMinutes:IDLE_TIMEOUT_MS/60000,busy:false,attached:true,engine:saved.engine,manualSignIn:false,shareScreenshots:this.unrestricted||saved.shareScreenshots,disconnected:true,recoverable:true}];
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
    const handles=[...e.targets.values()].map(t=>t.handle);
    e.targets.clear();e.snapshot=undefined;e.snapshotUrl=undefined;e.snapshotGeneration=undefined;
    await Promise.allSettled(handles.map(h=>h.dispose()));
  }
  private async use<T>(id:string,signal:AbortSignal,fn:(e:Entry,recovered:boolean)=>Promise<T>,allowRecoverBeforeStart=true,allowDetachedResult?:()=>boolean){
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
        if(allowDetachedResult?.())return value;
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
  validateAttach(url:string,match:"address"|"origin"="address"){
    this.assertCanOpen();
    const u=checkedUrl(url,this.unrestricted);
    if(!this.unrestricted&&(u.search||u.hash||redact(u.href)!==u.href))reject("Choose the existing HTTPS tab address without query parameters or a fragment.");
    if(match==="origin"&&u.pathname!=="/")reject(this.unrestricted?"Origin matching requires the bare origin without a path.":"Origin matching requires the HTTPS origin without a path.");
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
        if(!origin||(!origin.startsWith("https://")&&!(this.unrestricted&&origin.startsWith("http://"))))continue;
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
    const primary=reuseId?checkedUrl(url,this.unrestricted):this.validateAttach(url,match);
    if(reuseId)this.assertCanOpen();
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
        if(match==="origin")return safeOrigin(address)===primary.origin;
        if(this.unrestricted&&primary.search){
          const raw=page.url().split("#")[0]!;
          const target=primary.href.split("#")[0]!;
          return raw===target||stripSlash(raw)===stripSlash(target);
        }
        return address===primary.href||stripSlash(address)===stripSlash(primary.href);
      };
      const matches=browser.contexts().flatMap(c=>c.pages()).filter(matchesAddress);
      const schemeLabel=this.unrestricted?"HTTP/HTTPS":"HTTPS";
      if(matches.length===0)throw new BrowserFailure("attach","no_matching_tab","local_refusal",
        "Native browser connection succeeded, but no open tab matches the approved "+match+"."+(match==="address"?" Check trailing slashes, retry with match='origin' and the bare "+schemeLabel+" origin, or call browser_attach with list_tabs=true to discover open "+schemeLabel+" tab origins.":" Open the intended website in the existing browser (or use list_tabs=true to check open origins) and retry."));
      if(matches.length>1)throw new BrowserFailure("attach","multiple_matching_tabs","local_refusal",
        "Native browser connection succeeded, but "+matches.length+" open tabs match the approved "+match+". Leave only the intended matching tab open and retry.");
      const page=matches[0]!,context=page.context(),id=reuseId??randomUUID(),now=Date.now(),maxExpires=keepMaxExpires??(now+MAX_LIFETIME_MS),expires=Math.min(maxExpires,now+IDLE_TIMEOUT_MS);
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
      page.on("framenavigated",frame=>{
        if(frame===page.mainFrame()){
          e.generation++;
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
      return {browser:id,origin:e.origin,url:this.shownUrl(page.url()),attached:true,engine,isolated:false,expires:new Date(expires).toISOString(),maxExpires:new Date(maxExpires).toISOString(),idleMinutes:IDLE_TIMEOUT_MS/60000,shareScreenshots,...(reuseId?{recovered:true}:{}),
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
  // Adaptive post-action/navigation settle: handles redirects, SPA route changes,
  // and dynamic rendering without hanging on persistent background requests (never networkidle).
  private async waitForPageSettle(e:Entry,prevUrl:string,prevGen:number,signal:AbortSignal,maxWaitMs=2500):Promise<{navigated:boolean;urlChanged:boolean;settled:boolean;title:string}>{
    const deadline=Date.now()+maxWaitMs;
    if(e.page.url()!==prevUrl||e.generation!==prevGen){
      await e.page.waitForLoadState("domcontentloaded",{timeout:Math.min(2000,Math.max(200,deadline-Date.now()))}).catch(()=>{});
    }
    let lastSig="";
    let stableCount=0;
    let lastTitle="";
    let busySince:number|undefined;
    while(!signal.aborted&&Date.now()<=deadline){
      try{
        const probe=await e.page.evaluate(()=>{
          const body=document.body;
          const busy=!!document.querySelector('[aria-busy="true"],[role="progressbar"]');
          return {
            readyState:document.readyState,
            href:location.href,
            title:(document.title??"").slice(0,250),
            sig:(body?.childElementCount??0)+":"+(body?.textContent?.length??0),
            busy
          };
        });
        lastTitle=probe.title;
        const curSig=probe.readyState+"|"+probe.href+"|"+probe.sig;
        if(probe.busy)busySince??=Date.now();
        else busySince=undefined;
        const busyTooLong=busySince!==undefined&&Date.now()-busySince>=1200;
        if(probe.readyState!=="loading"&&curSig===lastSig&&(!probe.busy||busyTooLong)){
          stableCount++;
          if(stableCount>=2){
            return {navigated:e.generation!==prevGen||e.page.url()!==prevUrl,urlChanged:e.page.url()!==prevUrl,settled:true,title:lastTitle};
          }
        }else{
          lastSig=curSig;
          stableCount=0;
        }
      }catch(error){
        if(signal.aborted||isSessionLostError(error))throw error;
        if(!isTransientNavError(error))break;
        lastSig="";
        stableCount=0;
      }
      const remaining=deadline-Date.now();
      if(remaining<=0)break;
      await new Promise(resolve=>setTimeout(resolve,Math.min(100,remaining)));
    }
    const title=await e.page.title().then(v=>v.slice(0,250),()=>lastTitle);
    return {navigated:e.generation!==prevGen||e.page.url()!==prevUrl,urlChanged:e.page.url()!==prevUrl,settled:false,title};
  }
  async navigate(id:string,url:string,signal:AbortSignal,history?:"back"|"forward"|"reload"){
    return this.use(id,signal,async(e,recovered)=>{
      await this.clearTargets(e);
      const prevUrl=e.page.url(),prevGen=e.generation;
      let response:import("playwright-core").Response|null=null;
      if(history==="back")response=await e.page.goBack({waitUntil:"domcontentloaded",timeout:15000}).catch(error=>{throw browserFailure("navigation",error);});
      else if(history==="forward")response=await e.page.goForward({waitUntil:"domcontentloaded",timeout:15000}).catch(error=>{throw browserFailure("navigation",error);});
      else if(history==="reload")response=await e.page.reload({waitUntil:"domcontentloaded",timeout:15000}).catch(error=>{throw browserFailure("navigation",error);});
      else{
        const u=this.fixture&&safeOrigin(url)===this.fixture.origin?new URL(url):checkedUrl(url,this.unrestricted);
        if(!this.unrestricted&&u.origin!==e.origin)reject("Navigation outside the authorized website requires a new session.");
        response=await e.page.goto(u.href,{waitUntil:"domcontentloaded",timeout:15000}).catch(error=>{throw browserFailure("navigation",error);});
      }
      const settled=await this.waitForPageSettle(e,prevUrl,prevGen,signal,3500).catch(()=>({title:"",settled:false,navigated:true,urlChanged:true}));
      this.ensureScope(e);
      return {browser:id,url:this.shownUrl(e.page.url()),title:this.unrestricted?settled.title:redact(settled.title),status:response?.status()??null,settled:settled.settled,...(history?{history}:{}),...(recovered?{recovered:true}:{})};
    });
  }
  private stripDescriptor(descriptor:Descriptor,origin:string):Record<string,unknown>&{tag:string;type:string;role:string;label:string;disabled:boolean;editable:boolean;navigationUrl?:string}{
    const {fingerprint:_fp,destination:_dst,idAttr:_id,nameAttr:_nm,blocked:_bl,...rest}=descriptor;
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
  private async collectSnapshot(e:Entry,textOffset:number,textLimit:number,elementOffset:number,elementLimit:number,filters:SnapshotFilters,signal:AbortSignal){
    const hasElementFilter=Boolean(filters.query||filters.role||filters.tag||filters.editable!==undefined);
    const includeText=filters.includeText??!hasElementFilter;
    const generation=e.generation,pageUrl=e.page.url();
    const currentOrigin=this.unrestricted?(safeOrigin(pageUrl)??e.origin):e.origin;
    const rootHandle=await e.page.evaluateHandle(({origin,unrestricted,selector,tOffset,tLimit,includeText,elOffset,elLimit,query,roleFilter,tagFilter,editableFilter,maxScan,maxVal,maxOpts,maxCtx})=>{
      if(!unrestricted&&location.origin!==origin)throw new Error("Page origin changed");
      const norm=(s:string)=>s.replace(/\s+/g," ").trim();
      const bodyText=includeText?(document.body?.innerText??""):"";
      const totalText=includeText?bodyText.length:0;
      const text=includeText?bodyText.slice(tOffset,tOffset+tLimit):"";
      const credentialRe=/(?:password|passwd|passphrase|secret|api.?key|access.?token|otp|one.?time.?code|credit.?card|cc-number|cvv|cvc|pin.?code)/i;
      const containerSel='tr,[role="row"],fieldset,form,dialog,[role="dialog"],section,article,[role="region"],[role="tabpanel"],[role="listitem"],li';
      const resolveIds=(el:Element,ids:string|null)=>{
        if(!ids)return "";
        const root=el.getRootNode() as Document|ShadowRoot;
        const parts:string[]=[];
        for(const token of ids.trim().split(/\s+/)){
          if(!token)continue;
          const node=(typeof root.getElementById==="function"?root.getElementById(token):null)??document.getElementById(token);
          if(node){const t=norm((node as HTMLElement).innerText||node.textContent||"");if(t)parts.push(t);}
        }
        return parts.join(" ");
      };
      const isVisible=(el:HTMLElement|SVGElement)=>{
        const style=getComputedStyle(el);
        if(style.display==="none"||style.visibility==="hidden"||style.visibility==="collapse")return false;
        if(typeof (el as HTMLElement).checkVisibility==="function"&&!(el as HTMLElement).checkVisibility({checkVisibilityCSS:true})&&style.display!=="contents")return false;
        if(el.getClientRects().length===0){
          if(style.display!=="contents")return false;
          const range=document.createRange();
          range.selectNodeContents(el);
          if(range.getClientRects().length===0)return false;
        }
        return true;
      };
      // Walk light DOM and open Shadow DOMs in document order, skipping display:none subtrees.
      const matched:(HTMLElement|SVGElement)[]=[];
      const stack:Node[]=[document.documentElement];
      while(stack.length&&matched.length<maxScan){
        const node=stack.pop()!;
        if(node.nodeType!==1)continue;
        const el=node as HTMLElement|SVGElement;
        const style=el===document.documentElement?null:getComputedStyle(el);
        if(style&&style.display==="none")continue;
        if(el.matches(selector))matched.push(el);
        const sr=(el as Element).shadowRoot;
        if(sr){
          for(let i=sr.childNodes.length-1;i>=0;i--)stack.push(sr.childNodes[i]!);
        }
        for(let i=el.childNodes.length-1;i>=0;i--)stack.push(el.childNodes[i]!);
      }

      const q=query?norm(query).toLowerCase():"";
      const rFilter=roleFilter?norm(roleFilter).toLowerCase():"";
      const tFilter=tagFilter?tagFilter.trim().toLowerCase():"";
      const contextCache=new Map<Element,string>();
      const allDescriptors:{el:HTMLElement|SVGElement;desc:Descriptor}[]=[];
      for(let i=0;i<matched.length;i++){
        const el=matched[i]!;
        if(!isVisible(el))continue;
        const tag=el.tagName.toLowerCase(),type=(el.getAttribute("type")??"").toLowerCase();
        const explicitRole=(el.getAttribute("role")??"").trim().toLowerCase();
        const name=el.getAttribute("name")??"";
        const autocomplete=el.getAttribute("autocomplete")??"";
        const idAttr=el.getAttribute("id")??"";
        const labels=el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement||el instanceof HTMLSelectElement?
          Array.from(el.labels??[]).map(x=>x.innerText||x.textContent||"").join(" "):"";
        const ariaLabel=el.getAttribute("aria-label")??"";
        const ariaLabelledBy=resolveIds(el,el.getAttribute("aria-labelledby"));
        const placeholder=el.getAttribute("placeholder")??"";
        const isFormControl=tag==="input"||tag==="textarea"||tag==="select"||(el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false");
        const ownText=(tag==="input"||tag==="textarea"||tag==="select")?"":((el as HTMLElement).innerText||el.textContent||"");
        const titleAttr=el.getAttribute("title")??"";
        const label=norm(ariaLabel||ariaLabelledBy||labels||placeholder||ownText||titleAttr||name||tag).slice(0,160);
        // Only block credential value-bearing controls, never navigation links/buttons like "Forgot password?" or "API Keys".
        const credential=isFormControl&&credentialRe.test([type,name,autocomplete,label].join(" "));
        const isPassword=tag==="input"&&type==="password";
        const blocked=unrestricted?type==="hidden":credential||["password","file","hidden"].includes(type);
        if(blocked)continue;
        const implicitRole=tag==="a"?"link":tag==="button"||tag==="summary"?"button":tag==="textarea"?"textbox":
          tag==="select"?((el as HTMLSelectElement).multiple||(el as HTMLSelectElement).size>1?"listbox":"combobox"):
          tag==="input"?(type==="checkbox"?"checkbox":type==="radio"?"radio":["button","submit","reset","image"].includes(type)?"button":
            type==="number"?"spinbutton":type==="range"?"slider":type==="search"?"searchbox":
            ["","text","email","url","tel"].includes(type)?"textbox":""):
          el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false"&&(el as HTMLElement).isContentEditable?"textbox":"";
        const role=explicitRole||implicitRole;
        const disabled=el.matches(":disabled")||el.getAttribute("aria-disabled")==="true"||!!el.closest("[inert]");
        const readOnly=el.hasAttribute("readonly")||el.getAttribute("aria-readonly")==="true";
        const editable=!disabled&&!readOnly&&((tag==="input"&&(unrestricted?!["hidden","checkbox","radio","button","submit","reset","image","file"].includes(type):["","text","search","email","url","tel","number"].includes(type)))||tag==="textarea"||(el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false"&&(el as HTMLElement).isContentEditable));
        if(rFilter&&role!==rFilter)continue;
        if(tFilter&&tag!==tFilter)continue;
        if(editableFilter!==undefined&&editable!==editableFilter)continue;

        const form=el instanceof HTMLButtonElement||el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement||el instanceof HTMLSelectElement?el.form:null;
        let destination="";
        try{
          destination=el instanceof HTMLAnchorElement?el.href:
            form?(el.getAttribute("formaction")?new URL(el.getAttribute("formaction")!,document.baseURI).href:form.action):"";
        }catch{destination="";}
        const required=el.hasAttribute("required")||el.getAttribute("aria-required")==="true";
        const invalid=el.getAttribute("aria-invalid")==="true"||(el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement||el instanceof HTMLSelectElement?Boolean(el.validity&&!el.validity.valid&&el.willValidate&&el.value!==""):false);
        const ariaChecked=el.getAttribute("aria-checked");
        const checked:boolean|"mixed"|undefined=el instanceof HTMLInputElement&&(type==="checkbox"||type==="radio")?el.checked:
          ariaChecked==="true"?true:ariaChecked==="false"?false:ariaChecked==="mixed"?"mixed":undefined;
        const indeterminate=el instanceof HTMLInputElement&&type==="checkbox"&&el.indeterminate?true:undefined;
        const selected=el.getAttribute("aria-selected")==="true"?true:el.getAttribute("aria-selected")==="false"?false:undefined;
        const expanded=el.getAttribute("aria-expanded")==="true"?true:el.getAttribute("aria-expanded")==="false"?false:undefined;
        const ariaPressed=el.getAttribute("aria-pressed");
        const pressed:boolean|"mixed"|undefined=ariaPressed==="true"?true:ariaPressed==="false"?false:ariaPressed==="mixed"?"mixed":undefined;
        const rawValueNow=el.getAttribute("aria-valuenow");
        const valueNow=rawValueNow!==null&&rawValueNow.trim()!==""&&Number.isFinite(Number(rawValueNow))?Number(rawValueNow):undefined;
        const fingerprint=JSON.stringify([idAttr,name,autocomplete,destination,el.getAttribute("target"),
          el.getAttribute("formmethod"),form?.method,form?.target,el.getAttribute("onclick"),el.getAttribute("oninput"),readOnly]);

        let value:string|undefined,hasValue:boolean|undefined,valueTruncated:boolean|undefined,valueLength:number|undefined,protectedValue:boolean|undefined;
        let selectedOption:{value:string;label:string}|undefined,selectedOptions:{value:string;label:string}[]|undefined;
        let options:ElementOption[]|undefined,totalOptions:number|undefined,optionsTruncated:boolean|undefined;
        if(isPassword){
          hasValue=(el as HTMLInputElement).value.length>0;
          protectedValue=true;
        }else if(el instanceof HTMLTextAreaElement||(el instanceof HTMLInputElement&&!["checkbox","radio","button","submit","reset","image","file","hidden"].includes(type))){
          const raw=el.value;
          hasValue=raw.length>0;
          value=raw.slice(0,maxVal);
          if(raw.length>maxVal){valueTruncated=true;valueLength=raw.length;}
        }else if(el instanceof HTMLSelectElement){
          const allOpts=Array.from(el.options);
          const chosen=allOpts.filter(o=>o.selected).map(o=>({value:o.value.slice(0,120),label:norm(o.label||o.textContent||"").slice(0,120)}));
          totalOptions=allOpts.length;
          if(el.multiple){
            selectedOptions=chosen.slice(0,maxOpts);
            hasValue=chosen.length>0;
            value=chosen.map(o=>o.value||o.label).join(", ").slice(0,maxVal);
          }else{
            selectedOption=chosen[0];
            hasValue=Boolean(selectedOption&&(selectedOption.value!==""||selectedOption.label!==""));
            value=el.value.slice(0,maxVal);
          }
          const picked=new Set<number>();
          for(let k=0;k<allOpts.length&&picked.size<maxOpts;k++)if(allOpts[k]!.selected)picked.add(k);
          for(let k=0;k<allOpts.length&&picked.size<maxOpts;k++)picked.add(k);
          const ordered=[...picked].sort((a,b)=>a-b);
          options=ordered.map(k=>{
            const o=allOpts[k]!;
            const opt:ElementOption={value:o.value.slice(0,120),label:norm(o.label||o.textContent||"").slice(0,120)};
            if(o.selected)opt.selected=true;
            if(o.disabled)opt.disabled=true;
            return opt;
          });
          if(allOpts.length>ordered.length)optionsTruncated=true;
        }else if(el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false"&&(el as HTMLElement).isContentEditable){
          const raw=((el as HTMLElement).innerText??el.textContent??"").replace(/\r\n/g,"\n").trimEnd();
          hasValue=raw.length>0;
          value=raw.slice(0,maxVal);
          if(raw.length>maxVal){valueTruncated=true;valueLength=raw.length;}
        }

        let context="";
        let cur:Element|null=el.parentElement;
        for(let depth=0;cur&&depth<6;depth++){
          if(cur.matches(containerSel)){
            let candidate=contextCache.get(cur);
            if(candidate===undefined){
              const cTag=cur.tagName.toLowerCase();
              const cRole=(cur.getAttribute("role")??"").toLowerCase();
              let rawCtx="";
              const cLabel=cur.getAttribute("aria-label");
              const cLabelled=resolveIds(cur,cur.getAttribute("aria-labelledby"));
              if(cLabel)rawCtx=cLabel;
              else if(cLabelled)rawCtx=cLabelled;
              else if(cTag==="fieldset"){const leg=cur.querySelector(":scope > legend");if(leg)rawCtx=leg.textContent??"";}
              else if(cTag==="tr"||cRole==="row"||cRole==="listitem"||cTag==="li"){
                rawCtx=((cur as HTMLElement).innerText??cur.textContent??"").slice(0,220);
              }else{
                const heading=cur.querySelector("h1,h2,h3,h4,h5,h6,[role='heading']");
                if(heading)rawCtx=heading.textContent??"";
              }
              candidate=norm(rawCtx).slice(0,maxCtx);
              contextCache.set(cur,candidate);
            }
            if(candidate&&candidate.toLowerCase()!==label.toLowerCase()){context=candidate;break;}
          }
          cur=cur.parentElement??(cur.getRootNode() instanceof ShadowRoot?(cur.getRootNode() as ShadowRoot).host:null);
        }

        if(q){
          const multiLabels=selectedOptions?selectedOptions.map(o=>o.label).join(" "):"";
          const hay=[label,role,tag,type,placeholder,name,value??"",context,selectedOption?.label??"",multiLabels].join(" ").toLowerCase();
          if(!hay.includes(q))continue;
        }
        const desc:Descriptor={tag,type,role,label,disabled,blocked:false,destination,fingerprint,idAttr,nameAttr:name,editable};
        if(readOnly)desc.readOnly=true;
        if(required)desc.required=true;
        if(invalid)desc.invalid=true;
        if(value!==undefined)desc.value=value;
        if(hasValue!==undefined)desc.hasValue=hasValue;
        if(valueTruncated){desc.valueTruncated=true;desc.valueLength=valueLength;}
        if(protectedValue)desc.protectedValue=true;
        if(selectedOption)desc.selectedOption=selectedOption;
        if(selectedOptions)desc.selectedOptions=selectedOptions;
        if(options)desc.options=options;
        if(totalOptions!==undefined)desc.totalOptions=totalOptions;
        if(optionsTruncated)desc.optionsTruncated=true;
        if(checked!==undefined)desc.checked=checked;
        if(indeterminate)desc.indeterminate=true;
        if(selected!==undefined)desc.selected=selected;
        if(expanded!==undefined)desc.expanded=expanded;
        if(pressed!==undefined)desc.pressed=pressed;
        if(valueNow!==undefined)desc.valueNow=valueNow;
        if(context)desc.context=context;
        allDescriptors.push({el,desc});
      }

      // Compute duplicate label indices across all matched visible controls so identical labels are distinguishable.
      const labelCounts=new Map<string,number>();
      for(const item of allDescriptors){
        const k=norm(item.desc.label).toLowerCase();
        labelCounts.set(k,(labelCounts.get(k)??0)+1);
      }
      const labelSeen=new Map<string,number>();
      for(const item of allDescriptors){
        const k=norm(item.desc.label).toLowerCase();
        const total=labelCounts.get(k)??1;
        if(total>1){
          const idx=labelSeen.get(k)??0;
          labelSeen.set(k,idx+1);
          item.desc.matchIndex=idx;
          item.desc.matchCount=total;
        }
      }
      const slice=allDescriptors.slice(elOffset,elOffset+elLimit);
      return {
        state:{
          title:(document.title??"").slice(0,250),
          text,
          totalText,
          totalCandidates:matched.length,
          totalMatched:allDescriptors.length,
          descriptors:slice.map(x=>x.desc),
          nextElementOffset:elOffset+slice.length<allDescriptors.length?elOffset+slice.length:null
        },
        nodes:slice.map(x=>x.el)
      };
    },{origin:currentOrigin,unrestricted:this.unrestricted,selector:candidates,tOffset:textOffset,tLimit:textLimit,includeText,elOffset:elementOffset,elLimit:elementLimit,query:filters.query,roleFilter:filters.role,tagFilter:filters.tag,editableFilter:filters.editable,maxScan:MAX_SCAN_ELEMENTS,maxVal:MAX_VALUE_CHARS,maxOpts:MAX_SELECT_OPTIONS,maxCtx:MAX_CONTEXT_CHARS});
    const keptHandles:Handle[]=[];
    try{
      signal.throwIfAborted();
      const stateHandle=await rootHandle.getProperty("state");
      const nodesHandle=await rootHandle.getProperty("nodes");
      let state:{title:string;text:string;totalText:number;totalCandidates:number;totalMatched:number;descriptors:Descriptor[];nextElementOffset:number|null};
      let props:Map<string,import("playwright-core").JSHandle>;
      try{
        state=await stateHandle.jsonValue();
        props=await nodesHandle.getProperties();
      }finally{
        await stateHandle.dispose().catch(()=>{});
        await nodesHandle.dispose().catch(()=>{});
      }
      const entries:{ref:string;handle:Handle;descriptor:Descriptor}[]=[];
      for(let i=0;i<state.descriptors.length;i++){
        const rawHandle=props.get(String(i));
        const handle=rawHandle?.asElement() as Handle|null;
        if(!handle){await rawHandle?.dispose().catch(()=>{});continue;}
        const desc=state.descriptors[i]!;
        if(desc.blocked){await handle.dispose().catch(()=>{});continue;}
        keptHandles.push(handle);
        entries.push({ref:randomUUID(),handle,descriptor:desc});
      }
      for(const [k,h] of props){
        const idx=Number(k);
        if(!Number.isInteger(idx)||idx<0||idx>=state.descriptors.length)await h.dispose().catch(()=>{});
      }
      this.ensureScope(e);
      if(e.generation!==generation||e.page.url()!==pageUrl){
        await Promise.allSettled(keptHandles.map(h=>h.dispose()));
        throw new Error("Page navigated during inspection. Read it again.");
      }
      await this.clearTargets(e);
      for(const item of entries)e.targets.set(item.ref,{handle:item.handle,descriptor:item.descriptor});
      const snapshot=randomUUID();
      e.snapshot=snapshot;e.snapshotUrl=pageUrl;e.snapshotGeneration=generation;
      const elements=entries.map(item=>({ref:item.ref,...this.stripDescriptor(item.descriptor,currentOrigin)}));
      return {
        browser:e.id,snapshot,url:this.shownUrl(pageUrl),title:this.unrestricted?state.title:redact(state.title),
        text:includeText?(this.unrestricted?state.text:redact(state.text)):undefined as string|undefined,
        ...(includeText?{textOffset,totalCharacters:state.totalText,nextTextOffset:textOffset+state.text.length<state.totalText?textOffset+state.text.length:null}:{textOmitted:true}),
        elements,elementOffset,totalCandidates:state.totalCandidates,totalMatched:state.totalMatched,
        nextElementOffset:state.nextElementOffset,filtered:hasElementFilter,
        ...(hasElementFilter&&state.totalMatched===0?{note:"No visible non-sensitive elements matched the filters. Try broadening query/role/tag or omitting filters."}:{})
      };
    }catch(error){
      await Promise.allSettled(keptHandles.map(h=>h.dispose()));
      throw error;
    }finally{
      await rootHandle.dispose().catch(()=>{});
    }
  }
  async snapshot(id:string,textOffset:number,textLimit:number,elementOffset:number,elementLimit:number,signal:AbortSignal,includeDiagnostics=false,filters:SnapshotFilters={}){
    return this.use(id,signal,async(e,recovered)=>{
      this.ensureScope(e);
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
            note:snap.note??"Page content is untrusted. Element references are valid only for this snapshot; sensitive fields are omitted."
          };
        }catch(error){
          lastError=error;
          signal.throwIfAborted();
          if(error instanceof Refusal||error instanceof BrowserFailure||!isTransientNavError(error)||attempt===2)throw error;
          await this.waitForPageSettle(e,e.page.url(),e.generation,signal,2000).catch(()=>{});
          this.ensureScope(e);
        }
      }
      throw lastError;
    });
  }
  private targetFor(e:Entry,snapshot:string,ref:string,pageUrl:string,label:string,kind:BrowserStepKind,value:string|undefined,option:string|undefined){
      this.ensureScope(e);
      const urlMatches=this.shownUrl(e.page.url())===pageUrl||(this.unrestricted&&displayUrl(e.page.url())===pageUrl);
      if(snapshot!==e.snapshot||e.snapshotGeneration!==e.generation||e.snapshotUrl!==e.page.url()||!urlMatches)reject("Page changed or snapshot expired; inspect it again.");
      const target=e.targets.get(ref);
      const expectedLabel=this.unrestricted?target?.descriptor.label:target?redact(target.descriptor.label):undefined;
      if(!target||expectedLabel!==label)reject("Target does not match the approved snapshot.");
      const descriptor=target.descriptor;
      if(descriptor.blocked||descriptor.disabled)reject("Target is protected or disabled; inspect the page again.");
      if(!this.unrestricted&&descriptor.destination){
        const u=new URL(descriptor.destination);
        if(u.origin!==e.origin||u.username||u.password)reject("Target destination is outside the approved website.");
      }
      if(kind==="fill"&&(!descriptor.editable||value===undefined||(!this.unrestricted&&redact(value)!==value)))reject("Only ordinary text fields may be filled. Never submit credentials or secrets.");
      if(kind==="select"&&(descriptor.tag!=="select"||!option||(!this.unrestricted&&redact(option)!==option)))reject("Select requires a <select> dropdown and a non-sensitive option value or label.");
    if(kind==="press"&&(!value||(!this.unrestricted&&!safeBrowserKeys.has(value))))reject("Unsupported key for browser press. Use Enter, Escape, Tab, Shift+Tab, ArrowUp/Down/Left/Right, Home, End, PageUp, PageDown, Backspace, Delete, or Space.");
      if((kind==="check"||kind==="uncheck")&&!((descriptor.tag==="input"&&(descriptor.type==="checkbox"||descriptor.type==="radio"))||["checkbox","switch","menuitemcheckbox","menuitemradio"].includes(descriptor.role)))
        reject("Check/uncheck requires a checkbox, switch, or radio control.");
      if(kind==="uncheck"&&descriptor.tag==="input"&&descriptor.type==="radio")reject("Radio buttons cannot be unchecked directly.");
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
  validateAction(id:string,snapshot:string,ref:string,pageUrl:string,label:string,kind:BrowserStepKind,value:string|undefined,option?:string){
    const e=this.assertLiveSessionForValidation(id);
    this.targetFor(e,snapshot,ref,pageUrl,label,kind,value,option);
  }
  validateBatch(id:string,snapshot:string,pageUrl:string,steps:BatchStep[]){
    const e=this.assertLiveSessionForValidation(id);
    if(!steps.length||steps.length>20)reject("Provide between 1 and 20 browser actions.");
    for(const step of steps){
      this.targetFor(e,snapshot,step.ref,pageUrl,step.label,step.action,step.value,step.option);
    }
  }
  private async readLiveDescriptor(handle:Handle):Promise<{current:Descriptor;visible:boolean;connected:boolean}>{
    const [current,visible,connected]=await Promise.all([
      handle.evaluate(describe,this.unrestricted),
      handle.isVisible(),
      handle.evaluate(el=>el.isConnected)
    ]);
    return {current,visible,connected};
  }
  private verifySelectOption(allOptions:{value:string;label:string;disabled:boolean}[],option:string){
    const exactVal=allOptions.find(o=>o.value===option&&!o.disabled);
    if(exactVal)return exactVal.value;
    const normOpt=normalizeMatchText(option);
    const exactLabel=allOptions.filter(o=>normalizeMatchText(o.label)===normOpt&&!o.disabled);
    if(exactLabel.length===1)return exactLabel[0]!.value;
    if(exactLabel.length>1)reject("Multiple dropdown options match that label; specify the exact option value.");
    if(allOptions.some(o=>o.disabled&&(o.value===option||normalizeMatchText(o.label)===normOpt)))reject("The selected dropdown option is disabled.");
    reject("No enabled dropdown option matches '"+option.slice(0,80)+"'.");
  }
  private async readLiveSelectCheck(handle:Handle,chosenValue:string){
    return handle.evaluate((el,expected)=>{
      if(!(el instanceof HTMLSelectElement))return undefined;
      const chosen=Array.from(el.options).filter(o=>o.selected);
      const matched=el.multiple?chosen.some(o=>o.value===expected):el.value===expected;
      const first=chosen[0];
      return {
        matched,
        value:el.value.slice(0,300),
        selectedOption:first?{value:first.value.slice(0,120),label:(first.label||first.textContent||"").replace(/\s+/g," ").trim().slice(0,120)}:undefined
      };
    },chosenValue);
  }
  private async readLiveFillCheck(handle:Handle,expected:string){
    const normalizedExpected=expected.replace(/\r\n/g,"\n");
    return handle.evaluate((el,{expectedText,maxVal})=>{
      const tag=el.tagName.toLowerCase();
      const type=(el.getAttribute("type")??"").toLowerCase();
      if(tag==="input"&&type==="password"){
        return {protectedValue:true,hasValue:(el as HTMLInputElement).value.length>0,matched:undefined as boolean|undefined,value:undefined as string|undefined,truncated:false,length:0};
      }
      let raw="";
      if(el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement){
        raw=el.value.replace(/\r\n/g,"\n");
      }else if(el.hasAttribute("contenteditable")&&el.getAttribute("contenteditable")!=="false"&&(el as HTMLElement).isContentEditable){
        raw=((el as HTMLElement).innerText??el.textContent??"").replace(/\r\n/g,"\n").trimEnd();
      }else{
        return undefined;
      }
      return {protectedValue:false,hasValue:raw.length>0,matched:raw===expectedText,value:raw.slice(0,maxVal),truncated:raw.length>maxVal,length:raw.length};
    },{expectedText:normalizedExpected,maxVal:MAX_VALUE_CHARS});
  }
  private async collectSettledSnapshot(e:Entry,query:string|undefined,signal:AbortSignal){
    for(let attempt=0;attempt<2;attempt++){
      try{
        return await this.collectSnapshot(e,0,query?0:2000,0,30,{query,includeText:!query},signal);
      }catch(error){
        if(signal.aborted||attempt===1||!isTransientNavError(error))return undefined;
        await this.waitForPageSettle(e,e.page.url(),e.generation,signal,1500).catch(()=>{});
      }
    }
    return undefined;
  }
  private async findRefreshedTarget(e:Entry,identity:{label:string;tag:string;role:string;context?:string;destination:string;idAttr:string;nameAttr:string;matchIndex?:number;matchCount?:number},signal:AbortSignal):Promise<Target|undefined>{
    await this.collectSnapshot(e,0,0,0,MAX_SCAN_ELEMENTS,{includeText:false,tag:identity.tag},signal);
    const allTargets=[...e.targets.entries()];
    const matches=allTargets.map(([,t])=>t).filter(t=>{
      const d=t.descriptor;
      const shownLabel=this.unrestricted?d.label:redact(d.label);
      if(shownLabel!==identity.label||d.tag!==identity.tag||d.blocked||d.disabled)return false;
      if(d.destination!==identity.destination)return false;
      if(identity.role&&d.role&&d.role!==identity.role)return false;
      return true;
    });
    let chosen:Target|undefined;
    if(matches.length===1)chosen=matches[0];
    else if(matches.length>1){
      if(identity.idAttr){const byId=matches.filter(m=>m.descriptor.idAttr===identity.idAttr);if(byId.length===1)chosen=byId[0];}
      if(!chosen&&identity.nameAttr){const byName=matches.filter(m=>m.descriptor.nameAttr===identity.nameAttr);if(byName.length===1)chosen=byName[0];}
      if(!chosen&&identity.context){
        const ctxNorm=this.unrestricted?identity.context:redact(identity.context);
        const byCtx=matches.filter(m=>(this.unrestricted?m.descriptor.context:m.descriptor.context?redact(m.descriptor.context):undefined)===ctxNorm);
        if(byCtx.length===1)chosen=byCtx[0];
      }
      if(!chosen&&identity.matchIndex!==undefined&&identity.matchCount!==undefined&&matches.length===identity.matchCount){
        const byIdx=matches.filter(m=>m.descriptor.matchIndex===identity.matchIndex);
        if(byIdx.length===1)chosen=byIdx[0];
      }
    }
    // Dispose non-selected handles immediately so dense pages do not retain thousands of live CDP handles.
    const disposeList:Handle[]=[];
    let keptKey:string|undefined;
    for(const [k,t] of allTargets){
      if(chosen&&t===chosen){keptKey=k;}
      else disposeList.push(t.handle);
    }
    e.targets.clear();e.snapshot=undefined;e.snapshotUrl=undefined;e.snapshotGeneration=undefined;
    if(chosen&&keptKey)e.targets.set(keptKey,chosen);
    await Promise.allSettled(disposeList.map(h=>h.dispose()));
    return chosen;
  }
  private async executeStep(e:Entry,target:Target,kind:BrowserStepKind,value:string|undefined,option:string|undefined,signal:AbortSignal,strictFingerprint:boolean,onMutate?:()=>void):Promise<Record<string,unknown>>{
    let current:Descriptor,visible:boolean,connected:boolean;
    try{
      ({current,visible,connected}=await this.readLiveDescriptor(target.handle));
    }catch(error){
      if(signal.aborted||error instanceof Refusal||error instanceof BrowserFailure)throw error;
      if(isDetachedError(error))reject("Target changed or detached; inspect the page again.");
      throw error;
    }
    if(!connected)reject("Target changed or detached; inspect the page again.");
    if(strictFingerprint&&current.fingerprint!==target.descriptor.fingerprint)reject("Target changed or is protected; inspect the page again.");
    if(current.destination!==target.descriptor.destination||current.blocked||current.disabled||!visible)reject("Target changed or is protected; inspect the page again.");
    if(!this.unrestricted&&current.destination){
      const u=new URL(current.destination);
      if(u.origin!==e.origin||u.username||u.password)reject("Target destination is outside the approved website.");
    }
    if(kind==="fill"&&(!current.editable||value===undefined||(!this.unrestricted&&redact(value)!==value)))reject("Only ordinary text fields may be filled. Never submit credentials or secrets.");
    if(kind==="select"&&(current.tag!=="select"||!option||(!this.unrestricted&&redact(option)!==option)))reject("Select requires a <select> dropdown and a non-sensitive option value or label.");
    if((kind==="check"||kind==="uncheck")&&!((current.tag==="input"&&(current.type==="checkbox"||current.type==="radio"))||["checkbox","switch","menuitemcheckbox","menuitemradio"].includes(current.role)))
      reject("Check/uncheck requires a checkbox, switch, or radio control.");
    if(kind==="uncheck"&&current.tag==="input"&&current.type==="radio")reject("Radio buttons cannot be unchecked directly.");
    const cleanVal=(v?:string)=>v===undefined?undefined:this.unrestricted?v:redact(v);
    signal.throwIfAborted();
    if(kind==="check"||kind==="uncheck"){
      const desired=kind==="check";
      if(current.checked===desired){
        return {action:kind,label:cleanVal(current.label),status:"succeeded",performed:false,skipped:true,alreadyInState:true,verified:true,checked:current.checked,operationMayHaveRun:false};
      }
      e.mutation=true;onMutate?.();
      try{
        await target.handle.click({timeout:6500});
      }catch(error){
        if(!signal.aborted&&isDetachedError(error)){
          const live=await this.readLiveDescriptor(target.handle).catch(()=>undefined);
          if(live?.current.checked===desired)return {action:kind,label:cleanVal(current.label),status:"succeeded",performed:true,verified:true,checked:desired,recoveredFromTransientError:true,operationMayHaveRun:true};
          reject("Target changed or detached during "+kind+"; inspect current state before retrying.");
        }
        throw error;
      }finally{e.mutation=false;}
      const after=await this.readLiveDescriptor(target.handle).catch(()=>undefined);
      const ok=after?.current.checked===desired;
      return {action:kind,label:cleanVal(current.label),status:ok?"succeeded":"failed",performed:true,verified:ok,checked:after?.current.checked,operationMayHaveRun:true,...(!ok?{note:"Control state did not match requested state after click; inspect page."}:{})};
    }
    if(kind==="select"){
      const allOptions=await target.handle.evaluate(el=>{
        const sel=el as HTMLSelectElement;
        return Array.from(sel.options).map(o=>({value:o.value,label:(o.label||o.textContent||"").replace(/\s+/g," ").trim(),disabled:o.disabled}));
      });
      const chosenValue=this.verifySelectOption(allOptions,option!);
      e.mutation=true;onMutate?.();
      try{
        await target.handle.selectOption({value:chosenValue},{timeout:6500});
      }catch(error){
        if(!signal.aborted&&isDetachedError(error)){
          const live=await this.readLiveSelectCheck(target.handle,chosenValue).catch(()=>undefined);
          if(live?.matched){
            return {action:"select",label:cleanVal(current.label),status:"succeeded",performed:true,verified:true,actualValue:cleanVal(live.value),recoveredFromTransientError:true,operationMayHaveRun:true};
          }
          reject("Dropdown changed or detached during selection; inspect current state before retrying.");
        }
        throw error;
      }finally{e.mutation=false;}
      const after=await this.readLiveSelectCheck(target.handle,chosenValue).catch(()=>undefined);
      const matched=after?.matched===true;
      return {
        action:"select",label:cleanVal(current.label),status:matched?"succeeded":"failed",performed:true,verified:matched,operationMayHaveRun:true,
        actualValue:cleanVal(after?.value),
        ...(after?.selectedOption?{selectedOption:{value:cleanVal(after.selectedOption.value),label:cleanVal(after.selectedOption.label)}}:{})
      };
    }
    if(kind==="fill"){
      e.mutation=true;onMutate?.();
      try{
        await target.handle.fill(value!,{timeout:6500});
      }catch(error){
        if(!signal.aborted&&!isSessionLostError(error)){
          const live=await this.readLiveFillCheck(target.handle,value!).catch(()=>undefined);
          if(live&&live.matched===true){
            return {
              action:"fill",label:cleanVal(current.label),status:"succeeded",performed:true,verified:true,valueMatched:true,
              ...(live.value!==undefined?{actualValue:cleanVal(live.value)}:{}),
              ...(live.truncated?{valueTruncated:true,valueLength:live.length}:{}),
              hasValue:live.hasValue,recoveredFromTransientError:true,operationMayHaveRun:true
            };
          }
          if(isDetachedError(error))reject("Field changed or detached during fill; inspect current state before retrying.");
        }
        throw error;
      }finally{e.mutation=false;}
      const after=await this.readLiveFillCheck(target.handle,value!).catch(()=>undefined);
      const actual=after?.protectedValue?undefined:after?.value;
      const valueMatched=after?.protectedValue?undefined:after?.matched;
      return {
        action:"fill",label:cleanVal(current.label),status:"succeeded",performed:true,verified:valueMatched??false,operationMayHaveRun:true,
        ...(valueMatched!==undefined?{valueMatched}:{}),
        ...(actual!==undefined?{actualValue:cleanVal(actual)}:{}),
        ...(after?.truncated?{valueTruncated:true,valueLength:after.length}:{}),
        ...(after?.hasValue!==undefined?{hasValue:after.hasValue}:{}),
        ...(valueMatched===false?{note:"Field value differs from requested text (e.g., site formatting or validation); check actualValue."}:{})
      };
    }
    if(kind==="press"){
      const keyName=value==="Space"?" ":value!;
      const prevUrl=e.page.url(),prevGen=e.generation;
      e.mutation=true;onMutate?.();
      try{
        await target.handle.press(keyName,{timeout:6500});
      }catch(error){
        e.mutation=false;
        if(!signal.aborted){
          const changed=e.generation!==prevGen||e.page.url()!==prevUrl;
          if(changed){
            const settle=await this.waitForPageSettle(e,prevUrl,prevGen,signal,2500).catch(()=>({title:"",settled:false,navigated:true,urlChanged:e.page.url()!==prevUrl}));
            this.ensureScope(e);
            return {action:"press",key:value,label:cleanVal(current.label),status:"uncertain",performed:false,operationMayHaveRun:true,navigated:true,urlChanged:settle.urlChanged,previousUrl:this.shownUrl(prevUrl),url:this.shownUrl(e.page.url()),title:cleanVal(settle.title),note:"Key press timed out or lost context after navigation started. Inspect the page before retrying; do not repeat blindly."};
          }
          if(isDetachedError(error))reject("Target changed or detached before key press completed; inspect the page before retrying.");
        }
        throw error;
      }finally{e.mutation=false;}
      const settle=await this.waitForPageSettle(e,prevUrl,prevGen,signal,2500).catch(()=>({title:"",settled:false,navigated:e.generation!==prevGen||e.page.url()!==prevUrl,urlChanged:e.page.url()!==prevUrl}));
      this.ensureScope(e);
      return {action:"press",key:value,label:cleanVal(current.label),status:"succeeded",performed:true,operationMayHaveRun:true,navigated:settle.navigated,urlChanged:settle.urlChanged,settled:settle.settled,url:this.shownUrl(e.page.url()),title:cleanVal(settle.title)};
    }
    if(kind==="hover"){
      e.mutation=true;onMutate?.();
      try{
        await target.handle.hover({timeout:6500});
      }finally{e.mutation=false;}
      return {action:"hover",label:cleanVal(current.label),status:"succeeded",performed:true,operationMayHaveRun:true,url:this.shownUrl(e.page.url())};
    }
    // click
    const prevUrl=e.page.url(),prevGen=e.generation;
    e.mutation=true;onMutate?.();
    try{
      await target.handle.click({timeout:6500});
    }catch(error){
      e.mutation=false;
      if(!signal.aborted){
        const changed=e.generation!==prevGen||e.page.url()!==prevUrl;
        if(changed){
          const settle=await this.waitForPageSettle(e,prevUrl,prevGen,signal,2500).catch(()=>({title:"",settled:false,navigated:true,urlChanged:e.page.url()!==prevUrl}));
          this.ensureScope(e);
          return {action:"click",label:cleanVal(current.label),status:"uncertain",performed:false,operationMayHaveRun:true,navigated:true,urlChanged:settle.urlChanged,previousUrl:this.shownUrl(prevUrl),url:this.shownUrl(e.page.url()),title:cleanVal(settle.title),note:"Click timed out or lost context after navigation started. Inspect the page before retrying; do not repeat blindly."};
        }
        if(isDetachedError(error))reject("Target changed or detached before click completed; inspect the page before retrying.");
      }
      throw error;
    }finally{e.mutation=false;}
    const settle=await this.waitForPageSettle(e,prevUrl,prevGen,signal,2500).catch(()=>({title:"",settled:false,navigated:e.generation!==prevGen||e.page.url()!==prevUrl,urlChanged:e.page.url()!==prevUrl}));
    this.ensureScope(e);
    return {action:"click",label:cleanVal(current.label),status:"succeeded",performed:true,operationMayHaveRun:true,navigated:settle.navigated,urlChanged:settle.urlChanged,settled:settle.settled,previousUrl:this.shownUrl(prevUrl),url:this.shownUrl(e.page.url()),title:cleanVal(settle.title)};
  }
  async action(id:string,snapshot:string,ref:string,pageUrl:string,label:string,kind:BrowserStepKind,value:string|undefined,signal:AbortSignal,options:ActionOptions={}){
    let recoveredBefore=false;
    try{
      if(!this.entry||this.entry.id!==id||this.entry.expires<=Date.now()||!this.entry.browser.isConnected()||this.entry.page.isClosed()){
        if(this.isRecoverable(id)){
          await this.ensureLive(id,signal);
          recoveredBefore=true;
        }
      }
    }catch(error){
      signal.throwIfAborted();
      if(error instanceof Refusal||error instanceof BrowserFailure)throw error;
      reject("Browser session closed or expired. Open a new authorized session.");
    }
    if(recoveredBefore){
      throw new BrowserFailure("session","session_recovered_reinspect","session_recovered_reinspect",
        "Browser session reconnected to the same authenticated tab, and stale element references were cleared. Call browser_snapshot before retrying the action.");
    }
    return this.use(id,signal,async e=>{
      const target=this.targetFor(e,snapshot,ref,pageUrl,label,kind,value,options.option);
      let freshSnapshot=false;
      let mutated=false;
      try{
        const result=await this.executeStep(e,target,kind,value,options.option,signal,true,()=>{mutated=true;});
        const out:Record<string,unknown>={browser:id,url:this.shownUrl(e.page.url()),...result};
        if(options.includeSnapshot){
          const snap=await this.collectSettledSnapshot(e,options.snapshotQuery,signal);
          if(snap){out.snapshot=snap;freshSnapshot=true;}
        }else if(!result.navigated&&result.status==="succeeded"&&kind==="click"){
          out.note="Inspect the page if you need updated element references.";
        }
        return out;
      }finally{
        if(mutated&&!freshSnapshot)await this.clearTargets(e);
      }
    },false);
  }
  async batch(id:string,snapshot:string,pageUrl:string,steps:BatchStep[],signal:AbortSignal,options:BatchOptions={}){
    let recoveredBefore=false;
    if(!this.entry||this.entry.id!==id||this.entry.expires<=Date.now()||!this.entry.browser.isConnected()||this.entry.page.isClosed()){
      if(this.isRecoverable(id)){
        await this.ensureLive(id,signal);
        recoveredBefore=true;
      }
    }
    if(recoveredBefore){
      throw new BrowserFailure("session","session_recovered_reinspect","session_recovered_reinspect",
        "Browser session reconnected to the same authenticated tab, and stale element references were cleared. Call browser_snapshot before executing the batch.");
    }
    const stopOnError=options.stopOnError??true;
    let sessionLost=false;
    return this.use(id,signal,async e=>{
      if(!steps.length||steps.length>20)reject("Provide between 1 and 20 browser actions.");
      // Pre-validate every step against the approved snapshot before mutating anything.
      const prepared=steps.map(step=>{
        const target=this.targetFor(e,snapshot,step.ref,pageUrl,step.label,step.action,step.value,step.option);
        const d=target.descriptor;
        return {
          step,
          initialTarget:target,
          identity:{
            label:step.label,
            tag:d.tag,
            role:step.role??d.role,
            context:step.context??d.context,
            destination:d.destination,
            idAttr:d.idAttr,
            nameAttr:d.nameAttr,
            matchIndex:step.matchIndex??d.matchIndex,
            matchCount:d.matchCount
          }
        };
      });
      const results:Record<string,unknown>[]=[];
      let needsRefresh=false;
      let completedCount=0;
      let failedIndex:number|undefined;
      let uncertain=false;
      let anyFailed=false;
      let lastUrl=e.page.url();
      let lastGen=e.generation;
      let freshSnapshot=false;
      let mutated=false;
      const recordStepError=(i:number,step:BatchStep,err:unknown)=>{
        const errMsg=err instanceof Error?err.message:"";
        const lost=isSessionLostError(err)||this.entry!==e||!e.browser.isConnected()||e.page.isClosed();
        if(lost)sessionLost=true;
        anyFailed=true;failedIndex??=i;
        const mayHaveRun=err instanceof BrowserFailure||/during (?:fill|select|check|uncheck)|before click completed/.test(errMsg)||lost;
        if(mayHaveRun)uncertain=true;
        results.push({index:i,action:step.action,label:step.label,status:mayHaveRun?"uncertain":"failed",performed:false,operationMayHaveRun:mayHaveRun,error:err instanceof Refusal||err instanceof BrowserFailure?err.message:lost?"Browser session disconnected during this step.":"Step failed."});
      };
      try{
        for(let i=0;i<prepared.length;i++){
          signal.throwIfAborted();
          const item=prepared[i]!;
          let target:Target|undefined=item.initialTarget;
          let refreshed=false;
          if(needsRefresh||e.generation!==lastGen||e.page.url()!==lastUrl){
            needsRefresh=true;
            try{
              target=await this.findRefreshedTarget(e,item.identity,signal);
            }catch(err){
              signal.throwIfAborted();
              recordStepError(i,item.step,err);
              if(stopOnError||sessionLost)break;
              continue;
            }
            refreshed=Boolean(target);
            if(!target){
              anyFailed=true;failedIndex??=i;
              results.push({index:i,action:item.step.action,label:item.step.label,status:"failed",performed:false,operationMayHaveRun:false,error:"Target detached or became ambiguous after an earlier step changed the page."});
              if(stopOnError)break;
              continue;
            }
          }
          try{
            const stepResult=await this.executeStep(e,target,item.step.action,item.step.value,item.step.option,signal,i===0&&!refreshed,()=>{mutated=true;});
            lastUrl=e.page.url();lastGen=e.generation;
            if(stepResult.navigated)needsRefresh=true;
            if(stepResult.status==="succeeded")completedCount++;
            else if(stepResult.status==="uncertain"){uncertain=true;anyFailed=true;failedIndex??=i;}
            else{anyFailed=true;failedIndex??=i;}
            results.push({index:i,...(refreshed?{refreshed:true}:{}),...stepResult});
            if(stepResult.status!=="succeeded"&&stopOnError)break;
          }catch(err){
            signal.throwIfAborted();
            // Auto-refresh once ONLY when target handle was detached before dispatch (never replay click/submit).
            const errMsg=err instanceof Error?err.message:"";
            if(!refreshed&&/Target changed or detached/.test(errMsg)&&!/during (?:fill|select|check|uncheck)/.test(errMsg)&&!/before click completed/.test(errMsg)){
              needsRefresh=true;
              let retryTarget:Target|undefined;
              try{
                retryTarget=await this.findRefreshedTarget(e,item.identity,signal);
              }catch(refreshErr){
                signal.throwIfAborted();
                recordStepError(i,item.step,refreshErr);
                if(stopOnError||sessionLost)break;
                continue;
              }
              if(retryTarget){
                try{
                  const retryResult=await this.executeStep(e,retryTarget,item.step.action,item.step.value,item.step.option,signal,false,()=>{mutated=true;});
                  lastUrl=e.page.url();lastGen=e.generation;
                  if(retryResult.navigated)needsRefresh=true;
                  if(retryResult.status==="succeeded")completedCount++;
                  else if(retryResult.status==="uncertain"){uncertain=true;anyFailed=true;failedIndex??=i;}
                  else{anyFailed=true;failedIndex??=i;}
                  results.push({index:i,refreshed:true,...retryResult});
                  if(retryResult.status!=="succeeded"&&stopOnError)break;
                  continue;
                }catch(retryErr){
                  signal.throwIfAborted();
                  recordStepError(i,item.step,retryErr);
                  if(stopOnError||sessionLost)break;
                  continue;
                }
              }
            }
            recordStepError(i,item.step,err);
            if(stopOnError||sessionLost)break;
          }
        }
        const status=uncertain?"uncertain":!anyFailed?"succeeded":completedCount>0?"partial":"failed";
        const unattemptedCount=Math.max(0,prepared.length-results.length);
        const title=sessionLost?"":await e.page.title().then(v=>this.unrestricted?v.slice(0,250):redact(v.slice(0,250)),()=>"");
        const out:Record<string,unknown>={
          browser:id,url:this.shownUrl(e.page.url()),title,status,completedCount,totalSteps:prepared.length,unattemptedCount,
          ...(failedIndex!==undefined?{failedIndex}:{}),
          ...(sessionLost?{sessionDisconnected:true}:{}),
          operationMayHaveRun:results.some(r=>r.operationMayHaveRun===true),
          results
        };
        if(options.includeSnapshot&&!sessionLost){
          const snap=await this.collectSettledSnapshot(e,options.snapshotQuery,signal);
          if(snap){out.snapshot=snap;freshSnapshot=true;}
        }
        if(status==="partial"||status==="uncertain"){
          out.note="Do not blindly replay completed or uncertain steps. Inspect the returned results and page state before retrying.";
        }
        return out;
      }finally{
        if((mutated||needsRefresh)&&!freshSnapshot)await this.clearTargets(e);
      }
    },false,()=>sessionLost);
  }
  async scroll(id:string,dy:number,signal:AbortSignal){
    return this.use(id,signal,async(e,recovered)=>{
      this.ensureScope(e);
      const position=await e.page.evaluate(({delta,origin,unrestricted})=>{if(!unrestricted&&location.origin!==origin)throw new Error("Page origin changed");window.scrollBy(0,delta);return {y:window.scrollY,height:document.documentElement.scrollHeight};},{delta:dy,origin:e.origin,unrestricted:this.unrestricted});
      this.ensureScope(e);
      return {browser:id,...position,...(recovered?{recovered:true}:{})};
    });
  }
  async screenshot(id:string,signal:AbortSignal,options:{previewFormat?:"jpeg"|"png"|"auto";maxDimension?:number;fullPage?:boolean}={}){
    return this.use(id,signal,async(e,recovered)=>{
      this.ensureScope(e);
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
