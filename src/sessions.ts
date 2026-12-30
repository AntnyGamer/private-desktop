import { spawn, execFile, type ChildProcessWithoutNullStreams } from "node:child_process";
import { randomUUID } from "node:crypto";
import { EventEmitter, once } from "node:events";
import { promisify,stripVTControlCharacters } from "node:util";
import { helper, env, getTerminalEnv, root, DirectoryUnavailable, policy, reject, redact, file, base, isUnrestricted, setChildRef } from "./local.ts";
import { hardenedReadOnlyEnv, resolveOpenSsh, resolvePowerShell } from "./env.ts";
import {join} from "node:path";
import { getProcessWaitLimit } from "./vendor/desktop-commander/wait.ts";
import { sensitivePromptRe } from "./redact.ts";

type Mode="powershell"|"cmd"|"ssh";
type StreamTail={text:string;turn:number};
type Session={
  id:string; mode:Mode; child:ChildProcessWithoutNullStreams; created:number;
  text:string; dropped:number; done:boolean; status:number|null; finished?:number; firstOutput?:number; lastOutput?:number; shareOutput?:boolean; shareFrom:number; native:boolean; inputRevision:number; inputBusy?:boolean; launchFailed?:boolean; emptyReads:number; stopReason?:"requested"|"session_limit"|"cancelled"; limitTimer?:ReturnType<typeof setTimeout>; pruneTimer?:ReturnType<typeof setTimeout>; changed:EventEmitter;
  streams:{stdout:StreamTail;stderr:StreamTail}; lastInput?:string;
};
type StandbyPowerShell={
  child:ChildProcessWithoutNullStreams; cwd:string; hardened:boolean;
  started:boolean; dead:boolean; idleTimer?:ReturnType<typeof setTimeout>;
  ready:ReturnType<typeof Promise.withResolvers<void>>;
  onStderr:(chunk:string)=>void; onClose:(code:number|null)=>void; onError:()=>void;
  earlyStderr:string;
};
const standbyIdleMs=60_000;
const standbyBootstrap="$__pd = [Console]::In.ReadLine(); if ($null -eq $__pd) { exit 0 }; $__cmd = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($__pd)); $__sb = [scriptblock]::Create($__cmd + [char]10 + 'if (-not $?) { exit 1 }'); Remove-Variable __pd,__cmd; & $__sb";
function matchesStandby(s:StandbyPowerShell,cwd:string,hardened:boolean){
  return s.hardened===hardened&&s.cwd.toLowerCase()===cwd.toLowerCase();
}
function handleHandshakeStderr(chunk:string,onInvalid:()=>void,onStarted:()=>void,onText:(rest:string)=>void){
  if(chunk.charCodeAt(0)!==1){onInvalid();return;}
  onStarted();
  if(chunk.length>1)onText(chunk.slice(1));
}
export const defaultTerminalChars=24000;
const capacity=policy.outputKiB*1024;
const trimSlack=Math.min(1024*1024,Math.max(32768,Math.floor(capacity/4)));
const completedRetentionMs=30*60000;
const completedRetentionCount=Math.max(50,policy.maxSessions);
const completedRetentionBytes=Math.min(32*1024*1024,Math.max(capacity*4,8*1024*1024));
type WaitFor="output"|"exit"|"prompt"|"idle";
export type OutputOptions={plain?:boolean;idleMs?:number;maxChars?:number;filter?:string;invert?:boolean;clean?:boolean};
const OSC_RE=/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const CSI_CURSOR_POS_RE=/\x1b\[\d*(?:;1)?[Hf]/g;
const CSI_RE=/\x1b\[[0-?]*[ -/]*[@-~]/g;
function stripAnsi(text:string,cursorToNewline=false){
  let out=text.replace(OSC_RE,"");
  if(cursorToNewline)out=out.replace(CSI_CURSOR_POS_RE,"\n");
  return out.replace(CSI_RE,"");
}
export function detectPrompt(text:string){
  // Inspect the tail only. Ignore terminal color, title and other control sequences.
  const rawLast=stripAnsi(text.slice(-2048),true).split(/[\r\n]/).at(-1)??"";
  const last=rawLast.trim();
  if(!last||last.length>512)return undefined;
  if(sensitivePromptRe.test(last))return "sensitive_input";
  if(/^(?:\([^)]{1,64}\)\s*)?(?:PS [^<>]{1,400}>|[A-Za-z]:\\[^<>]{0,400}>)$/i.test(last))return "shell";
  if(/^(?:>>>|>>|\.\.\.|In \[\d+\]:|\.\.\.+:|R>|irb(?:\([^)]*\))?:\d+:\d+>|js>|julia>|scala>|ghci>|lua>)$/.test(last))return "repl";
  // Match bare "> " only when followed by prompt whitespace (avoids markdown/HTML ">").
  if(/^>\s+$/.test(rawLast))return "repl";
  if(/^(?:sqlite>|mysql>|MariaDB \[[^\]]+\]>|(?:postgres|psql|template\d*|[a-z][a-z0-9_]*db)[a-z0-9_.-]*(?:=>|=#|->|-#))$/i.test(last))return "database";
  if(/^(?:[$#]|\[[^\]]{1,160}\]\s*[$#]|[^\s@]+@[^\s:]+(?::|\s+)[^\r\n]{1,300}[$#])$/.test(last))return "shell";
  if(/(?:\[(?:y\/n|yes\/no)\]|\((?:y\/n|yes\/no)\)|\[y\] yes.*\[n\] no.*|\(default is "[yn]"\))\s*[:?]?$/i.test(last))return "confirmation";
  return undefined;
}
export function cleanTerminalOutput(output:string,inputSent?:string,readAtPrompt=true):string{
  if(!output)return output;
  const stripped=stripAnsi(output);
  const lines=stripped.replace(/\r\n/g,"\n").split("\n");
  if(inputSent){
    const sentLines=(inputSent.endsWith("\n")?inputSent.slice(0,-1):inputSent).split("\n").map(l=>l.trim()).filter(Boolean);
    if(sentLines.length>0&&lines[0]?.trim()===sentLines[0]){
      lines.shift();
    }
  }
  const promptOnly=/^(?:>>>|\.\.\.|>>|>|\|)\s*$/;
  if(readAtPrompt&&lines.length>0){
    const tail=lines[lines.length-1]??"";
    const kind=detectPrompt(tail);
    if(promptOnly.test(tail)||kind==="shell"||kind==="repl"||kind==="database"){
      lines.pop();
    }
  }
  return lines.join("\n").trimEnd();
}
const execFileAsync=promisify(execFile);
const blockedTermsLower=policy.blockedTerms.map(t=>t.toLowerCase());
const promptQuietMs=200;
function permitted(text:string) {
  if (/[\0]/.test(text)) reject("Blocked by local command or credential policy.");
  if (isUnrestricted()) return;
  const lower=blockedTermsLower.length?text.toLowerCase():"";
  if (blockedTermsLower.some(t=>lower.includes(t))
      || /(?:\.ssh[\\/](?:id_|oracle_a1)|\.aws[\\/]credentials|-----BEGIN .*PRIVATE KEY|sk-(?:proj|admin)-|CONTROL_PLANE_API_KEY|PRIVATE_PC_TOKEN)/i.test(text)) {
    reject("Blocked by local command or credential policy.");
  }
}

// Never retry an ambiguous write. If delivery stalls or is cancelled, stop
// the owned process tree rather than leave queued input to execute later.
async function writeInput(s:Session,text:string,signal:AbortSignal){
  signal.throwIfAborted();
  const deadline=AbortSignal.timeout(10000);
  const pending=AbortSignal.any([signal,deadline]);
  await new Promise<void>((resolve,fail)=>{
    let finished=false;
    const complete=(error?:unknown)=>{
      if(finished)return;
      finished=true;pending.removeEventListener("abort",cancel);
      if(error)fail(error);else resolve();
    };
    const stopUnconfirmed=()=>{
      s.shareOutput=false;
      if(!s.done){s.stopReason="cancelled";try{s.child.kill();}catch{/* Delivery is uncertain; refuse further input. */}}
    };
    const cancel=()=>{
      stopUnconfirmed();
      complete(signal.aborted?signal.reason:new Error("Terminal input delivery timed out; termination of the owned session was requested because delivery could not be confirmed."));
    };
    const failed=()=>{
      if(finished)return;
      stopUnconfirmed();
      complete(new Error("Terminal input delivery failed; further input is refused because delivery could not be confirmed."));
    };
    pending.addEventListener("abort",cancel,{once:true});
    if(pending.aborted){cancel();return;}
    try{s.child.stdin.write(text,error=>error?failed():complete());}
    catch{failed();}
  });
}
export class Sessions {
  entries = new Map<string,Session>();
  closing=false;
  private standby?:StandbyPowerShell;
  private deliveryTurn=0;
  private deliveryTurnOpen=false;
  private detachStandby(s:StandbyPowerShell){
    if(this.standby===s)this.standby=undefined;
    if(s.idleTimer){clearTimeout(s.idleTimer);s.idleTimer=undefined;}
    s.child.stderr.off("data",s.onStderr);
    s.child.off("close",s.onClose);
    s.child.off("error",s.onError);
  }
  private clearStandby(){
    const s=this.standby;
    if(!s)return;
    s.dead=true;
    this.detachStandby(s);
    try{s.child.kill();}catch{}
  }
  async releaseStandby(){
    const s=this.standby;
    if(!s)return;
    const alive=s.child.exitCode===null&&s.child.signalCode===null;
    if(alive)setChildRef(s.child,true);
    const ac=alive?new AbortController():undefined;
    const timer=ac?setTimeout(()=>ac.abort(),1500):undefined;
    const exited=ac?once(s.child,"close",{signal:ac.signal}).catch(()=>{}):undefined;
    this.clearStandby();
    try{await exited;}finally{if(timer)clearTimeout(timer);}
  }
  private warmStandby(cwd:string,hardened:boolean){
    if(this.closing)return;
    const existing=this.standby;
    if(existing&&!existing.dead&&matchesStandby(existing,cwd,hardened))return;
    this.clearStandby();
    try{
      const bin=resolvePowerShell(env);
      const args='-NoLogo -NoProfile -NonInteractive -Command "'+standbyBootstrap+'"';
      const sessionEnv=hardened?hardenedReadOnlyEnv(getTerminalEnv()):getTerminalEnv();
      const child=spawn(helper,["guarded-session",bin,args,cwd],{cwd:base,env:sessionEnv,windowsHide:true});
      const ready=Promise.withResolvers<void>();
      let standby!:StandbyPowerShell;
      const failIdle=(err:unknown)=>{
        standby.dead=true;
        this.detachStandby(standby);
        if(!standby.started)standby.ready.reject(err);
      };
      const onStderr=(chunk:string)=>{
        if(!standby.started){
          handleHandshakeStderr(chunk,()=>{standby.dead=true;try{child.kill();}catch{};},()=>{standby.started=true;standby.ready.resolve();},rest=>{standby.earlyStderr+=rest;});
          return;
        }
        if(chunk)standby.earlyStderr+=chunk;
      };
      const onError=()=>failIdle(new Error("Terminal process failed to start."));
      const onClose=(code:number|null)=>failIdle(code===2?new DirectoryUnavailable():new Error("Terminal process failed to start."));
      standby={child,cwd,hardened,started:false,dead:false,ready,onStderr,onClose,onError,earlyStderr:""};
      // Prevent unhandled rejection if a standby dies while idle before being claimed.
      standby.ready.promise.catch(()=>{});
      child.stdout.setEncoding("utf8");
      child.stderr.setEncoding("utf8").on("data",onStderr);
      child.stdin.on("error",()=>{});
      child.once("error",onError);
      child.once("close",onClose);
      const timer=setTimeout(()=>{if(this.standby===standby)this.clearStandby();},standbyIdleMs);
      timer.unref();
      standby.idleTimer=timer;
      setChildRef(child,false);
      this.standby=standby;
    }catch{}
  }
  private claimStandby(directory:string,hardened:boolean){
    const s=this.standby;
    if(!s)return undefined;
    if(s.dead||s.child.exitCode!==null||s.child.signalCode!==null||!s.child.stdin.writable||!matchesStandby(s,directory,hardened)){
      // Release a stale or mismatched standby immediately so it stops holding the prior cwd.
      this.clearStandby();
      return undefined;
    }
    this.detachStandby(s);
    setChildRef(s.child,true);
    return s;
  }
  private currentTurn(){
    if(!this.deliveryTurnOpen){
      this.deliveryTurnOpen=true;
      this.deliveryTurn++;
      setImmediate(()=>{this.deliveryTurnOpen=false;});
    }
    return this.deliveryTurn;
  }
  list() {
    return Array.from(this.entries.values(),s=>({session:s.id,mode:s.mode,terminal:s.native?"native":"pipe",done:s.done,
      created:new Date(s.created).toISOString(),exit:s.status,next:s.dropped+s.text.length,availableFrom:s.dropped,elapsedMs:(s.finished??Date.now())-s.created,
      inputOpen:!s.done&&!s.stopReason&&s.child.stdin.writable,stopReason:s.stopReason,
      idleMs:s.lastOutput===undefined?null:(s.finished??Date.now())-s.lastOutput}));
  }
  get(id:string) {
    return this.entries.get(id) ?? reject("Unknown or expired session.");
  }
  canShare(id:string,from?:number){
    const s=this.entries.get(id);
    return !!s?.shareOutput&&(from===undefined||from>=s.shareFrom);
  }
  isLocal(id:string){const s=this.entries.get(id);return !!s&&s.mode!=="ssh";}
  isInteractive(id:string){const s=this.entries.get(id);return !!s&&(s.native||s.mode==="ssh");}
  async resize(id:string,cols:number,rows:number,signal:AbortSignal){
    const s=this.get(id);
    if(s.done||s.stopReason||!s.native)reject("Resize requires an active native terminal.");
    if(s.inputBusy)reject("Another input operation is pending for this session.");
    signal.throwIfAborted();
    s.inputBusy=true;
    try{await writeInput(s,JSON.stringify({type:"resize",cols,rows})+"\n",signal);}
    finally{s.inputBusy=false;}
    return {session:id,cols,rows,requested:true};
  }
  validateStart(mode:Mode,command:string|undefined,host:string|undefined,cwd?:string,terminal:"pipe"|"native"="pipe") {
    if (!isUnrestricted() && !policy.shells.includes(mode)) reject("Shell disabled by settings.");
    permitted(command ?? "");
    const native=terminal==="native";
    if(native&&mode==="ssh")reject("Native terminals currently support local PowerShell and CMD only.");
    let bin:string, args:string;
    if (mode==="ssh") {
      if (!host || !/^[a-zA-Z0-9][a-zA-Z0-9._@-]*$/.test(host) ||
          (!isUnrestricted() && policy.sshHosts.length && !policy.sshHosts.includes(host))) reject("Use an allowed OpenSSH host alias or user@host.");
      if (command) reject("Use send_input after starting SSH.");
      bin=resolveOpenSsh(env);
      args="-T -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o ForwardAgent=no -o ClearAllForwardings=yes -o ConnectTimeout=12 "+host;
    } else if (mode==="powershell") {
      bin=resolvePowerShell(env);
      args="-NoLogo -NoProfile -NonInteractive " + (command
        ? "-EncodedCommand "+Buffer.from(command,"utf16le").toString("base64")
        : "-Command -");
    } else {
      bin=env.ComSpec!;
      args="/D /Q" + (command ? ' /S /C "' +command+ '"' : "");
    }
    if (args.length>30000) reject("Command too long. Use a reviewed script file.");
    const directory=cwd===undefined?root:file(cwd,true);
    let activeCount=0;
    for(const existing of this.entries.values())if(!existing.done)activeCount++;
    if(this.closing||activeCount>=policy.maxSessions)reject("Session capacity reached.");
    return {native,bin,args,directory};
  }
  async start(mode:Mode, command:string|undefined, host:string|undefined, wait:number,signal:AbortSignal,waitFor:WaitFor="output",shareOutput=false,cwd?:string,terminal:"pipe"|"native"="pipe",cols=120,rows=30,options:OutputOptions={},readOnlyHardening=false) {
    const began=Date.now();
    signal.throwIfAborted();
    const {native,bin,args,directory}=this.validateStart(mode,command,host,cwd,terminal);
    const program=native?process.execPath:bin;
    const parameters=native?'"'+join(base,"src","pty-worker.ts")+'"':args;
    const useStandby=!native&&mode==="powershell"&&command!==undefined&&command.length>0;
    const claimed=useStandby?this.claimStandby(directory,readOnlyHardening):undefined;
    // No await between the capacity check and reserving this session.
    const child=claimed?claimed.child:spawn(helper,["guarded-session",program,parameters,directory],{
      cwd:base,env:mode==="ssh"?env:readOnlyHardening?hardenedReadOnlyEnv(getTerminalEnv()):getTerminalEnv(),windowsHide:true
    });
    const ready=claimed?claimed.ready:Promise.withResolvers<void>();
    let started=claimed?.started??false;
    const changed=new EventEmitter();
    changed.setMaxListeners(0);
    const record:Session={id:randomUUID(),mode,child,created:began,text:"",dropped:0,
      done:false,status:null,native,inputRevision:0,shareFrom:0,shareOutput:isUnrestricted()?shareOutput:shareOutput&&mode!=="ssh",emptyReads:0,changed,
      streams:{stdout:{text:"",turn:0},stderr:{text:"",turn:0}}};
    this.entries.set(record.id,record);
    const append=(data:string,stream:"stdout"|"stderr"="stdout")=>{
      record.firstOutput??=Date.now();record.lastOutput=Date.now();
      record.text+=data;
      const tail=record.streams[stream];
      tail.text=(data.length>=4096?data:tail.text+data).slice(-4096);
      tail.turn=this.currentTurn();
      const over=record.text.length-capacity;
      if(over>trimSlack){
        const boundary=record.text.charCodeAt(over);
        const cut=over+(boundary>=0xDC00&&boundary<=0xDFFF?1:0);
        record.text=record.text.slice(cut);record.dropped+=cut;
      }
      record.changed.emit("output");
    };
    if(claimed?.earlyStderr)append(claimed.earlyStderr,"stderr");
    child.stdout.setEncoding("utf8").on("data",(chunk:string)=>append(chunk,"stdout"));
    child.stderr.setEncoding("utf8").on("data",(chunk:string)=>{
      if(!started){
        handleHandshakeStderr(chunk,()=>{child.kill();},()=>{started=true;ready.resolve();},rest=>append(rest,"stderr"));
        return;
      }
      if(chunk)append(chunk,"stderr");
    });
    if(!claimed)child.stdin.on("error",()=>{});
    if(native)child.stdin.write(JSON.stringify({shell:mode,command,cols,rows,bin})+"\n");
    else if(claimed){
      child.stdin.write(Buffer.from(command!,"utf16le").toString("base64")+"\n");
    }
    child.on("error",()=>{record.launchFailed=true;append("[Launch failed]");});
    const timer=setTimeout(()=>{record.stopReason="session_limit";child.kill();},(policy.processMinutes??policy.sessionMinutes)*60000);
    timer.unref();
    record.limitTimer=timer;
    let launchTimedOut=false;
    child.once("close",code=>{
      clearTimeout(timer);
      record.limitTimer=undefined;
      if(!started){
        this.entries.delete(record.id);
        ready.reject(code===2?new DirectoryUnavailable():launchTimedOut?new Error("Terminal launch timed out before becoming ready."):new Error("Terminal process failed to start."));
        return;
      }
      record.done=true;record.status=code;record.finished=Date.now();record.changed.emit("output");record.changed.emit("exit");
      record.pruneTimer=setTimeout(()=>{record.pruneTimer=undefined;this.entries.delete(record.id);},completedRetentionMs);
      record.pruneTimer.unref();
      const finished=Array.from(this.entries.values()).filter(x=>x.done).sort((a,b)=>(a.finished??0)-(b.finished??0));
      let finishedBytes=finished.reduce((sum,x)=>sum+x.text.length,0);
      while(finished.length>completedRetentionCount || (finished.length>1 && finishedBytes>completedRetentionBytes)){
        const oldest=finished.shift()!;
        finishedBytes-=oldest.text.length;
        if(oldest.pruneTimer){clearTimeout(oldest.pruneTimer);oldest.pruneTimer=undefined;}
        this.entries.delete(oldest.id);
      }
    });
    const s=record;
    const cancelLaunch=()=>{child.kill();};
    const watchdog=setTimeout(()=>{launchTimedOut=true;cancelLaunch();},10000);
    signal.addEventListener("abort",cancelLaunch,{once:true});
    try{
      await ready.promise;
    }finally{
      clearTimeout(watchdog);
      signal.removeEventListener("abort",cancelLaunch);
    }
    // Pre-warm a single fresh standby for the next local PowerShell command so
    // sequential calls skip pwsh.exe cold boot (~400ms) with full process isolation.
    if(useStandby&&!this.closing&&!signal.aborted)this.warmStandby(directory,readOnlyHardening);
    try { return await this.output(s.id,0,wait,signal,waitFor,options.maxChars,undefined,false,options); }
    catch(e) { if(!s.done){s.stopReason="cancelled";s.child.kill();} throw e; }
  }
  async output(id:string,cursor:number,wait:number,signal:AbortSignal,waitFor:WaitFor="output",maxChars=defaultTerminalChars,tailChars?:number,requireFreshPrompt=false,options:OutputOptions={}) {
    const s=this.get(id);
    const {waitMs}=getProcessWaitLimit(wait,60000);
    const began=performance.now();
    const quietMs=options.idleMs??350;
    if(tailChars===undefined && cursor>s.dropped+s.text.length)reject("Output cursor is beyond available data. Use the latest next cursor from this session.");
    // The input cursor is fixed even if the response later uses tail pagination.
    // Require new prompt text, not merely new ANSI bytes after the previous prompt.
    // Inspect both merged tail and same-turn per-stream tails so a stderr warning
    // arriving in the same event-loop turn never masks a stdout prompt.
    const requestedCursor=cursor;
    const candidate=()=>{
      if(s.done||s.stopReason)return undefined;
      if(requireFreshPrompt||waitFor==="prompt"){
        const freshStart=Math.max(0,requestedCursor-s.dropped);
        if(freshStart>=s.text.length)return undefined;
        const freshSlice=s.text.slice(Math.max(freshStart,s.text.length-2048));
        const direct=detectPrompt(freshSlice);
        if(direct)return direct;
        if(freshSlice.trim().length===0)return undefined;
        const maxTurn=Math.max(s.streams.stdout.turn,s.streams.stderr.turn);
        for(const st of [s.streams.stdout,s.streams.stderr]){
          if(st.turn===maxTurn&&st.text){
            const k=detectPrompt(st.text);
            const tail=st.text.slice(-Math.min(st.text.length,32)).trim();
            if(k&&tail&&freshSlice.includes(tail))return k;
          }
        }
        return undefined;
      }
      const direct=detectPrompt(s.text);
      if(direct)return direct;
      const maxTurn=Math.max(s.streams.stdout.turn,s.streams.stderr.turn);
      for(const st of [s.streams.stdout,s.streams.stderr]){
        if(st.turn===maxTurn&&st.text){
          const k=detectPrompt(st.text);
          if(k)return k;
        }
      }
      return undefined;
    };
    const fresh=()=>requestedCursor<s.dropped+s.text.length;
    const idle=()=>fresh()&&s.lastOutput!==undefined&&Date.now()-s.lastOutput>=quietMs;
    const isReadyPrompt=(cand:string|undefined)=>!!cand&&s.lastOutput!==undefined&&Date.now()-s.lastOutput>=promptQuietMs;
    let currentCandidate=candidate();
    while(!s.done&&!(waitFor==="prompt"?isReadyPrompt(currentCandidate):waitFor==="idle"?idle():waitFor==="output"&&fresh())&&!signal.aborted){
      const left=waitMs-(performance.now()-began);
      if(left<=0)break;
      const settle=waitFor==="prompt"&&currentCandidate?promptQuietMs:waitFor==="idle"&&fresh()?quietMs:undefined;
      const delay=settle!==undefined&&s.lastOutput!==undefined?Math.min(left,settle-(Date.now()-s.lastOutput)):left;
      const wake=AbortSignal.any([signal,AbortSignal.timeout(Math.max(1,Math.ceil(delay)))]);
      // A large build may produce thousands of chunks before it exits.
      await once(s.changed,waitFor==="exit"?"exit":"output",{signal:wake}).catch(()=>{});
      currentCandidate=candidate();
    }
    signal.throwIfAborted();
    if(tailChars!==undefined)cursor=s.dropped+Math.max(0,s.text.length-Math.min(tailChars,maxChars));
    let from=Math.min(s.text.length,Math.max(0,cursor-s.dropped));
    if(tailChars!==undefined && from>0 && s.text.charCodeAt(from)>=0xDC00 && s.text.charCodeAt(from)<=0xDFFF)from += s.text.length-from < maxChars ? -1 : 1;
    if(from>0 && from<s.text.length && s.text.charCodeAt(from)>=0xDC00 && s.text.charCodeAt(from)<=0xDFFF)
      reject("Output cursor splits a Unicode character. Use the returned next cursor.");
    let end=Math.min(s.text.length,from+maxChars);
    if(end<s.text.length && s.text.charCodeAt(end)>=0xDC00 && s.text.charCodeAt(end)<=0xDFFF)end--;
    // A prompt is only a heuristic; shell output can resemble a prompt.
    const promptKind=isReadyPrompt(currentCandidate)?currentCandidate:undefined;
    const promptDetected=promptKind!==undefined;
    const waitSatisfied=s.done||(waitFor==="prompt"?promptDetected:waitFor==="idle"?idle():waitFor==="output"&&fresh());
    const render=()=>{
      const raw=s.text.slice(from,end);
      if(options.clean)return redact(cleanTerminalOutput(raw,s.dropped+from===s.shareFrom||cursor===0?s.lastInput:undefined,end===s.text.length&&promptDetected&&(promptKind==="shell"||promptKind==="repl"||promptKind==="database")));
      const plain=options.plain?stripVTControlCharacters(raw).replace(/\r\n/g,"\n"):raw;
      return redact(plain);
    };
    let output=render();
    // Escaped control characters can make a JSON response much larger than its source text.
    while(output.length>15000 && end>from+2){
      const encoded=JSON.stringify(output).length;
      if(encoded<=110000)break;
      // Fit ordinary uniformly escaped text in a single pass while bounding retries for uneven data.
      const take=Math.max(1,Math.floor((end-from)*Math.min(0.95,109998/encoded)));
      if(tailChars!==undefined){
        from=end-take;
        if(s.text.charCodeAt(from)>=0xDC00 && s.text.charCodeAt(from)<=0xDFFF)from++;
      }else{
        end=from+take;
        if(s.text.charCodeAt(end)>=0xDC00 && s.text.charCodeAt(end)<=0xDFFF)end--;
      }
      output=render();
    }
    const next=s.dropped+end;
    const rawOutputLen=output.length;
    let filteredMeta:{matchedLines:number;totalLines:number}|undefined;
    if(options.filter!==undefined&&options.filter.length>0){
      const needle=options.filter.toLowerCase();
      const lines=output.length===0?[]:output.replace(/\r?\n$/,"").split(/\r?\n/);
      const kept=lines.filter(line=>options.invert?!line.toLowerCase().includes(needle):line.toLowerCase().includes(needle));
      filteredMeta={matchedLines:kept.length,totalLines:lines.length};
      output=kept.join("\n");
    }
    const waitedMs=Math.round(performance.now()-began);
    if(!s.done&&rawOutputLen===0&&waitedMs>0)s.emptyReads++;
    else if(rawOutputLen>0||s.done)s.emptyReads=0;
    return {session:s.id,shell:s.mode,terminal:s.native?"native":"pipe",output,next,returnedFrom:s.dropped+from,availableFrom:s.dropped,availableUntil:s.dropped+s.text.length,more:next<s.dropped+s.text.length,
      ...(filteredMeta?{filtered:true,...filteredMeta}:{}),
      lost:Math.max(0,s.dropped-cursor),done:s.done,exit:s.status,
      state:s.done?(s.launchFailed?"launch_failed":s.stopReason||s.status===null?"terminated":s.status===0?"completed":"failed"):"running",
      possiblePrompt:promptDetected,promptKind,waitFor,waitSatisfied,waitedMs,
      ...(!s.done&&s.emptyReads>=2?{emptyPolls:s.emptyReads}:{}),
      inputOpen:!s.done&&!s.stopReason&&s.child.stdin.writable,stopReason:s.stopReason,firstOutputMs:s.firstOutput===undefined?null:s.firstOutput-s.created,idleMs:s.lastOutput===undefined?null:(s.finished??Date.now())-s.lastOutput,
      elapsedMs:(s.finished??Date.now())-s.created,
      note:s.done?(s.launchFailed?"Process launch failed.":s.stopReason?"Process ended after "+s.stopReason+".":s.status===0?"Process exited successfully.":s.status===null?"Process terminated without an exit code.":"Process returned a nonzero exit code."):
        promptKind==="sensitive_input"?"Output resembles a sensitive-input prompt. Do not send credentials or verification codes.":promptDetected?"Output resembles an interactive prompt; this is not confirmation that input is required.":
        (output===""&&waitedMs>=5000)?"Process is still running with no new output. Use a larger wait_ms (up to 60000) with wait_for=exit to avoid repeated short polls, or call stop_process to cancel.":
        "Process is still running. Use next as the output cursor; wait_for=exit waits for completion within wait_ms."};
  }
  inputState(id:string){
    const s=this.get(id);
    return [s.inputRevision,s.dropped+s.text.length,s.done,s.stopReason].join("/");
  }
  validateInput(id:string,text:string,end:boolean){
    const s=this.get(id);
    if(s.done || s.stopReason || !s.child.stdin.writable) reject("Session input closed.");
    if(s.native&&end)reject("Native terminals do not support close_input; use exit or stop_process.");
    if(s.inputBusy)reject("Another input operation is pending for this session.");
    permitted(text);
    return s;
  }
  async input(id:string,text:string,end:boolean,wait:number,signal:AbortSignal,share=false,waitFor:WaitFor="output",options:OutputOptions={}) {
    const s=this.validateInput(id,text,end);
    signal.throwIfAborted();
    const cursor=s.dropped+s.text.length;
    s.lastInput=text;
    s.shareOutput=false;
    s.inputBusy=true;
    s.inputRevision++;
    try{
      await writeInput(s,s.native?JSON.stringify({type:"input",text})+"\n":text,signal);
      if(end)s.child.stdin.end();
      signal.throwIfAborted();
      s.shareFrom=cursor;s.shareOutput=isUnrestricted()?share:share&&s.mode!=="ssh";
      return await this.output(id,cursor,wait,signal,waitFor,options.maxChars,undefined,true,options);
    }finally{s.inputBusy=false;}
  }
  stop(id:string) {
    const s=this.get(id);
    const alreadyFinished=s.done;
    const stopped=alreadyFinished||s.child.kill();
    if(stopped&&!alreadyFinished&&!s.stopReason)s.stopReason="requested";
    return {stopped,session:id,alreadyFinished};
  }
  async stopAndWait(id:string,signal:AbortSignal){
    const session=this.get(id);
    const result=this.stop(id);
    if(result.stopped&&!session.done){
      const until=AbortSignal.any([signal,AbortSignal.timeout(3000)]);
      await once(session.changed,"exit",{signal:until}).catch(()=>{});
    }
    return {...result,exited:session.done,exit:session.status};
  }
  close() {
    this.closing=true;
    this.clearStandby();
    for (const s of this.entries.values()){
      if(s.limitTimer){clearTimeout(s.limitTimer);s.limitTimer=undefined;}
      if(s.pruneTimer){clearTimeout(s.pruneTimer);s.pruneTimer=undefined;}
      if(!s.done) s.child.kill();
    }
  }
}

export type ProcessSort="pid"|"memory"|"cpu"|"name";
export async function processes(offset:number,length:number,name?:string,sort:ProcessSort="pid",signal?:AbortSignal) {
  const {stdout}=await execFileAsync(helper,["processes"],{env,windowsHide:true,timeout:10000,maxBuffer:4*1024*1024,signal});
  const all=JSON.parse(stdout) as {Id:number;ProcessName:string;WorkingSet64:number;CPU:number|null}[];
  const needle=name?.toLowerCase();
  const rows=needle?all.filter(p=>p.ProcessName.toLowerCase().includes(needle)):all;
  rows.sort((a,b)=>sort==="memory"?(b.WorkingSet64??0)-(a.WorkingSet64??0)||a.Id-b.Id
    :sort==="cpu"?(b.CPU??-1)-(a.CPU??-1)||a.Id-b.Id
    :sort==="name"?a.ProcessName.localeCompare(b.ProcessName)||a.Id-b.Id
    :a.Id-b.Id);
  const page=rows.slice(offset,offset+length);
  return {total:rows.length,sort,processes:page,next:offset+page.length<rows.length?offset+page.length:null};
}
