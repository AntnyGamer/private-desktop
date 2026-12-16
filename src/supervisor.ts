import {setTimeout as pause} from "node:timers/promises";
import {type ChildProcess} from "node:child_process";
import type {Audit} from "./probe.ts";

export const restartDelay=(failures:number)=>Math.min(30000,1000*2**Math.max(0,failures-1));
// Reconnect the transport, never replay tool calls. The bridge remains the same.
export async function supervise(options:{
  launch:(attempt:number)=>ChildProcess;
  verify?:()=>Promise<void>;
  ready:(attempt:number, signal:AbortSignal)=>Promise<boolean>;
  signal:AbortSignal;
  audit:Audit;
  sleep?:(ms:number,value:undefined,options:{signal:AbortSignal})=>Promise<unknown>;
  stableMs?:number;
  maxFailures?:number;
  unreadyMs?:number;
}){
  const {signal,audit}=options;
  const sleep=options.sleep??pause;
  let failures=0,attempt=0;
  while(!signal.aborted){
    const current=++attempt;
    // Recheck the pinned executable before every launch, not just initial startup.
    try{await options.verify?.();}catch{
      if(signal.aborted)return true;
      audit("tunnel.integrity_failed | Restart refused; verify the installed tunnel client.");
      return false;
    }
    if(signal.aborted)return true;
    let child:ChildProcess;
    try{child=options.launch(current);}catch{
      audit("tunnel.launch_failed | attempt="+current);
      if(++failures>=(options.maxFailures??6)){
        audit("tunnel.restart_limit | Repeated launch failures.");
        return false;
      }
      const delay=restartDelay(failures);
      audit("tunnel.reconnecting | delay_ms="+delay+" | consecutive_failures="+failures);
      await sleep(delay,undefined,{signal}).catch(()=>{});
      continue;
    }
    let ended=false;
    let exitSignal:NodeJS.Signals|null=null;
    let exitCode:number|null=null;
    let closeResolve:()=>void=()=>{};
    const closed=new Promise<void>(resolve=>{closeResolve=resolve;});
    child.once("error",()=>{audit("tunnel.process_error | attempt="+current);});
    child.once("close",(code,reason)=>{ended=true;exitCode=code;exitSignal=reason;closeResolve();});
    let readySince:number|undefined,unreadySince=performance.now(),last:boolean|undefined,waiting=0,shutdownFailed=false;
    let lastCheck=Date.now();
    const wake=new AbortController();
    void closed.then(()=>wake.abort());
    const waitSignal=AbortSignal.any([signal,wake.signal]);
    try{
      while(!waitSignal.aborted){
        const ok=await options.ready(current,waitSignal).catch(()=>false);
        if(waitSignal.aborted)break;
        // A suspended PC has not had a chance to reconnect. Count time from
        // the first fresh check, without discarding a healthy client or replaying work.
        const checked=Date.now();
        if(checked-lastCheck>45000){
          unreadySince=performance.now();readySince=undefined;waiting=0;
          audit("tunnel.check_gap | Rechecking readiness after a long pause.");
        }
        lastCheck=checked;
        if(ok!==last)audit(ok?"tunnel.ready":"tunnel.waiting");
        last=ok;
        if(ok){
          readySince??=performance.now();unreadySince=performance.now();waiting=0;
          if(performance.now()-readySince>=(options.stableMs??60000))failures=0;
        }else{
          readySince=undefined;
          if(++waiting===30)audit("tunnel.still_waiting | Check network, tunnel association and runtime key permissions.");
          if(performance.now()-unreadySince>=(options.unreadyMs??180000)){
            audit("tunnel.readiness_timeout | Restarting a client that remains unready.");
            break;
          }
        }
        await sleep(ok?15000:waiting<30?1000:5000,undefined,{signal:waitSignal}).catch(()=>{});
      }
    }finally{
      if(!ended && child.pid){
        child.kill();
        const timer=new AbortController();
        try{
          const stopped=await Promise.race([closed.then(()=>true),pause(10000,false,{signal:timer.signal,ref:false})]);
          if(!stopped){shutdownFailed=true;audit("tunnel.stop_timeout | Refusing to launch a second client while the old one may be running.");}
        }finally{timer.abort();}
      }
    }
    if(shutdownFailed)return false;
    if(signal.aborted)return true;
    audit("tunnel.exited | attempt="+current+" | exit_code="+(exitCode??"none")+" | signal="+(exitSignal??"none"));
    if(++failures>=(options.maxFailures??6)){
      audit("tunnel.restart_limit | Repeated failures; restart the launcher after checking the configuration.");
      return false;
    }
    const delay=restartDelay(failures);
    audit("tunnel.reconnecting | delay_ms="+delay+" | consecutive_failures="+failures);
    await sleep(delay,undefined,{signal}).catch(()=>{});
  }
  return true;
}
