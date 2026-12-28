import {setTimeout as pause} from "node:timers/promises";
import {type ChildProcess} from "node:child_process";
import type {Audit} from "./probe.ts";

export const restartDelay=(failures:number)=>Math.min(30000,1000*2**Math.max(0,failures-1));
// Reconnect the transport, never replay tool calls. The bridge remains the same.
export async function supervise(options:{
  launch:(attempt:number)=>ChildProcess;
  verify?:()=>Promise<void>;
  signal:AbortSignal;
  audit:Audit;
  sleep?:(ms:number,value:undefined,options:{signal:AbortSignal})=>Promise<unknown>;
  stableMs?:number;
  maxFailures?:number;
  unreadyMs?:number;
  persistent?:boolean;
}&(
  | { ready:(attempt:number, signal:AbortSignal)=>Promise<boolean>; probeReady?:(attempt:number, signal:AbortSignal)=>Promise<{ok:boolean;reason?:string}> }
  | { ready?:(attempt:number, signal:AbortSignal)=>Promise<boolean>; probeReady:(attempt:number, signal:AbortSignal)=>Promise<{ok:boolean;reason?:string}> }
)){
  const {signal,audit}=options;
  const sleep=options.sleep??pause;
  const persistent=options.persistent===true;
  const maxFailures=options.maxFailures??6;
  const backoffFor=(f:number)=>{
    const base=persistent?Math.min(60000,1000*2**Math.max(0,f-1)):restartDelay(f);
    if(options.sleep)return base;
    // Add modest jitter to real timers to avoid synchronized reconnect bursts after upstream outages.
    const spread=Math.floor(base*0.15);
    return base-spread+Math.floor(Math.random()*(spread*2+1));
  };
  let failures=0,attempt=0;
  let lastLoopTime=Date.now(),expectedSleepMs=0;
  while(!signal.aborted){
    const current=++attempt;
    const nowStart=Date.now();
    // Only treat a loop delay as a sleep/wake gap when wall-clock time exceeded the planned sleep by >45s.
    if(nowStart-lastLoopTime>expectedSleepMs+45000){
      failures=Math.max(0,failures-2);
      audit("tunnel.check_gap | Resetting backoff after a long pause.");
    }
    lastLoopTime=nowStart;expectedSleepMs=0;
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
      if(!persistent&&++failures>=maxFailures){
        audit("tunnel.restart_limit | Repeated launch failures.");
        return false;
      }
      if(persistent)failures=Math.min(12,failures+1);
      const delay=backoffFor(failures);
      expectedSleepMs=delay;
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
    let readySince:number|undefined,unreadySince=performance.now(),last:boolean|undefined,waiting=0,transientMiss=0,shutdownFailed=false;
    let lastCheck=Date.now(),lastReasonTime=0,lastReason="";
    const wake=new AbortController();
    void closed.then(()=>wake.abort());
    const waitSignal=AbortSignal.any([signal,wake.signal]);
    const checkReady=async():Promise<{ok:boolean;reason?:string}>=>{
      try{
        if(options.probeReady)return await options.probeReady(current,waitSignal);
        return {ok:await options.ready!(current,waitSignal)};
      }catch(error){
        const timeout=error instanceof Error&&/timed out/i.test(error.message);
        return {ok:false,reason:timeout?"timeout":"probe_error"};
      }
    };
    const emitReason=(event:string,reason?:string)=>{
      if(!reason)return;
      const now=Date.now(),key=event+":"+reason;
      if(key===lastReason&&now-lastReasonTime<15000)return;
      lastReason=key;lastReasonTime=now;
      audit(event+" | reason="+reason);
    };
    try{
      while(!waitSignal.aborted){
        const result=await checkReady();
        const ok=result.ok;
        if(waitSignal.aborted)break;
        // A suspended PC has not had a chance to reconnect. Count time from
        // the first fresh check, without discarding a healthy client or replaying work.
        const checked=Date.now();
        if(checked-lastCheck>45000){
          unreadySince=performance.now();readySince=undefined;waiting=0;transientMiss=0;
          failures=Math.max(0,failures-2);
          audit("tunnel.check_gap | Rechecking readiness after a long pause.");
        }
        lastCheck=checked;lastLoopTime=checked;
        // Require two consecutive failed probes before flipping an already-healthy
        // tunnel to waiting or resetting its stability timer, while still recording
        // the safe diagnostic reason for the transient miss.
        if(!ok&&last===true&&transientMiss===0){
          transientMiss=1;
          emitReason("tunnel.readiness_transient",result.reason);
          await sleep(250,undefined,{signal:waitSignal}).catch(()=>{});
          continue;
        }
        transientMiss=0;
        if(ok!==last){
          audit(ok?"tunnel.ready":"tunnel.waiting");
          if(!ok)emitReason("tunnel.readiness_reason",result.reason);
          else {lastReason="";lastReasonTime=0;}
        }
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
        const initialDelays=[40,60,100,150,200,300,500];
        const delay=ok?15000:waiting<=initialDelays.length?initialDelays[waiting-1]!:waiting<30?1000:5000;
        await sleep(delay,undefined,{signal:waitSignal}).catch(()=>{});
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
    if(!persistent&&++failures>=maxFailures){
      audit("tunnel.restart_limit | Repeated failures; restart the launcher after checking the configuration.");
      return false;
    }
    if(persistent)failures=Math.min(12,failures+1);
    const delay=backoffFor(failures);
    expectedSleepMs=delay;
    audit("tunnel.reconnecting | delay_ms="+delay+" | consecutive_failures="+failures);
    await sleep(delay,undefined,{signal}).catch(()=>{});
  }
  return true;
}
