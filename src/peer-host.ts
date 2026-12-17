// A local-only agent, reached through the target user's existing SSH login.
import {open,unlink} from "node:fs/promises";
import {startBridge} from "./bridge.ts";
import {descriptor,protect} from "./peer.ts";
import {policy} from "./local.ts";
const stop=new AbortController();
process.once("SIGINT",()=>stop.abort());process.once("SIGTERM",()=>stop.abort());
let owned=false;
let bridge:Awaited<ReturnType<typeof startBridge>>|undefined;
let timer:ReturnType<typeof setTimeout>|undefined;
try {
  const lock=await open(descriptor,"wx");owned=true;
  try{
    const trusted=process.env.PRIVATE_PC_UNATTENDED!=="1" && process.env.PRIVATE_PC_GRANT==="trusted";
    bridge=await startBridge(event=>console.log(new Date().toISOString(),event),trusted?"trusted":"review",()=>stop.abort(),true);
    await lock.writeFile(await protect(JSON.stringify({url:bridge.url.href,secret:bridge.secret}),AbortSignal.timeout(5000)));
    await lock.sync();
    if(process.env.PRIVATE_PC_UNATTENDED!=="1")timer=setTimeout(()=>stop.abort(),policy.sessionMinutes*60000);
    console.log("Private PC peer ready. Loopback only. Close this window to disconnect.");
  }finally{await lock.close();}
  if(!stop.signal.aborted)await new Promise<void>(resolve=>stop.signal.addEventListener("abort",()=>resolve(),{once:true}));
}catch{console.error("Peer could not start. Stop any existing peer first; a stale endpoint may need manual removal.");process.exitCode=1;}
finally{if(timer)clearTimeout(timer);if(bridge)await bridge.stop();if(owned)await unlink(descriptor).catch(()=>{});}
