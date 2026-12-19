import {spawn} from "node:child_process";
import {readFile} from "node:fs/promises";
import {join} from "node:path";
import {parsePeers,type Peer} from "./peer-policy.ts";
import {base,env,helper,reject,redact} from "./local.ts";
import {ImageResult} from "./extras.ts";

export async function peers():Promise<Peer[]>{
  let raw:string;
  try{raw=await readFile(join(base,"peers.json"),"utf8");}catch(e:any){if(e.code==="ENOENT")return [];throw e;}
  try{return parsePeers(JSON.parse(raw.replace(/^\uFEFF/,"")));}
  catch{reject("Invalid device list. Check unique IDs, SSH aliases and installation folders in the Devices tab.");}
}
export function runPipe(program:string,args:string[],input:string,signal:AbortSignal,max=1024*1024):Promise<string>{
  return new Promise((resolve,fail)=>{
    const child=spawn(program,args,{cwd:base,env,windowsHide:true,signal});
    let size=0;const chunks:Buffer[]=[];
    child.stdout.on("data",(b:Buffer)=>{size+=b.length;if(size>max){child.kill();fail(new Error("Response too large"));}else chunks.push(b);});
    child.stderr.resume();child.stdin.on("error",()=>{});child.on("error",fail);
    child.on("close",code=>code===0?resolve(Buffer.concat(chunks).toString("utf8")):fail(new Error("Peer or local helper unavailable")));
    child.stdin.end(input);
  });
}
export function protect(text:string,signal:AbortSignal){return runPipe(helper,["protect"],text,signal,32768);}
export function unprotect(text:string,signal:AbortSignal){return runPipe(helper,["unprotect"],text,signal,32768);}
export const descriptor=join(base,".runtime","peer-endpoint.dpapi");

async function exchange(device:string,request:object,signal:AbortSignal,approved:Peer) {
  signal.throwIfAborted();
  const peer=(await peers()).find(x=>x.id===device)??reject("Unknown device ID. Add it on the Devices tab.");
  if(JSON.stringify(peer)!==JSON.stringify(approved))reject("The selected device changed. Check the device list before retrying.");
  const status="status" in request;
  const timeout=AbortSignal.timeout(status?12000:95000);
  const remote='node.exe "'+peer.install+'/src/peer-proxy.ts"';
  const answer=await runPipe("C:\\Windows\\System32\\OpenSSH\\ssh.exe",[
    "-T","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","UpdateHostKeys=no",
    "-o","ClearAllForwardings=yes","-o","ForwardAgent=no","-o","ConnectTimeout=8",
    "-o","ServerAliveInterval=10","-o","ServerAliveCountMax=2",
    "-o","PermitLocalCommand=no","-o","LogLevel=ERROR",peer.host,remote
  ],JSON.stringify(request),AbortSignal.any([signal,timeout])).catch(()=>{
    signal.throwIfAborted();
    const reason=timeout.aborted?"Device timed out.":"Device unavailable. Check the peer launcher, SSH host key and account.";
    reject(status?reason:reason+" The operation may have run. Check the target before retrying.");
  });
  let result:any;try{result=JSON.parse(answer);}catch{reject("Invalid peer response.");}
  if(result.error)reject("Peer declined or failed the call. Check target state before retrying.");
  if(result.result?.isError){
    let detail="";
    try{
      const parsed=JSON.parse(result.result.content?.[0]?.text??"");
      if(typeof parsed?.code==="string"&&/^[a-z0-9_]{1,40}$/i.test(parsed.code))detail+=" ("+parsed.code+")";
      if(typeof parsed?.error==="string"&&parsed.error.length<=240)detail+=": "+redact(parsed.error);
    }catch{}
    reject("Peer declined or failed the call"+detail+". Check target state before retrying.");
  }
  return status?result:result.result;
}

// The peer's private proof stays inside the relay. Only the reviewed preview
// crosses into the local ChatGPT component. A decision resumes the peer ID.
export class PeerReview {
  preview:object;
  phase:"request"|"output";
  expiresAt:number;
  decide:(choice:"allow"|"deny",signal:AbortSignal)=>Promise<unknown>;
  constructor(peer:Peer,review:any){
    const {id,proof,exact,phase,expiresAt}=review;
    if(typeof exact!=="string"||!Number.isFinite(expiresAt)||!["request","output"].includes(phase)||
       typeof id!=="string"||typeof proof!=="string")reject("Invalid peer review.");
    this.preview={device:peer.id,peerRequest:JSON.parse(exact)};
    this.phase=phase;
    this.expiresAt=expiresAt;
    this.decide=async(choice,signal)=>{
      const answer=await exchange(peer.id,{tool:"terminal_review_decision",args:{id,proof,choice}},signal,peer);
      if(choice==="deny")return;
      if(answer._meta?.review)return new PeerReview(peer,answer._meta.review);
      if(answer.structuredContent?.status!=="completed")reject("Peer did not complete this request. Check its status before retrying.");
      const result=await exchange(peer.id,{tool:"get_tool_result",args:{id}},signal,peer);
      const receipt=JSON.parse(result.content[0].text);
      if(!receipt.resultAvailable||receipt.id!==id)reject("Peer result no longer available.");
      return peerOutput(peer.id,{...result,_meta:{call_id:id,status:receipt.status,stage:receipt.stage,elapsed_ms:receipt.elapsedMs},
        content:[{type:"text",text:JSON.stringify(receipt.result)},...result.content.slice(1)]});
    };
  }
}

export async function peerRequest(device:string,request:object,signal:AbortSignal,approved:Peer){
  if("status" in request){
    const started=performance.now();
    const result=await exchange(device,request,signal,approved);
    if(!Array.isArray(result.tools)||!result.tools.every((v:unknown)=>typeof v==="string"))reject("Invalid device status response.");
    return {device,name:approved.name,online:true,tools:result.tools.filter((n:string)=>n!=="terminal_review_decision"&&n!=="review_status"),version:result.version,elapsedMs:Math.round(performance.now()-started)};
  }
  // Do not send an action to an older host that might open a Windows dialog.
  const inventory=await exchange(device,{status:true},signal,approved);
  if(!inventory.tools?.includes("review_device_call"))reject("Update the peer to support ChatGPT review before sending actions.");
  const result=await exchange(device,request,signal,approved);
  if(result.structuredContent?.status==="review_required"){
    const id=result.structuredContent.callId;
    const rendered=await exchange(device,{tool:"review_device_call",args:{id}},signal,approved);
    if(!id||rendered._meta?.review?.id!==id)reject("Peer review is unavailable.");
    return new PeerReview(approved,rendered._meta.review);
  }
  return peerOutput(device,result);
}

function peerOutput(device:string,result:any){
  const meta=result?._meta;
  const peerMeta=meta?{call_id:meta.call_id,status:meta.status,stage:meta.stage,elapsed_ms:meta.elapsed_ms}:undefined;
  const content=result?.content;
  if(!Array.isArray(content))reject("Invalid peer response.");
  const texts=content.filter((v:any)=>v.type==="text"&&typeof v.text==="string").map((v:any)=>v.text);
  const images=content.filter((v:any)=>v.type==="image");
  if(images.length===1 && ["image/jpeg","image/png"].includes(images[0].mimeType) && typeof images[0].data==="string" && images[0].data.length<=120000)
    return new ImageResult({device,output:texts,peerMeta},images[0].data,images[0].mimeType);
  if(images.length)reject("Unsupported peer image result.");
  return {device,output:texts,peerMeta};
}
