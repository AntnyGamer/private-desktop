import {spawn} from "node:child_process";
import {readFile} from "node:fs/promises";
import {join} from "node:path";
import {parsePeers,type Peer} from "./peer-policy.ts";
import {base,env,helper,reject} from "./local.ts";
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

export async function peerRequest(device:string,request:object,signal:AbortSignal,approved?:Peer) {
  signal.throwIfAborted();
  const peer=(await peers()).find(x=>x.id===device)??reject("Unknown device ID. Add it on the Devices tab.");
  if(approved&&JSON.stringify(peer)!==JSON.stringify(approved))reject("The selected device changed. Check the device list before retrying.");
  const status="status" in request;
  const timeout=AbortSignal.timeout(status?12000:95000);
  const started=performance.now();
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
  if(result.error||result.result?.isError)reject("Peer declined or failed the call. Check target state before retrying.");
  if(status){
    if(!Array.isArray(result.tools)||!result.tools.every((v:unknown)=>typeof v==="string"))reject("Invalid device status response.");
    return {device:peer.id,name:peer.name,online:true,tools:result.tools,version:result.version,elapsedMs:Math.round(performance.now()-started)};
  }
  // Never relay a private approval capability through model-visible peer text.
  if(result.result?._meta?.terminalCard)reject("The peer requires its own local approval. Check its launcher.");
  const meta=result.result?._meta;
  const peerMeta=meta?{call_id:meta.call_id,status:meta.status,stage:meta.stage,elapsed_ms:meta.elapsed_ms}:undefined;
  const content=result.result?.content;
  if(!Array.isArray(content))reject("Invalid peer response.");
  const texts=content.filter((v:any)=>v.type==="text"&&typeof v.text==="string").map((v:any)=>v.text);
  const images=content.filter((v:any)=>v.type==="image");
  if(images.length===1 && ["image/jpeg","image/png"].includes(images[0].mimeType) && typeof images[0].data==="string" && images[0].data.length<=120000)
    return new ImageResult({device:peer.id,output:texts,peerMeta},images[0].data,images[0].mimeType);
  if(images.length)reject("Unsupported peer image result.");
  return {device:peer.id,output:texts,peerMeta};
}
