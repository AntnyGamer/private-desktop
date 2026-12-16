import {spawn} from "node:child_process";
import {readFile} from "node:fs/promises";
import {join} from "node:path";
import {z} from "zod";
import {base,env,helper,reject} from "./local.ts";
import {ImageResult} from "./extras.ts";

const peerSchema=z.strictObject({
  id:z.string().regex(/^[A-Za-z0-9_-]{1,40}$/).refine(v=>v!=="local"),
  name:z.string().min(1).max(80),
  host:z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._@-]{0,120}$/),
  install:z.string().regex(/^[A-Za-z]:\/[A-Za-z0-9._ /-]+$/).refine(v=>!v.split("/").includes("..")&&!v.includes("//"))
});
type Peer=z.infer<typeof peerSchema>;
export async function peers():Promise<Peer[]>{
  let raw:string;
  try{raw=await readFile(join(base,"peers.json"),"utf8");}catch(e:any){if(e.code==="ENOENT")return [];throw e;}
  const list=z.array(peerSchema).max(12).parse(JSON.parse(raw.replace(/^\uFEFF/,"")));
  if(new Set(list.map(x=>x.id)).size!==list.length)reject("Duplicate peer ID.");
  return list;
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

export async function peerRequest(device:string,request:object,signal:AbortSignal) {
  const peer=(await peers()).find(x=>x.id===device)??reject("Unknown device ID. Configure peers locally.");
  const remote='node.exe "'+peer.install+'/src/peer-proxy.ts"';
  const answer=await runPipe("C:\\Windows\\System32\\OpenSSH\\ssh.exe",[
    "-T","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","UpdateHostKeys=no",
    "-o","ClearAllForwardings=yes","-o","ForwardAgent=no","-o","ConnectTimeout=8",
    "-o","PermitLocalCommand=no","-o","LogLevel=ERROR",peer.host,remote
  ],JSON.stringify(request),AbortSignal.any([signal,AbortSignal.timeout(95000)])).catch(()=>reject("Peer unavailable. Check its reviewed launcher, SSH host key and account."));
  let result:any;try{result=JSON.parse(answer);}catch{reject("Invalid peer response.");}
  if(result.error||result.result?.isError)reject("Peer declined or failed the call. Check target state before retrying.");
  if(request && "status" in request) return {device:peer.id,name:peer.name,online:true,tools:result.tools};
  const content=result.result?.content;
  if(!Array.isArray(content))reject("Invalid peer response.");
  const texts=content.filter((v:any)=>v.type==="text"&&typeof v.text==="string").map((v:any)=>v.text);
  const images=content.filter((v:any)=>v.type==="image");
  if(images.length===1 && ["image/jpeg","image/png"].includes(images[0].mimeType) && typeof images[0].data==="string" && images[0].data.length<=120000)
    return new ImageResult({device:peer.id,output:texts,peerMeta:result.result?._meta},images[0].data,images[0].mimeType);
  if(images.length)reject("Unsupported peer image result.");
  return {device:peer.id,output:texts,peerMeta:result.result?._meta};
}
