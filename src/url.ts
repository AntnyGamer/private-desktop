import { spawn } from "node:child_process";
import { join } from "node:path";
import { base, env, reject } from "./local.ts";
export async function publicUrl(url:string,bytes:number,signal:AbortSignal) {
  const python=join(base,".runtime","formats-env","Scripts","python.exe");
  return new Promise<unknown>((resolve,fail)=>{
    const child=spawn(python,["-I",join(base,"src","public-url.py")],{cwd:base,env,windowsHide:true,signal:AbortSignal.any([signal,AbortSignal.timeout(30000)])});
    let size=0;
    const chunks:Buffer[]=[];
    child.stdout.on("data",(chunk:Buffer)=>{size+=chunk.length;if(size>400000){child.kill();fail(new Error("Output limit"));}else chunks.push(chunk);});
    child.stderr.resume();child.stdin.on("error",()=>{});child.on("error",fail);
    child.on("close",code=>{try{const result=JSON.parse(Buffer.concat(chunks).toString("utf8"));if(code!==0||result.error)fail(new Error("URL refused or unavailable"));else resolve(result);}catch(e){fail(e);}});
    child.stdin.end(JSON.stringify({url,bytes}));
  }).catch(()=>reject("URL unavailable, nonpublic, unsupported content, or timed out."));
}
