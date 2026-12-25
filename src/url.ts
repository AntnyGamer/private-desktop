import { spawn } from "node:child_process";
import { join } from "node:path";
import { base, env, reject, Refusal } from "./local.ts";
import { ImageResult } from "./extras.ts";
import { formatsPythonPath } from "./runtime-config.ts";
export async function publicUrl(url:string,bytes:number,signal:AbortSignal,unrestricted=false) {
  const python=formatsPythonPath(base);
  const timeout=AbortSignal.timeout(30000);
  return new Promise<unknown>((resolve,fail)=>{
    const child=spawn(python,["-I",join(base,"src","public-url.py")],{cwd:base,env,windowsHide:true,signal:AbortSignal.any([signal,timeout])});
    let size=0,overflow=false;
    const chunks:Buffer[]=[];
    child.stdout.on("data",(chunk:Buffer)=>{size+=chunk.length;if(size>400000){overflow=true;child.kill();fail(new Refusal("URL response exceeded size limit."));}else chunks.push(chunk);});
    child.stderr.resume();child.stdin.on("error",()=>{});child.on("error",fail);
    child.on("close",code=>{
      if(overflow)return;
      if(timeout.aborted){fail(new Refusal("URL fetch timed out after 30 seconds."));return;}
      try{
        const result=JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if(code!==0||result.error)fail(new Refusal(typeof result?.error==="string"&&result.error.length<=200?result.error:"URL refused or unavailable."));
        else if(result.isImage&&typeof result.image==="string"&&result.image.length<=120000){
          const {image,mimeType="image/jpeg",...meta}=result;
          resolve(new ImageResult(meta,image,mimeType));
        }else resolve(result);
      }catch(e){fail(e);}
    });
    child.stdin.end(JSON.stringify({url,bytes,unrestricted}));
  }).catch(e=>{
    signal.throwIfAborted();
    if(e instanceof Refusal)throw e;
    reject("URL unavailable, nonpublic, unsupported content, or timed out.");
  });
}
