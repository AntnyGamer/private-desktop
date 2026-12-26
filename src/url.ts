import { join } from "node:path";
import { base, reject, Refusal } from "./local.ts";
import { ImageResult } from "./extras.ts";
import { PipeError, runPipe } from "./process.ts";
import { formatsPythonPath } from "./runtime-config.ts";

export async function publicUrl(url:string,bytes:number,signal:AbortSignal,unrestricted=false) {
  const timeout=AbortSignal.timeout(30000);
  let output:string;
  try {
    output=await runPipe(formatsPythonPath(base),["-I",join(base,"src","public-url.py")],
      JSON.stringify({url,bytes,unrestricted}),AbortSignal.any([signal,timeout]),400000);
  } catch(error) {
    signal.throwIfAborted();
    if(timeout.aborted)throw new Refusal("URL fetch timed out after 30 seconds.");
    if(error instanceof PipeError&&error.message==="Response too large")throw new Refusal("URL response exceeded size limit.");
    if(error instanceof PipeError&&error.message.trim().startsWith("{")) {
      try {
        const parsed=JSON.parse(error.message);
        if(typeof parsed?.error==="string")throw new Refusal(parsed.error.length<=200?parsed.error:"URL refused or unavailable.");
      } catch(parsedError) {
        if(parsedError instanceof Refusal)throw parsedError;
      }
    }
    reject("URL unavailable, nonpublic, unsupported content, or timed out.");
  }
  let result;
  try { result=JSON.parse(output); }
  catch { reject("URL unavailable, nonpublic, unsupported content, or timed out."); }
  if(result.error)reject(typeof result.error==="string"&&result.error.length<=200?result.error:"URL refused or unavailable.");
  if(result.isImage&&typeof result.image==="string"&&result.image.length<=120000) {
    const {image,mimeType="image/jpeg",...meta}=result;
    return new ImageResult(meta,image,mimeType);
  }
  return result;
}
