import { join } from "node:path";
import { base, reject, Refusal } from "./local.ts";
import { ImageResult } from "./extras.ts";
import { runPipeResult } from "./process.ts";
import { formatsPythonPath } from "./runtime-config.ts";

export const displayUrl = (value: string) => {
  try { const u = new URL(value); return u.origin + u.pathname; } catch { return "about:blank"; }
};
export const safeOrigin = (value: string) => {
  try { return new URL(value).origin; } catch { return undefined; }
};

export async function publicUrl(url:string,bytes:number,signal:AbortSignal,unrestricted=false) {
  const timeout=AbortSignal.timeout(30000);
  const response=await runPipeResult(formatsPythonPath(base),["-I",join(base,"src","public-url.py")],
    JSON.stringify({url,bytes,unrestricted}),AbortSignal.any([signal,timeout]),400000);
  signal.throwIfAborted();
  if(timeout.aborted)throw new Refusal("URL fetch timed out after 30 seconds.");
  if(response.overflow)throw new Refusal("URL response exceeded size limit.");
  if(response.spawnError)reject("Python formats environment is missing or unavailable. Run scripts/Setup-Private-Desktop.ps1.");
  let result;
  try { result=JSON.parse(response.stdout); }
  catch { reject("URL unavailable, nonpublic, unsupported content, or timed out."); }
  if(response.code!==0||result.error)reject(typeof result.error==="string"&&result.error.length<=200?result.error:"URL refused or unavailable.");
  if(result.isImage&&typeof result.image==="string"&&result.image.length<=120000) {
    const {image,mimeType="image/jpeg",...meta}=result;
    if(mimeType!=="image/jpeg"&&mimeType!=="image/png")reject("Unsupported image preview format.");
    return new ImageResult(meta,image,mimeType);
  }
  return result;
}
