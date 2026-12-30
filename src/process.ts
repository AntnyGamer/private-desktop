import { spawn } from "node:child_process";
import { base, env } from "./local.ts";

export class PipeError extends Error {
  readonly exitCode: number | null;
  readonly stderr: string;
  readonly spawnCode?: string;
  constructor(message: string, exitCode: number | null, stderr: string, spawnCode?: string) {
    super(message);
    this.exitCode = exitCode;
    this.stderr = stderr;
    this.spawnCode = spawnCode;
  }
}

export async function runPipeResult(program:string,args:string[],input:string|Buffer,signal:AbortSignal,max=1024*1024) {
  return new Promise<{code:number|null;stdout:string;stderr:string;overflow:boolean;spawnError?:NodeJS.ErrnoException}>(resolve=>{
    const child=spawn(program,args,{cwd:base,env,windowsHide:true,signal});
    const chunks:Buffer[]=[],errChunks:Buffer[]=[];
    let size=0,errSize=0,overflow=false,spawnError:NodeJS.ErrnoException|undefined;
    child.stdout.on("data",(chunk:Buffer)=>{
      size+=chunk.length;
      if(size>max){
        if(!overflow){overflow=true;child.kill();}
      }
      else if(!overflow)chunks.push(chunk);
    });
    child.stderr.on("data",(chunk:Buffer)=>{
      if(errSize<4096){const take=chunk.subarray(0,4096-errSize);errChunks.push(take);errSize+=take.length;}
    });
    child.stdin.on("error",()=>{});
    child.once("error",error=>{spawnError=error;});
    child.once("close",code=>resolve({
      code,
      stdout:Buffer.concat(chunks).toString("utf8"),
      stderr:Buffer.concat(errChunks).toString("utf8"),
      overflow,
      ...(spawnError?{spawnError}:{})
    }));
    child.stdin.end(input);
  });
}

export async function runPipe(program:string,args:string[],input:string,signal:AbortSignal,max=1024*1024):Promise<string> {
  const result=await runPipeResult(program,args,input,signal,max);
  if(result.overflow)throw new PipeError("Response too large",result.code,result.stderr);
  if(result.spawnError)throw new PipeError(result.spawnError.message||"Process unavailable",result.code,result.stderr,result.spawnError.code);
  if(result.code!==0)throw new PipeError(result.stdout.trim().startsWith("{")?result.stdout:"Peer or local helper unavailable",result.code,result.stderr);
  return result.stdout;
}
