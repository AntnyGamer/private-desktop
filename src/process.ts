import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { base, env } from "./local.ts";

export interface PooledChild {
  child: ChildProcessWithoutNullStreams;
  dead: boolean;
  timer?: ReturnType<typeof setTimeout>;
}

export function setChildRef(child: ChildProcessWithoutNullStreams, active: boolean) {
  const fn = active ? "ref" : "unref";
  child[fn]();
  for (const stream of [child.stdin, child.stdout, child.stderr]) {
    (stream as { ref?: () => void; unref?: () => void })[fn]?.();
  }
}

export function createIdleChildPool<W extends PooledChild>(options: {
  maxIdle: number;
  idleMs: number;
  spawnWorker: () => W;
}) {
  const idle: W[] = [];
  let gen = 0;

  const destroy = (worker: W) => {
    worker.dead = true;
    if (worker.timer) { clearTimeout(worker.timer); worker.timer = undefined; }
    try { worker.child.stdin.end(); } catch {}
    try { if (worker.child.exitCode === null && worker.child.signalCode === null) worker.child.kill(); } catch {}
  };

  const isAlive = (worker: W) =>
    !worker.dead && worker.child.exitCode === null && worker.child.signalCode === null && worker.child.stdin.writable;

  const acquire = (): W => {
    while (idle.length) {
      const worker = idle.pop()!;
      if (worker.timer) { clearTimeout(worker.timer); worker.timer = undefined; }
      if (isAlive(worker)) {
        setChildRef(worker.child, true);
        return worker;
      }
      destroy(worker);
    }
    const worker = options.spawnWorker();
    worker.child.stderr.resume();
    worker.child.stdin.on("error", () => { worker.dead = true; });
    worker.child.on("error", () => { worker.dead = true; });
    worker.child.once("exit", () => { worker.dead = true; });
    return worker;
  };

  const park = (worker: W, expectedGen = gen) => {
    if (!isAlive(worker) || gen !== expectedGen || idle.length >= options.maxIdle) {
      destroy(worker);
      return;
    }
    worker.timer = setTimeout(() => {
      const idx = idle.indexOf(worker);
      if (idx >= 0) idle.splice(idx, 1);
      destroy(worker);
    }, options.idleMs);
    worker.timer.unref();
    setChildRef(worker.child, false);
    idle.push(worker);
  };

  const closeAll = () => {
    gen++;
    for (const worker of idle.splice(0)) destroy(worker);
  };

  return {
    generation: () => gen,
    canPark: (worker: W, expectedGen = gen) => isAlive(worker) && gen === expectedGen && idle.length < options.maxIdle,
    acquire,
    park,
    destroy,
    closeAll
  };
}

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
