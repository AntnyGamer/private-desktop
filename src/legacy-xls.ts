import {spawn} from "node:child_process";
import {mkdtemp,readFile,writeFile,rm,stat} from "node:fs/promises";
import {join,extname} from "node:path";
import {createHash} from "node:crypto";
import {base,env,policy,reject} from "./local.ts";
import {resolvePowerShell} from "./env.ts";
import {binary,putBinary} from "./files.ts";
import {runPipe} from "./peer.ts";
export async function editLegacyXls(path:string,sheet:string|undefined,range:string,rows:unknown[][],expected:string,signal:AbortSignal) {
  if(extname(path).toLowerCase()!==".xls")reject("Expected legacy XLS.");
  const cap=policy.editMiB*1024*1024;
  const {b}=await binary(path,0,cap,true,signal);
  if(createHash("sha256").update(b).digest("hex")!==expected)reject("File changed.");
  const dir=await mkdtemp(join(base,".runtime","legacy-xls-"));
  const temp=join(dir,"workbook.xls");
  try {
    await writeFile(temp,b,{flag:"wx"});
    await runPipe(join(base,".runtime","formats-env","Scripts","python.exe"),["-I",join(base,"src","legacy-xls-check.py"),temp],"",AbortSignal.any([signal,AbortSignal.timeout(8000)]),1000)
      .catch(()=>reject("Legacy workbook contains unsupported, encrypted, embedded, macro or external-link content. Original unchanged."));
    await new Promise<void>((resolve,fail)=>{
      const child=spawn(resolvePowerShell(env),["-NoLogo","-NoProfile","-NonInteractive","-File",join(base,"src","legacy-xls.ps1")],
        {cwd:base,env,windowsHide:true,signal:AbortSignal.any([signal,AbortSignal.timeout(40000)])});
      let stdout="";
      child.stdout.setEncoding("utf8");child.stdout.on("data",s=>{stdout+=s;if(stdout.length>4000){child.kill();fail(new Error("Output limit"));}});
      child.stderr.resume();child.stdin.on("error",()=>{});child.on("error",fail);
      child.on("close",code=>{if(code===0&&stdout.trim()==="ok")resolve();else fail(new Error("Excel edit unavailable"));});
      child.stdin.end(JSON.stringify({path:temp,sheet,range,rows}));
    }).catch(()=>reject("Legacy editing requires locally installed Excel and a non-macro, editable workbook. Original unchanged."));
    signal.throwIfAborted();
    if((await stat(temp)).size>cap)reject("Edited file exceeds limit.");
    return await putBinary(path,await readFile(temp),expected,signal);
  }finally{await rm(dir,{recursive:true,force:true}).catch(()=>{});}
}
