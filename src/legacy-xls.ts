import {mkdtemp,readFile,writeFile,rm,stat} from "node:fs/promises";
import {join,extname} from "node:path";
import {base,env,policy,reject} from "./local.ts";
import {resolvePowerShell} from "./env.ts";
import {binary,putBinary} from "./files.ts";
import {runPipe} from "./process.ts";
import {formatsPythonPath,sha256Hex} from "./runtime-config.ts";
export async function editLegacyXls(path:string,sheet:string|undefined,range:string,rows:unknown[][],expected:string,signal:AbortSignal,allowFormulas=false) {
  if(extname(path).toLowerCase()!==".xls")reject("Expected legacy XLS.");
  const cap=policy.editMiB*1024*1024;
  const {b}=await binary(path,0,cap,true,signal);
  if(sha256Hex(b)!==expected)reject("File changed.");
  const dir=await mkdtemp(join(base,".runtime","legacy-xls-"));
  const temp=join(dir,"workbook.xls");
  try {
    await writeFile(temp,b,{flag:"wx"});
    await runPipe(formatsPythonPath(base),["-I",join(base,"src","legacy-xls-check.py"),temp],"",AbortSignal.any([signal,AbortSignal.timeout(8000)]),1000)
      .catch(()=>reject("Legacy workbook contains unsupported, encrypted, embedded, macro or external-link content. Original unchanged."));
    const output=await runPipe(resolvePowerShell(env),["-NoLogo","-NoProfile","-NonInteractive","-File",join(base,"src","legacy-xls.ps1")],
      JSON.stringify({path:temp,sheet,range,rows,allowFormulas}),AbortSignal.any([signal,AbortSignal.timeout(40000)]),4000)
      .catch(()=>reject("Legacy editing requires locally installed Excel and a non-macro, editable workbook. Original unchanged."));
    if(output.trim()!=="ok")reject("Legacy editing requires locally installed Excel and a non-macro, editable workbook. Original unchanged.");
    signal.throwIfAborted();
    if((await stat(temp)).size>cap)reject("Edited file exceeds limit.");
    return await putBinary(path,await readFile(temp),expected,signal);
  }finally{await rm(dir,{recursive:true,force:true}).catch(()=>{});}
}
