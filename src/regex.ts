import {runPipeResult} from "./process.ts";
import {readFile,stat} from "node:fs/promises";
import {join} from "node:path";
import {bundledRipgrepDir,reject} from "./local.ts";
import {sha256Hex} from "./runtime-config.ts";

const exe=join(bundledRipgrepDir,"rg.exe");
const expected="a140ac0ec5346e6aa59e13bdb09f001237632bafcede54c13b885e08efcecf64";
let verifiedStamp:string|undefined;
export async function verifyRipgrep(){
  const info=await stat(exe,{bigint:true}).catch(()=>null);
  if(!info||!info.isFile()){verifiedStamp=undefined;reject("Native regex search unavailable: install the verified bundled ripgrep release.");}
  const stamp=[info.dev,info.ino,info.size,info.mtimeNs,info.ctimeNs].join("-");
  if(verifiedStamp===stamp)return;
  const digest=await readFile(exe).then(b=>sha256Hex(b)).catch(()=>null);
  if(digest!==expected){verifiedStamp=undefined;reject("Native regex search unavailable: install the verified bundled ripgrep release.");}
  verifiedStamp=stamp;
}
// The engine never receives filesystem paths, command fragments or a user-controlled
// flag. It searches only bytes already read by the guarded filesystem layer.
export async function regexMatches(data:Buffer,patterns:string[],caseSensitive:boolean,signal:AbortSignal,maxMatches:number){
  signal.throwIfAborted();
  const args=["--no-config","--engine","default","--json","--text","--color","never","--max-count",String(maxMatches),"--regex-size-limit","2M","--dfa-size-limit","8M",caseSensitive?"--case-sensitive":"--ignore-case"];
  for(const pattern of patterns)args.push("--regexp="+pattern);
  args.push("--","-");
  const result=await runPipeResult(exe,args,data,AbortSignal.any([signal,AbortSignal.timeout(10000)]),8*1024*1024);
  signal.throwIfAborted();
  if(result.spawnError||!result.overflow&&result.code!==0&&result.code!==1)reject("Regex search failed: invalid or unsupported Rust regex, process failure, or search resource limit.");
  // On overflow, retain only complete JSON records and explicitly mark the
  // file's result incomplete instead of losing the entire page of matches.
  const complete=result.overflow?result.stdout.slice(0,result.stdout.lastIndexOf("\n")+1):result.stdout;
  const rows:{line:number;column:number}[]=[];
  for(const line of complete.split("\n")){
    if(!line)continue;
    const row=JSON.parse(line);
    if(row.type!=="match")continue;
    const value=row.data;
    const text=value.lines.text;
    if(typeof text!=="string"||!Number.isInteger(value.line_number)||!value.submatches.length)continue;
    const first=value.submatches[0].start;
    let column:number;
    if(first===0){
      column=1;
    }else if(first<=text.length){
      let isAscii=true;
      for(let i=0;i<first;i++){if(text.charCodeAt(i)>=0x80){isAscii=false;break;}}
      column=isAscii?first+1:Buffer.from(text).subarray(0,first).toString("utf8").length+1;
    }else{
      column=Buffer.from(text).subarray(0,first).toString("utf8").length+1;
    }
    rows.push({line:value.line_number,column});
  }
  return {rows,truncated:result.overflow};
}
