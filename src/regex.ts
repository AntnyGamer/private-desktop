import {spawn} from "node:child_process";
import {readFile,stat} from "node:fs/promises";
import {createHash} from "node:crypto";
import {join} from "node:path";
import {base,bundledRipgrepDir,env,reject} from "./local.ts";

const exe=join(bundledRipgrepDir,"rg.exe");
const expected="a140ac0ec5346e6aa59e13bdb09f001237632bafcede54c13b885e08efcecf64";
let verifiedStamp:string|undefined;
export async function verifyRipgrep(){
  const info=await stat(exe,{bigint:true}).catch(()=>null);
  if(!info||!info.isFile()){verifiedStamp=undefined;reject("Native regex search unavailable: install the verified bundled ripgrep release.");}
  const stamp=[info.dev,info.ino,info.size,info.mtimeNs,info.ctimeNs].join("-");
  if(verifiedStamp===stamp)return;
  const digest=await readFile(exe).then(b=>createHash("sha256").update(b).digest("hex")).catch(()=>null);
  if(digest!==expected){verifiedStamp=undefined;reject("Native regex search unavailable: install the verified bundled ripgrep release.");}
  verifiedStamp=stamp;
}
// The engine never receives filesystem paths, command fragments or a user-controlled
// flag. It searches only bytes already read by the guarded filesystem layer.
export async function regexMatches(data:Buffer,patterns:string[],caseSensitive:boolean,signal:AbortSignal,maxMatches=3001){
  signal.throwIfAborted();
  const args=["--no-config","--engine","default","--json","--text","--color","never","--max-count",String(maxMatches),"--regex-size-limit","2M","--dfa-size-limit","8M",caseSensitive?"--case-sensitive":"--ignore-case"];
  for(const pattern of patterns)args.push("--regexp="+pattern);
  args.push("--","-");
  const result=await new Promise<{code:number|null;data:string;failed:boolean;overflow:boolean}>(resolve=>{
    const child=spawn(exe,args,{env,cwd:base,windowsHide:true,signal:AbortSignal.any([signal,AbortSignal.timeout(10000)])});
    const chunks:Buffer[]=[];
    let size=0,failed=false,overflow=false;
    child.stdout.on("data",(b:Buffer)=>{
      size+=b.length;
      if(size>8*1024*1024){overflow=true;child.kill();}
      else if(!failed&&!overflow)chunks.push(b);
    });
    child.stderr.resume();
    child.stdin.on("error",()=>{});
    child.on("error",()=>{failed=true;});
    child.once("close",code=>resolve({code,data:Buffer.concat(chunks).toString("utf8"),failed,overflow}));
    child.stdin.end(data);
  });
  signal.throwIfAborted();
  if(result.failed||!result.overflow&&result.code!==0&&result.code!==1)reject("Regex search failed: invalid or unsupported Rust regex, process failure, or search resource limit.");
  // On overflow, retain only complete JSON records and explicitly mark the
  // file's result incomplete instead of losing the entire page of matches.
  const complete=result.overflow?result.data.slice(0,result.data.lastIndexOf("\n")+1):result.data;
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
