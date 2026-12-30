// Runs inside the existing Windows job-object helper; its descendants remain
// owned by that job. Only the parent session manager supplies this protocol.
// Zero zod/local/env imports here: sessions.ts already supplies the sanitized
// terminal environment and resolved shell executable path.
import {createInterface} from "node:readline";
import {join} from "node:path";
import pty from "node-pty";

function isStrictKeys(obj:unknown, allowed:readonly string[]):obj is Record<string,unknown>{
  if(!obj||typeof obj!=="object"||Array.isArray(obj))return false;
  for(const k of Object.keys(obj))if(!allowed.includes(k))return false;
  return true;
}
function isDim(value:unknown,min:number,max:number):value is number{
  return typeof value==="number"&&Number.isInteger(value)&&value>=min&&value<=max;
}
function parseLaunch(raw:unknown){
  if(!isStrictKeys(raw,["shell","command","cols","rows","bin"]))throw new Error("Invalid launch");
  const {shell,command,cols,rows,bin}=raw;
  if(shell!=="powershell"&&shell!=="cmd")throw new Error("Invalid shell");
  if(command!==undefined&&typeof command!=="string")throw new Error("Invalid command");
  if(bin!==undefined&&typeof bin!=="string")throw new Error("Invalid binary");
  if(!isDim(cols,20,300)||!isDim(rows,5,100))throw new Error("Invalid dimensions");
  return {shell,command,cols,rows,bin};
}
function parseControl(raw:unknown){
  if(!raw||typeof raw!=="object"||Array.isArray(raw))throw new Error("Invalid control");
  const obj=raw as Record<string,unknown>;
  if(obj.type==="input"){
    if(!isStrictKeys(obj,["type","text"])||typeof obj.text!=="string"||obj.text.length>250000)throw new Error("Invalid input");
    return {type:"input" as const,text:obj.text};
  }
  if(obj.type==="resize"){
    if(!isStrictKeys(obj,["type","cols","rows"])||!isDim(obj.cols,20,300)||!isDim(obj.rows,5,100))throw new Error("Invalid resize");
    return {type:"resize" as const,cols:obj.cols,rows:obj.rows};
  }
  throw new Error("Invalid control type");
}
const rl=createInterface({input:process.stdin,crlfDelay:Infinity});
let terminal:import("node-pty").IPty|undefined,ended=false;
function fail(){
  if(ended)return;
  ended=true;
  try{terminal?.kill();}catch{}
  process.stderr.write("[Native terminal worker failed]\n",()=>process.exit(125));
}
rl.on("line",line=>{
  try{
    const request=JSON.parse(line);
    if(!terminal){
      const a=parseLaunch(request);
      const ps=a.shell==="powershell";
      const bin=a.bin??(ps?join(process.env.ProgramFiles||"C:\\Program Files","PowerShell","7","pwsh.exe"):(process.env.ComSpec||join(process.env.SystemRoot||"C:\\Windows","System32","cmd.exe")));
      // Pass cmd.exe command strings verbatim on Windows so embedded quotes are not MSVCRT-escaped as \".
      const args=ps?["-NoLogo","-NoProfile",...(a.command?["-EncodedCommand",Buffer.from(a.command,"utf16le").toString("base64")]:[])]:
        a.command?'/D /Q /S /C "'+a.command+'"':["/D","/Q"];
      terminal=pty.spawn(bin,args,{cwd:process.cwd(),env:{...process.env,TERM:"xterm-256color"},name:"xterm-256color",cols:a.cols,rows:a.rows,useConpty:true});
      terminal.onData(data=>{if(!ended)process.stdout.write(data);});
      terminal.onExit(({exitCode})=>{
        if(ended)return;
        ended=true;
        rl.close();process.stdin.pause();
        process.stdout.write("",()=>process.exit(exitCode??1));
      });
      return;
    }
    const a=parseControl(request);
    if(a.type==="input")terminal.write(a.text.replace(/\r?\n/g,"\r"));
    else terminal.resize(a.cols,a.rows);
  }catch{fail();}
});
rl.on("close",()=>{if(!ended)fail();});
process.stdin.on("error",fail);
process.stdout.on("error",fail);
