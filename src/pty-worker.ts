// Runs inside the existing Windows job-object helper; its descendants remain
// owned by that job. Only the parent session manager supplies this protocol.
import {createInterface} from "node:readline";
import pty from "node-pty";
import {env,getTerminalEnv} from "./local.ts";
import {resolvePowerShell} from "./env.ts";
import {z} from "zod";
const shell=z.enum(["powershell","cmd"]);
const launch=z.strictObject({shell,command:z.string().optional(),cols:z.int().min(20).max(300),rows:z.int().min(5).max(100)});
const control=z.discriminatedUnion("type",[
  z.strictObject({type:z.literal("input"),text:z.string().max(250000)}),
  z.strictObject({type:z.literal("resize"),cols:z.int().min(20).max(300),rows:z.int().min(5).max(100)})
]);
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
      const a=launch.parse(request);
      const ps=a.shell==="powershell";
      const bin=ps?resolvePowerShell(env):env.ComSpec!;
      // Pass cmd.exe command strings verbatim on Windows so embedded quotes are not MSVCRT-escaped as \".
      const args=ps?["-NoLogo","-NoProfile",...(a.command?["-EncodedCommand",Buffer.from(a.command,"utf16le").toString("base64")]:[])]:
        a.command?'/D /Q /S /C "'+a.command+'"':["/D","/Q"];
      terminal=pty.spawn(bin,args,{cwd:process.cwd(),env:{...getTerminalEnv(),TERM:"xterm-256color"},name:"xterm-256color",cols:a.cols,rows:a.rows,useConpty:true});
      terminal.onData(data=>{if(!ended)process.stdout.write(data);});
      terminal.onExit(({exitCode})=>{
        if(ended)return;
        ended=true;
        rl.close();process.stdin.pause();
        process.stdout.write("",()=>process.exit(exitCode??1));
      });
      return;
    }
    const a=control.parse(request);
    if(a.type==="input")terminal.write(a.text.replace(/\r?\n/g,"\r"));
    else terminal.resize(a.cols,a.rows);
  }catch{fail();}
});
rl.on("close",()=>{if(!ended)fail();});
process.stdin.on("error",fail);
