// This process runs as the authenticated SSH user on the target PC.
import {readFile} from "node:fs/promises";
import {descriptor,unprotect} from "./peer.ts";
import {z} from "zod";
import pkg from "../package.json" with {type:"json"};
const inputSchema=z.union([z.strictObject({status:z.literal(true)}),z.strictObject({
  tool:z.string().regex(/^[a-z][a-z0-9_]{0,70}$/).refine(n=>!["device_call","device_status","list_devices"].includes(n)),
  args:z.record(z.string(),z.unknown())
})]);
try{
  process.stdin.setEncoding("utf8");
  let input="";for await(const chunk of process.stdin){input+=chunk;if(Buffer.byteLength(input)>480000)throw new Error("Input too large");}
  const req=inputSchema.parse(JSON.parse(input));
  const endpoint=z.strictObject({url:z.string().regex(/^http:\/\/127\.0\.0\.1:[0-9]{1,5}\/mcp$/),secret:z.string().regex(/^[A-Za-z0-9_-]{43}$/)})
    .parse(JSON.parse(await unprotect(await readFile(descriptor,"utf8"),AbortSignal.timeout(3000))));
  const body="status" in req?{jsonrpc:"2.0",id:1,method:"tools/list",params:{}}:
    {jsonrpc:"2.0",id:1,method:"tools/call",params:{name:req.tool,arguments:req.args}};
  const response=await fetch(endpoint.url,{method:"POST",headers:{"Content-Type":"application/json","Accept":"application/json, text/event-stream","X-Private-PC":endpoint.secret},body:JSON.stringify(body),signal:AbortSignal.timeout(90000),redirect:"error"});
  if(!response.ok)throw new Error("Peer request failed");
  const reader=response.body!.getReader();let size=0;const chunks:Uint8Array[]=[];
  while(true){const {value,done}=await reader.read();if(done)break;size+=value.length;if(size>950000){await reader.cancel();throw new Error("Response too large");}chunks.push(value);}
  const result=JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if("status" in req){
    if(!Array.isArray(result.result?.tools))throw new Error("Invalid tool list");
    console.log(JSON.stringify({version:pkg.version,tools:result.result.tools.map((t:any)=>t.name)}));
  }else console.log(JSON.stringify(result));
}catch{console.log(JSON.stringify({error:"Peer not running, refused, or request unavailable."}));process.exitCode=1;}
