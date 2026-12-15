import {test} from "node:test";
import assert from "node:assert/strict";
import {Sessions} from "../src/sessions.ts";
import {startBridge,localHeader} from "../src/bridge.ts";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";

test("native ConPTY launches an actual interactive PowerShell and accepts input",async t=>{
  const s=new Sessions();t.after(()=>s.close());
  const signal=AbortSignal.timeout(30000);
  const result=await s.start("powershell",undefined,undefined,5000,signal,"prompt",false,undefined,"native",100,30);
  assert.equal(result.terminal,"native");
  assert.equal(result.done,false,result.output);
  assert.equal((await s.resize(result.session,110,35,signal)).requested,true);
  const response=await s.input(result.session,"Write-Output 'NATIVE-PTY-VERIFIED'; exit 0\r",false,10000,signal,true,"exit");
  assert.match(response.output,/NATIVE-PTY-VERIFIED/);
  assert.equal(response.done,true,response.output);
  assert.equal(response.exit,0);
  assert.equal(s.canShare(result.session,response.returnedFrom),true);
  if(response.returnedFrom>0)assert.equal(s.canShare(result.session,response.returnedFrom-1),false);
});
test("owned session stop is routine without removing arbitrary-process approvals",async t=>{
  const events:string[]=[];
  const bridge=await startBridge(e=>events.push(e),"routine");
  const client=new Client({name:"owned-stop",version:"1"});
  t.after(async()=>{await client.close();await bridge.stop();});
  await client.connect(new StreamableHTTPClientTransport(bridge.url,{requestInit:{headers:{[localHeader]:bridge.secret}}}));
  const res=await client.callTool({name:"stop_process",arguments:{session:"00000000-0000-4000-8000-000000000000"}});
  assert.ok(res.isError);
  assert.match((res.content as {text:string}[])[0]!.text,/Unknown or expired session/);
  assert.equal(events.some(e=>e.includes("approval.waiting")),false);
});
