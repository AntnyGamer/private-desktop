import {test} from "node:test";
import assert from "node:assert/strict";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {desktop} from "../src/desktop.ts";
import {consoleMessage,serverIcon} from "../src/presentation.ts";
import pkg from "../package.json" with { type: "json" };

test("all desktop tools advertise readable titles and bounded invocation status messages",async t=>{
  const app=desktop(()=>{},false,undefined,true);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"presentation-check",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();});
  await server.connect(b);await client.connect(a);
  const info=client.getServerVersion();
  assert.equal(info?.title,"Private Desktop");
  assert.equal(info?.version,pkg.version);
  for(const name of ["get_config","get_capabilities"]){
    const reply=await client.callTool({name,arguments:{}});
    assert.ok(!reply.isError);
    assert.equal(JSON.parse((reply.content as {text:string}[])[0]!.text).version,pkg.version);
  }
  assert.deepEqual(info?.icons,[serverIcon]);
  const png=Buffer.from(serverIcon.src.split(",")[1]!,"base64");
  assert.equal(png.subarray(0,8).toString("hex"),"89504e470d0a1a0a");
  assert.equal(png.readUInt32BE(16),128);
  assert.equal(png.readUInt32BE(20),128);
  const {tools}=await client.listTools();
  assert.equal(tools.length,74);
  const marked:Record<string,string>={delete_file:"⚠️",kill_process:"⚠️",browser_resume:"🔐",shutdown:"🔌"};
  for(const tool of tools){
    assert.match(tool.title??"",/^[A-Z][ -~]+$/,tool.name);
    for(const key of ["openai/toolInvocation/invoking","openai/toolInvocation/invoked"]){
      const value=tool._meta?.[key];
      assert.equal(typeof value,"string",tool.name+" "+key);
      const marker=key.endsWith("/invoking")?marked[tool.name]:undefined;
      if(marker) assert.ok((value as string).startsWith(marker+" "),tool.name);
      assert.doesNotMatch((value as string).slice(marker?.length??0),/\p{Extended_Pictographic}/u,tool.name);
      assert.ok((value as string).length<=64,tool.name+" "+key);
    }
  }
  assert.equal(new Set(tools.map(x=>x.name)).size,74);
});

test("console summarizes routine calls while preserving approvals and failure details",()=>{
  for(const stage of ["requested","approval.not_required","approval.shown","approval.granted","execution.started","execution.completed"])
    assert.equal(consoleMessage("tool.read_file."+stage+" | call=sample"),undefined);
  assert.equal(consoleMessage("initialize"),undefined);
  assert.equal(consoleMessage("tools/list"),undefined);
  assert.equal(consoleMessage("tool.read_file.returned | call=sample | elapsed=28ms"),"Read file completed (28ms).");
  assert.match(consoleMessage("tool.browser_open.approval.waiting | phase=request")!,/^🔐 .*approval/);
  assert.match(consoleMessage("tool.read_binary.approval.waiting | phase=output")!,/^🔐 .*review the output/);
  const failed="tool.browser_open.failed | call=sample | reason=execution_timeout";
  assert.equal(consoleMessage(failed),"⚠️ "+failed);
  assert.equal(consoleMessage("tunnel.ready","Tunnel client reports ready."),"✅ Tunnel client reports ready.");
  assert.equal(consoleMessage("doctor.failed | Preflight failed"),"⚠️ doctor.failed | Preflight failed");
  assert.equal(consoleMessage("doctor.passed","Preflight passed."),"Preflight passed.");
  assert.equal(consoleMessage("tunnel.reconnecting | delay_ms=4000"),"tunnel.reconnecting | delay_ms=4000");
});
