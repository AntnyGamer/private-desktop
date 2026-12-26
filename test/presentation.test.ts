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
  for(const include_capabilities of [false,true]){
    const reply=await client.callTool({name:"get_config",arguments:{include_capabilities,include_stats:include_capabilities}});
    assert.ok(!reply.isError);
    const config=JSON.parse((reply.content as {text:string}[])[0]!.text);
    assert.equal(config.version,pkg.version);
    assert.equal(!!config.capabilities,include_capabilities);
    assert.equal(!!config.stats,include_capabilities);
  }
  const active=await client.callTool({name:"list_active",arguments:{}});
  assert.ok(!active.isError);
  const activeData=JSON.parse((active.content as {text:string}[])[0]!.text);
  assert.deepEqual(activeData.sessions,[]);
  assert.deepEqual(activeData.searches,[]);
  assert.deepEqual(activeData.browser,[]);
  assert.deepEqual(info?.icons,[serverIcon]);
  const png=Buffer.from(serverIcon.src.split(",")[1]!,"base64");
  assert.equal(png.subarray(0,8).toString("hex"),"89504e470d0a1a0a");
  const {tools}=await client.listTools();
  for(const tool of tools){
    assert.ok(tool.title?.trim(),tool.name);
    for(const key of ["openai/toolInvocation/invoking","openai/toolInvocation/invoked"]){
      const value=tool._meta?.[key];
      assert.equal(typeof value,"string",tool.name+" "+key);
      assert.ok((value as string).trim().length>0 && (value as string).length<=64,tool.name+" "+key);
    }
  }
  assert.equal(new Set(tools.map(x=>x.name)).size,tools.length);
});

test("console summarizes routine calls while preserving approvals and failure details",()=>{
  for(const stage of ["requested","approval.not_required","approval.granted","execution.started","execution.completed"])
    assert.equal(consoleMessage("tool.read_file."+stage+" | call=sample"),undefined);
  assert.equal(consoleMessage("initialize"),undefined);
  assert.equal(consoleMessage("tools/list"),undefined);
  assert.match(consoleMessage("tool.read_file.returned | call=sample | elapsed=28ms")!,/28ms/);
  assert.match(consoleMessage("tool.browser_open.approval.waiting | phase=request")!,/approval/i);
  assert.match(consoleMessage("tool.read_binary.approval.waiting | phase=output")!,/output/i);
  const failed="tool.browser_open.failed | call=sample | reason=execution_timeout";
  assert.ok(consoleMessage(failed)?.includes(failed));
  assert.match(consoleMessage("tunnel.ready","Tunnel client reports ready.")!,/Tunnel client reports ready\./);
  assert.match(consoleMessage("doctor.failed | Preflight failed")!,/Preflight failed/);
  assert.equal(consoleMessage("tunnel.reconnecting | delay_ms=4000"),"tunnel.reconnecting | delay_ms=4000");
});
