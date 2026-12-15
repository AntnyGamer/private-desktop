import {test} from "node:test";
import assert from "node:assert/strict";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {desktop} from "../src/desktop.ts";
import {consoleSymbol,serverIcon} from "../src/presentation.ts";

test("all desktop tools advertise readable titles and bounded invocation status messages",async t=>{
  const app=desktop(()=>{},false,undefined,true);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"presentation-check",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();});
  await server.connect(b);await client.connect(a);
  const info=client.getServerVersion();
  assert.equal(info?.title,"Private Desktop");
  assert.deepEqual(info?.icons,[serverIcon]);
  const png=Buffer.from(serverIcon.src.split(",")[1]!,"base64");
  assert.equal(png.subarray(0,8).toString("hex"),"89504e470d0a1a0a");
  assert.equal(png.readUInt32BE(16),128);
  assert.equal(png.readUInt32BE(20),128);
  const {tools}=await client.listTools();
  assert.equal(tools.length,73);
  for(const tool of tools){
    assert.match(tool.title??"",/[^\x00-\x7f]/,tool.name);
    for(const key of ["openai/toolInvocation/invoking","openai/toolInvocation/invoked"]){
      const value=tool._meta?.[key];
      assert.equal(typeof value,"string",tool.name+" "+key);
      assert.ok((value as string).length<=64,tool.name+" "+key);
    }
  }
  assert.equal(new Set(tools.map(x=>x.name)).size,73);
  assert.equal(consoleSymbol("tool.browser_open.failed | call=sample"),"⚠️");
  assert.equal(consoleSymbol("tool.browser_open.approval.waiting | call=sample"),"🔐");
  assert.equal(consoleSymbol("tool.browser_open.returned | call=sample"),"✅");
});
