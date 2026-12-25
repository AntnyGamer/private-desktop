import {test} from "node:test";
import assert from "node:assert/strict";
import {needsReview} from "../src/desktop.ts";
import {startBridge,localHeader} from "../src/bridge.ts";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
test("saved routine approvals remain restricted; one-session TRUST unchanged",()=>{
  assert.equal(needsReview("read_files",false,true,false,false),false);
  assert.equal(needsReview("write_file",false,true,false,false),false);
  assert.equal(needsReview("read_files",false,false,false,false),true);
  for(const name of ["start_process","send_input","read_process_output","device_call","device_status","read_url"])
    assert.equal(needsReview(name,false,true,false,true),true);
  for(const name of ["delete_file","write_binary","read_binary","kill_process","shutdown","set_config_value","get_tool_result"])
    assert.equal(needsReview(name,false,true,true,false),true);
  for(const removed of ["read_image","render_pdf_page","write_spreadsheet"])
    assert.equal(needsReview(removed,false,true,false,false),true);
  assert.equal(needsReview("new_unknown_tool",false,true,false,false),true);
  assert.equal(needsReview("start_process",true,false,false,true),false);
  assert.equal(needsReview("delete_file",true,false,true,false),true);
});
test("saved routine mode can connect and list workspace without a startup dialog",async t=>{
  const bridge=await startBridge(()=>{},"routine");
  const client=new Client({name:"routine-test",version:"1"});
  t.after(async()=>{await client.close();await bridge.stop();});
  await client.connect(new StreamableHTTPClientTransport(bridge.url,{requestInit:{headers:{[localHeader]:bridge.secret}}}));
  const res=await client.callTool({name:"get_config",arguments:{}});
  assert.ok(!res.isError);
  assert.equal(JSON.parse((res.content as {text:string}[])[0]!.text).mode,"routine");
  const files=await client.callTool({name:"list_directory",arguments:{path:"."}});
  assert.ok(!files.isError);
});
