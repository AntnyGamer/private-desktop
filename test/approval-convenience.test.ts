import {test} from "node:test";
import assert from "node:assert/strict";
import {needsReview,needsOutputReview,recoverWithoutReview} from "../src/desktop.ts";
import {BrowserSessions} from "../src/browser.ts";
import {startBridge,localHeader} from "../src/bridge.ts";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";

test("output approvals are reused only for the matching consent scope",()=>{
  const base={name:"read_process_output",trusted:false,external:true,reviewOutput:true,combined:false,sharedSession:false,outputGrant:false,publicFetchCombined:false,image:false,screenshotGrant:false};
  assert.equal(needsOutputReview(base),true);
  assert.equal(needsOutputReview({...base,outputGrant:true}),false);
  assert.equal(needsOutputReview({...base,sharedSession:true,reviewOutput:false}),true);
  assert.equal(needsOutputReview({...base,name:"device_call",outputGrant:true}),true);
  assert.equal(needsOutputReview({...base,name:"read_url",publicFetchCombined:true}),false);
  assert.equal(needsOutputReview({...base,name:"read_url",reviewOutput:false}),true);
  assert.equal(needsOutputReview({...base,name:"read_binary",outputGrant:true,external:false,trusted:true}),true);
  assert.equal(needsOutputReview({...base,name:"read_image",external:false,image:true,screenshotGrant:true}),true);
  assert.equal(needsOutputReview({...base,name:"render_pdf_page",external:false,image:true,screenshotGrant:true}),true);
  assert.equal(needsOutputReview({...base,name:"browser_screenshot",external:false,image:true}),true);
  assert.equal(needsOutputReview({...base,name:"browser_screenshot",external:false,image:true,screenshotGrant:true}),false);
  for(const name of ["browser_open","browser_click","browser_fill","delete_file","write_binary","kill_process","set_config_value","shutdown","edit_macro_spreadsheet","edit_legacy_spreadsheet"])
    assert.equal(needsReview(name,false,true,true,false),true);
  for(const name of ["start_process","send_input","interact_with_process","read_url","device_call","device_status"])
    assert.equal(needsReview(name,false,true,false,true),true);
});
test("result recovery only reuses a completed local operation's existing cached result",()=>{
  for(const name of ["read_file","edit_files","start_process","send_input","interact_with_process","read_process_output","delete_file"])
    assert.equal(recoverWithoutReview(name,"returned",true,true),true);
  for(const name of ["device_call","device_status","read_url","browser_click","unknown_tool"])
    assert.equal(recoverWithoutReview(name,"returned",true,true),false);
  assert.equal(recoverWithoutReview("start_process","refused_or_failed",true,true),false);
  assert.equal(recoverWithoutReview("start_process","requested",true,true),false);
  assert.equal(recoverWithoutReview("device_call","returned",false,true),true);
  assert.equal(recoverWithoutReview("device_call","returned",true,false),true);
});
test("screenshot consent is opt-in, isolated to a single browser session, and revoked on close",async t=>{
  const origin="https://fixture.invalid";
  const manager=new BrowserSessions({origin,html:'<title>Approval fixture</title><h1>Ordinary page</h1><a href="/next">Next</a><a href="/private?token=sample">Query link</a><a href="/next#part">Fragment link</a><a href="https://example.com/">External</a>'});
  t.after(()=>manager.shutdown());
  const signal=AbortSignal.timeout(30000);
  const a=await manager.open(origin+"/",[],true,signal);
  assert.equal(a.shareScreenshots,false);
  assert.equal(manager.canShareScreenshot(a.browser),false);
  await manager.close(a.browser);
  const b=await manager.open(origin+"/",[],true,signal,true);
  assert.equal(b.shareScreenshots,true);
  assert.equal(manager.canShareScreenshot(b.browser),true);
  assert.equal(manager.canShareScreenshot(a.browser),false);
  const snap=await manager.snapshot(b.browser,0,8000,0,30,signal);
  const links=snap.elements as {label:string;navigationUrl?:string}[];
  assert.equal(links.find(x=>x.label==="Next")?.navigationUrl,origin+"/next");
  for(const label of ["Query link","Fragment link","External"])assert.equal(links.find(x=>x.label===label)?.navigationUrl,undefined);
  await manager.navigate(b.browser,origin+"/next",signal);
  assert.equal(manager.canShareScreenshot(b.browser),true);
  await manager.screenshot(b.browser,signal);
  const closed=await Promise.all([manager.close(b.browser),manager.close(b.browser)]);
  assert.ok(closed.every(x=>x.closed));
  assert.equal(manager.canShareScreenshot(b.browser),false);
  const c=await manager.open(origin+"/",[],true,signal);
  assert.equal(manager.canShareScreenshot(c.browser),false);
  assert.equal(manager.canShareScreenshot(b.browser),false);
});
test("routine diagnostics and metadata/result recovery use no local dialog",async t=>{
  const events:string[]=[];
  const bridge=await startBridge(e=>events.push(e),"routine");
  const client=new Client({name:"approval-recovery",version:"1"});
  t.after(async()=>{await client.close();await bridge.stop();});
  await client.connect(new StreamableHTTPClientTransport(bridge.url,{requestInit:{headers:{[localHeader]:bridge.secret}}}));
  const result=await client.callTool({name:"system_info",arguments:{}});
  assert.ok(!result.isError);
  const id=result._meta?.call_id;
  const recovered=await client.callTool({name:"get_tool_result",arguments:{id}});
  assert.ok(!recovered.isError);
  const data=JSON.parse((recovered.content as {text:string}[])[0]!.text);
  assert.deepEqual(data.result,JSON.parse((result.content as {text:string}[])[0]!.text));
  const meta=await client.callTool({name:"get_tool_result",arguments:{id,include_result:false}});
  assert.ok(!meta.isError);
  assert.equal(JSON.parse((meta.content as {text:string}[])[0]!.text).result,undefined);
  assert.equal(events.some(e=>e.includes("approval.waiting")),false);
});
