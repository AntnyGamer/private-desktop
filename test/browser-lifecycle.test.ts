import {test} from "node:test";
import assert from "node:assert/strict";
import {once} from "node:events";
import {setTimeout as pause} from "node:timers/promises";
import {Client} from "@modelcontextprotocol/client";
import {InMemoryTransport} from "@modelcontextprotocol/client";
import {desktop} from "../src/desktop.ts";
import {BrowserSessions} from "../src/browser.ts";
import {reviewedCall,showReview} from "./review-client.ts";
import {reviewMs} from "../src/terminal-review.ts";
import {policy} from "../src/local.ts";

const origin="https://fixture.invalid";
const html='<title>Lifecycle fixture</title><h1>Fixture</h1><button onclick="this.innerText=\'Clicked\'">Test button</button><a href="/next">Next</a>';
const body=(result:any)=>JSON.parse(result.content[0].text);

test("isolated browser opens automatically in routine while click review remains enforced",async t=>{
  const browsers=new BrowserSessions({origin,html});
  const events:string[]=[];
  const app=desktop(e=>events.push(e),false,undefined,true,browsers);
  const approvals=()=>events.filter(e=>e.includes("approval.waiting")).length;
  const [clientTransport,serverTransport]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"lifecycle-test",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();});
  await server.connect(serverTransport);await client.connect(clientTransport);
  const opened=await client.callTool({name:"browser_open",arguments:{url:origin+"/",headless:true}});
  assert.ok(!opened.isError,JSON.stringify(opened.content));
  assert.equal(approvals(),0);
  const {browser}=body(opened);
  assert.equal(body(await client.callTool({name:"list_active",arguments:{kind:"browser"}})).browser[0].browser,browser);
  const snap=body(await client.callTool({name:"browser_snapshot",arguments:{browser}}));
  assert.match(snap.text,/Fixture/);
  const shot=await client.callTool({name:"browser_screenshot",arguments:{browser}});
  assert.ok(!shot.isError);
  assert.equal(approvals(),0);
  assert.ok((shot.content as {type:string}[]).some(x=>x.type==="image"));
  const button=snap.elements.find((x:any)=>x.label==="Test button");
  const stale=await client.callTool({name:"browser_action",arguments:{action:"click",browser,snapshot:snap.snapshot,ref:"00000000-0000-4000-8000-000000000000",page_url:snap.url,label:"Test button"}});
  assert.ok(stale.isError);
  assert.equal(body(stale).operationMayHaveRun,false);
  assert.equal(approvals(),0);
  const savedAutoBrowser=policy.autoBrowserActions;
  policy.autoBrowserActions=false;
  t.after(()=>{policy.autoBrowserActions=savedAutoBrowser;});
  const clicked=await reviewedCall(client,()=>"allow")("browser_action",{action:"click",browser,snapshot:snap.snapshot,ref:button.ref,page_url:snap.url,label:button.label});
  assert.ok(!clicked.isError,JSON.stringify(clicked.content));assert.equal(approvals(),1);
  assert.match(body(await client.callTool({name:"browser_snapshot",arguments:{browser}})).text,/Clicked/);
  const duplicate=await client.callTool({name:"browser_open",arguments:{url:origin+"/",headless:true}});
  assert.ok(duplicate.isError);
  assert.equal(approvals(),1,"A duplicate browser request must not show another approval.");
  assert.equal(body(duplicate).operationMayHaveRun,false);
  assert.equal(browsers.list().length,1);
  assert.equal(body(await client.callTool({name:"browser_close",arguments:{browser}})).closed,true);
  assert.deepEqual(browsers.list(),[]);
});

test("rejected and expired approval requests never start execution in review mode",async t=>{
  const browsers=new BrowserSessions({origin,html});
  const events:string[]=[];
  const app=desktop(e=>events.push(e),false,undefined,false,browsers);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"approval-test",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();});
  await server.connect(b);await client.connect(a);
  t.mock.timers.enable({apis:["Date","setTimeout"],now:Date.now()});
  for(const reason of ["declined","expired","cancelled"]){
    const queued=await client.callTool({name:"browser_open",arguments:{url:origin+"/",headless:true}});
    const {id,proof}=await showReview(client,queued);
    if(reason==="expired")t.mock.timers.tick(reviewMs+1);
    if(reason==="declined")await client.callTool({name:"terminal_review_decision",arguments:{id,proof,choice:"deny"}});
    if(reason==="cancelled")await client.callTool({name:"cancel_review",arguments:{id}});
    const result=await client.callTool({name:"get_tool_result",arguments:{id}});
    assert.equal(body(result).failureCode,"approval_"+reason);
    assert.equal(body(result).operationMayHaveRun,false);
    assert.ok((await client.callTool({name:"terminal_review_decision",arguments:{id,proof,choice:"allow"}})).isError);
    assert.deepEqual(browsers.list(),[]);
  }
  const cmd=await reviewedCall(client,()=>"deny")("start_process",{shell:"powershell",command:"Write-Output 17"});
  assert.equal(body(cmd).failureCode,"approval_declined");
  assert.equal(body(cmd).operationMayHaveRun,false);
  assert.ok(!events.some(e=>/^tool\.(browser_open|start_process)\.execution\.started/.test(e)));
});

test("cancelled initialization cleans up and permits a fresh browser session",async t=>{
  const browsers=new BrowserSessions({origin,html});
  t.after(()=>browsers.shutdown());
  const controller=new AbortController();
  const opening=browsers.open(origin+"/",[],true,controller.signal);
  controller.abort();
  await assert.rejects(opening);
  assert.deepEqual(browsers.list(),[]);
  const reopened=await browsers.open(origin+"/",[],true,AbortSignal.timeout(20000));
  assert.equal(browsers.list()[0]?.browser,reopened.browser);
});

test("Edge executable discovery works without Program Files or HOMEDRIVE environment variables",async()=>{
  const {installedEdgeExecutable}=await import("../src/browser.ts");
  const {stat}=await import("node:fs/promises");
  const executable=await installedEdgeExecutable({SystemRoot:process.env.SystemRoot??"C:\\Windows"});
  assert.match(executable,/[\\/]msedge\.exe$/i);
  assert.ok((await stat(executable)).isFile());
});

test("shutdown during initialization awaits cancellation and leaves no active session",async()=>{
  const browsers=new BrowserSessions({origin,html});
  const opening=browsers.open(origin+"/",[],true,AbortSignal.timeout(20000));
  const outcome=assert.rejects(opening);
  await browsers.shutdown();
  await outcome;
  assert.deepEqual(browsers.list(),[]);
  await assert.rejects(()=>browsers.open(origin+"/",[],true,AbortSignal.timeout(1000)),/active, opening or closing/);
});

test("routine terminal metadata polls and invalid requests need no approval, but new text still does",async t=>{
  const events:string[]=[];
  const reviewActions:string[]=[];
  const app=desktop(e=>events.push(e),false,undefined,true);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"terminal-consent",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();});
  await server.connect(b);await client.connect(a);
  const call=reviewedCall(client,action=>{reviewActions.push(action);return "allow";});
  const invalid="00000000-0000-4000-8000-000000000000";
  for(const [name,args] of [
    ["send_input",{session:invalid,text:"hello"}],
    ["read_process_output",{session:invalid}],
    ["get_tool_result",{id:invalid}],
    ["browser_open",{url:"http://example.com"}]
  ] as const){
    const result=await call(name,args);
    assert.ok(result.isError);
    assert.equal(body(result).operationMayHaveRun,false);
  }
  assert.equal(reviewActions.length,0);
  const opened=await call("start_process",{shell:"powershell",command:"Write-Output 'sample output'",wait_for:"exit",wait_ms:5000,share_text_output:false});
  assert.ok(!opened.isError,JSON.stringify(opened.content));
  const data=body(opened);
  assert.equal(data.done,true);
  assert.match(data.output,/sample output/);
  const before=reviewActions.length;
  const empty=await call("read_process_output",{session:data.session,cursor:data.next,wait_ms:0});
  assert.ok(!empty.isError);
  assert.equal(body(empty).output,"");
  assert.equal(reviewActions.length,before);
  const output=await call("read_process_output",{session:data.session,cursor:0,wait_ms:0});
  assert.ok(!output.isError);
  assert.match(body(output).output,/sample output/);
  assert.equal(reviewActions.length,before+1);
  assert.match(reviewActions.at(-1)!,/^Share the result/);
});

test("readonly browser fields are not advertised as editable and reject fill requests",async t=>{
  const browsers=new BrowserSessions({origin,html:'<label for="locked">Locked</label><input id="locked" readonly><label for="aria">ARIA locked</label><input id="aria" aria-readonly="true"><label for="ordinary">Ordinary</label><input id="ordinary">'});
  t.after(()=>browsers.shutdown());
  const signal=AbortSignal.timeout(20000);
  const opened=await browsers.open(origin+"/",[],true,signal);
  const snap=await browsers.snapshot(opened.browser,0,8000,0,30,signal);
  const fields=snap.elements as {label:string;ref:string;editable:boolean}[];
  for(const name of ["Locked","ARIA locked"]){
    const field=fields.find(x=>x.label===name)!;
    assert.equal(field.editable,false);
    assert.throws(()=>browsers.validateAction(opened.browser,snap.snapshot,field.ref,snap.url,field.label,"fill","test"),/ordinary text fields/);
  }
  const ordinary=fields.find(x=>x.label==="Ordinary")!;
  assert.equal(ordinary.editable,true);
  await browsers.action(opened.browser,snap.snapshot,ordinary.ref,snap.url,ordinary.label,"fill","sample",signal);
});

test("visible sign-in handoff blocks remote access until separate ChatGPT approval",async t=>{
  const fixture='<h1>Local sign-in fixture</h1><p id="result">Pending</p><script>fetch("/authenticate",{method:"POST",body:"disposable-test"}).then(r=>document.getElementById("result").textContent=r.ok?"Local form request succeeded":"Blocked").catch(()=>document.getElementById("result").textContent="Blocked")</script>';
  const browsers=new BrowserSessions({origin,html:fixture});
  const reviews:string[]=[];
  let denyResume=true;
  const app=desktop(()=>{},false,undefined,true,browsers);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"manual-sign-in-test",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();});
  await server.connect(b);await client.connect(a);
  const call=reviewedCall(client,action=>{reviews.push(action);return action.includes("browser_resume")&&denyResume?"deny":"allow";});
  const invalid=await call("browser_open",{url:origin+"/",manual_sign_in:true,headless:true});
  assert.ok(invalid.isError);
  assert.equal(reviews.length,0);
  const opened=await call("browser_open",{url:origin+"/",manual_sign_in:true,share_screenshots:true});
  assert.ok(!opened.isError,JSON.stringify(opened.content));
  const {browser,manualSignIn}=body(opened);
  assert.equal(manualSignIn,true);
  assert.equal(body(opened).shareScreenshots,false);
  assert.equal(body(await call("list_active",{kind:"browser"})).browser[0].manualSignIn,true);
  assert.equal(browsers.canShareScreenshot(browser),false);
  for(const [name,args] of [
    ["browser_snapshot",{browser}],
    ["browser_screenshot",{browser}],
    ["browser_navigate",{browser,url:origin+"/other"}],
    ["browser_scroll",{browser,pixels:100}]
  ] as const){
    const result=await call(name,args);
    assert.ok(result.isError,name);
    assert.match(body(result).error,/Manual sign-in is in progress/);
  }
  assert.equal(reviews.length,0);
  const rejected=await call("browser_resume",{browser});
  assert.equal(body(rejected).failureCode,"approval_declined");
  assert.equal(body(await call("list_active",{kind:"browser"})).browser[0].manualSignIn,true);
  // Allow the fixture's on-load fetch("/authenticate") to complete before browser_resume ends handoff access.
  await pause(1000);
  denyResume=false;
  const resumed=await call("browser_resume",{browser});
  assert.ok(!resumed.isError,JSON.stringify(resumed.content));
  assert.equal(body(resumed).manualSignIn,false);
  assert.equal(browsers.canShareScreenshot(browser),true);
  const snap=body(await call("browser_snapshot",{browser}));
  assert.match(snap.text,/Local form request succeeded/);
  const nav=await call("browser_navigate",{browser,url:origin+"/other"});
  assert.ok(!nav.isError);
  const waited=await call("browser_wait",{browser,text:"Blocked",wait_ms:5000});
  assert.ok(!waited.isError,JSON.stringify(waited.content));
  assert.match(body(await call("browser_snapshot",{browser})).text,/Blocked/);
  assert.equal(reviews.length,2);
  const duplicate=await call("browser_resume",{browser});
  assert.ok(duplicate.isError);
  assert.equal(reviews.length,2);
  assert.equal(body(await call("browser_close",{browser})).closed,true);
});

test("unrestricted browser supports cross-origin navigation, HTTP tab listing, and query-string attach",async t=>{
  const {createServer}=await import("node:http");
  const {mkdtemp,readFile,rm}=await import("node:fs/promises");
  const {tmpdir}=await import("node:os");
  const {join}=await import("node:path");
  const {chromium}=await import("playwright-core");
  const {installedEdgeExecutable}=await import("../src/browser.ts");

  const serverA=createServer((_req,res)=>{res.writeHead(200,{"content-type":"text/html"});res.end("<title>Site A</title><h1>Origin A</h1>");});
  const serverB=createServer((_req,res)=>{res.writeHead(200,{"content-type":"text/html"});res.end("<title>Site B</title><h1>Origin B</h1><div style='height:2000px'>Tall</div>");});
  serverA.listen(0,"127.0.0.1");serverB.listen(0,"127.0.0.1");
  await Promise.all([once(serverA,"listening"),once(serverB,"listening")]);
  const urlA="http://127.0.0.1:"+(serverA.address() as {port:number}).port+"/start?tab=one";
  const urlB="http://127.0.0.1:"+(serverB.address() as {port:number}).port+"/second";
  t.after(()=>{serverA.close();serverB.close();});

  const signal=AbortSignal.timeout(30000);
  const isolated=new BrowserSessions(undefined,undefined,undefined,true);
  t.after(()=>isolated.shutdown());
  const opened=await isolated.open(urlA,[],true,signal);
  await isolated.navigate(opened.browser,urlB,signal);
  const snap=await isolated.snapshot(opened.browser,0,4000,0,20,signal);
  assert.match(snap.text??"",/Origin B/);
  const scrolled=await isolated.scroll(opened.browser,300,signal);
  assert.ok(scrolled.height>=2000);
  const shot=await isolated.screenshot(opened.browser,signal);
  assert.ok(shot.data.length>0);
  await isolated.close(opened.browser);

  const dir=await mkdtemp(join(tmpdir(),"pd-unrestricted-attach-"));
  const context=await chromium.launchPersistentContext(dir,{executablePath:await installedEdgeExecutable(),headless:true,chromiumSandbox:true,args:["--remote-debugging-port=0"]});
  t.after(async()=>{await context.close();await rm(dir,{recursive:true,force:true});});
  await context.pages()[0]!.goto(urlA);
  const [port,wsPath]=(await readFile(join(dir,"DevToolsActivePort"),"utf8")).trim().split(/\r?\n/);
  const attachMgr=new BrowserSessions(undefined,()=>chromium.connectOverCDP("ws://127.0.0.1:"+port+wsPath,{noDefaults:true,timeout:10000}),undefined,true);
  t.after(()=>attachMgr.shutdown());
  const listed=await attachMgr.listTabs("edge",signal);
  assert.ok(listed.tabs.some(tab=>tab.origin===new URL(urlA).origin&&tab.title==="Site A"));
  const attached=await attachMgr.attach("edge",urlA,signal,"address");
  assert.equal(attached.attached,true);
  assert.match((await attachMgr.snapshot(attached.browser,0,4000,0,20,signal)).text??"",/Origin A/);
  await attachMgr.close(attached.browser);
});

test("browser snapshot diagnosticsOnly preserves refs, reports iframeCount, filters select options, and checks single-step matchIndex",async t=>{
  const {createServer}=await import("node:http");
  const {mkdtemp,readFile,rm}=await import("node:fs/promises");
  const {tmpdir}=await import("node:os");
  const {join}=await import("node:path");
  const {chromium}=await import("playwright-core");
  const {installedEdgeExecutable}=await import("../src/browser.ts");

  const opts=Array.from({length:30},(_,i)=>`<option value="v${i}">Item ${i}</option>`).join("");
  const htmlPage=`<title>Audit</title><button id="b1">Go</button><button id="b2">Go</button><select aria-label="Pick">${opts}</select><iframe src="about:blank"></iframe><script>console.error("boom-diag");</script>`;
  const srv=createServer((_req,res)=>{res.writeHead(200,{"content-type":"text/html"});res.end(htmlPage);});
  srv.listen(0,"127.0.0.1");
  await once(srv,"listening");
  const url="http://127.0.0.1:"+(srv.address() as {port:number}).port+"/";
  t.after(()=>srv.close());

  const signal=AbortSignal.timeout(30000);
  const mgr=new BrowserSessions(undefined,undefined,undefined,true);
  t.after(()=>mgr.shutdown());
  const opened=await mgr.open(url,[],true,signal);
  const snap=await mgr.snapshot(opened.browser,0,4000,0,20,signal,false,{optionQuery:"Item 27"});
  assert.equal(snap.iframeCount,1);
  const select=snap.elements.find((x:any)=>x.tag==="select");
  assert.ok(select?.options?.some((o:any)=>o.value==="v27"));
  assert.equal(select?.optionsTruncated,true);
  const btn=snap.elements.find((x:any)=>x.label==="Go"&&x.matchIndex===0);
  assert.ok(btn);
  const diag=await mgr.snapshot(opened.browser,0,4000,0,20,signal,false,{diagnosticsOnly:true});
  assert.ok(diag.diagnostics?.console.some((c:any)=>c.text.includes("boom-diag")));
  assert.throws(()=>mgr.validateAction(opened.browser,snap.snapshot,btn.ref,snap.url,"Go","click",undefined,undefined,{matchIndex:1}),/approved snapshot/);
  // Live ref survived diagnosticsOnly.
  mgr.validateAction(opened.browser,snap.snapshot,btn.ref,snap.url,"Go","click",undefined,undefined,{matchIndex:0,role:"button"});
  await mgr.close(opened.browser);

  // Attached tabs record blocking native dialogs without silently dismissing them.
  const dir=await mkdtemp(join(tmpdir(),"pd-dialog-attach-"));
  const context=await chromium.launchPersistentContext(dir,{executablePath:await installedEdgeExecutable(),headless:true,chromiumSandbox:true,args:["--remote-debugging-port=0"]});
  t.after(async()=>{await context.close();await rm(dir,{recursive:true,force:true});});
  const tab=context.pages()[0]!;
  await tab.goto(url);
  const [port,wsPath]=(await readFile(join(dir,"DevToolsActivePort"),"utf8")).trim().split(/\r?\n/);
  const attachMgr=new BrowserSessions(undefined,()=>chromium.connectOverCDP("ws://127.0.0.1:"+port+wsPath,{noDefaults:true,timeout:10000}),undefined,true);
  t.after(()=>attachMgr.shutdown());
  const attached=await attachMgr.attach("edge",url,signal,"address");
  const dialogSeen=Promise.withResolvers<import("playwright-core").Dialog>();
  tab.once("dialog",d=>dialogSeen.resolve(d));
  void tab.evaluate(()=>alert("confirm-me")).catch(()=>{});
  const dialogTimer=new AbortController();
  let activeDialog:import("playwright-core").Dialog;
  try{
    activeDialog=await Promise.race([
      dialogSeen.promise,
      pause(5000,undefined,{signal:dialogTimer.signal}).then(()=>{throw new Error("Timed out waiting for alert dialog");})
    ]);
  }finally{dialogTimer.abort();}
  // The attached CDP session receives Page.javascriptDialogOpening asynchronously from the owning tab session.
  let listed=attachMgr.list();
  for(let i=0;i<80&&!(listed[0] as any)?.pendingDialog;i++){
    await pause(25);
    listed=attachMgr.list();
  }
  assert.equal((listed[0] as any)?.pendingDialog?.type,"alert");
  await assert.rejects(()=>attachMgr.snapshot(attached.browser,0,4000,0,20,signal),(e:any)=>e.detail==="blocking_dialog");
  const dOnly=await attachMgr.snapshot(attached.browser,0,4000,0,20,signal,false,{diagnosticsOnly:true});
  assert.equal((dOnly as any).pendingDialog?.type,"alert");
  await activeDialog.dismiss();
  assert.match((await attachMgr.snapshot(attached.browser,0,4000,0,20,signal)).text??"",/Go/);
  await attachMgr.close(attached.browser);
});
