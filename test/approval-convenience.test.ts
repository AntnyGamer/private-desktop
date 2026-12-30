import {test} from "node:test";
import assert from "node:assert/strict";
import {needsReview,needsOutputReview,recoverWithoutReview,isExecutableBinary,desktop,reviewExemptTools} from "../src/desktop.ts";
import {routineCommand} from "../src/terminal-review.ts";
import {mkdtemp,rm,readFile,writeFile,mkdir} from "node:fs/promises";
import {basename,join} from "node:path";
import {createHash} from "node:crypto";
import {createServer} from "node:http";
import {once} from "node:events";
import {tmpdir} from "node:os";
import {root,policy} from "../src/local.ts";
import {publicUrl} from "../src/url.ts";
import {InMemoryTransport} from "@modelcontextprotocol/client";
import {BrowserSessions} from "../src/browser.ts";
import {startBridge,localHeader} from "../src/bridge.ts";
import {Client} from "@modelcontextprotocol/client";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/client";

test("output approvals are reused only for the matching consent scope",()=>{
  const base={name:"read_process_output",trusted:false,external:true,reviewOutput:true,combined:false,sharedSession:false,outputGrant:false,publicFetchCombined:false,image:false,screenshotGrant:false};
  assert.equal(needsOutputReview(base),true);
  assert.equal(needsOutputReview({...base,outputGrant:true}),false);
  assert.equal(needsOutputReview({...base,sharedSession:true,reviewOutput:false}),true);
  assert.equal(needsOutputReview({...base,name:"device_call",outputGrant:true}),true);
  assert.equal(needsOutputReview({...base,name:"read_url",publicFetchCombined:true}),false);
  assert.equal(needsOutputReview({...base,name:"read_url",reviewOutput:false}),true);
  assert.equal(needsOutputReview({...base,name:"read_binary",outputGrant:true,external:false,trusted:true}),true);
  assert.equal(needsOutputReview({...base,name:"read_file",external:false,image:true,screenshotGrant:true}),true);
  assert.equal(needsOutputReview({...base,name:"read_file",external:false,image:true,previewGrant:true}),false);
  assert.equal(needsOutputReview({...base,name:"device_call",peerApproved:true}),false);
  assert.equal(needsOutputReview({...base,name:"browser_screenshot",external:false,image:true}),true);
  assert.equal(needsOutputReview({...base,name:"browser_screenshot",external:false,image:true,screenshotGrant:true}),false);
  for(const name of ["browser_open","browser_action","delete_file","write_binary","kill_process","set_config_value","shutdown"])
    assert.equal(needsReview(name,false,true,true,false),true);
  for(const name of ["start_process","send_input","read_url","device_call","device_status"])
    assert.equal(needsReview(name,false,true,false,true),true);
});
test("result recovery only reuses a completed local operation's existing cached result",()=>{
  for(const name of ["read_file","edit_files","start_process","send_input","read_process_output","delete_file"])
    assert.equal(recoverWithoutReview(name,"returned",true,true),true);
  for(const name of ["device_call","device_status","read_url","browser_action","unknown_tool"])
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
  for(const label of ["Query link","Fragment link","External"]){
    const link=links.find(x=>x.label===label);
    assert.ok(link,label);
    assert.equal(link.navigationUrl,undefined);
  }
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
  const result=await client.callTool({name:"list_devices",arguments:{local_only:true}});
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

test("routine mode allows non-dangerous binary/tab-list/diagnostic operations while gating dangerous ones",async t=>{
  assert.equal(isExecutableBinary("tool.exe",Buffer.from([1,2,3,4]).toString("base64")),true);
  assert.equal(isExecutableBinary("script.ps1",Buffer.from("Write-Output 1").toString("base64")),true);
  assert.equal(isExecutableBinary("innocent.bin",Buffer.from([0x4d,0x5a,0x90,0x00]).toString("base64")),true);
  assert.equal(isExecutableBinary("innocent.bin",Buffer.from([0x7f,0x45,0x4c,0x46]).toString("base64")),true);
  assert.equal(isExecutableBinary("innocent.bin",Buffer.from("#!/bin/sh\n").toString("base64")),true);
  assert.equal(isExecutableBinary("pixel.png",Buffer.from("iVBORw0KGgo=","base64").toString("base64")),false);
  assert.equal(isExecutableBinary("data.bin",Buffer.from([0,1,2,3]).toString("base64")),false);

  for(const cmd of ["ipconfig /all","systeminfo","tasklist","route print","netstat -ano","fsutil fsinfo drives","pwsh --version","docker ps","git show-ref --heads","git for-each-ref","git diff-tree --no-commit-id --name-only -r HEAD","git blame --no-textconv -- src/desktop.ts","git check-attr --all -- src/desktop.ts"])
    assert.equal(routineCommand({shell:"cmd",terminal:"pipe",command:cmd}),true,cmd);
  for(const cmd of ["Get-NetAdapter","Get-NetIPAddress","Get-HotFix","Get-ComputerInfo","Get-Alias","Get-Module -ListAvailable","ipconfig /all","docker images","scoop status","choco list","git for-each-ref --format '%(refname)'"])
    assert.equal(routineCommand({shell:"powershell",terminal:"pipe",command:cmd}),true,cmd);
  for(const cmd of ["git blame src/desktop.ts","git blame --contents=x --no-textconv src/desktop.ts","git diff","git diff-tree HEAD","Remove-Item foo.txt","Get-Content .env","node -e 1","ipconfig /displaydns"])
    assert.equal(routineCommand({shell:"powershell",terminal:"pipe",command:cmd}),false,cmd);

  const dir=await mkdtemp(join(root,"routine-relaxed-"));
  const rel=basename(dir)+"/sample.bin";
  const mockBrowser={contexts:()=>[],close:async()=>{},isConnected:()=>true} as any;
  const browsers=new BrowserSessions(undefined,async()=>mockBrowser);
  const events:string[]=[];
  const app=desktop(e=>events.push(e),false,undefined,true,browsers);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"routine-relaxed",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();await rm(dir,{recursive:true,force:true});});
  await server.connect(b);await client.connect(a);
  const body=(res:any)=>JSON.parse((res.content as {text:string}[])[0]!.text);

  const caps=body(await client.callTool({name:"get_config",arguments:{include_capabilities:true}})).capabilities;
  assert.equal(caps.automaticBinaryRead,true);
  assert.equal(caps.automaticNonExecutableBinaryWrite,true);
  assert.equal(caps.automaticPublicFetch,true);
  assert.equal(caps.automaticPeerStatus,true);
  assert.equal(caps.automaticIsolatedBrowserOpen,true);
  assert.equal(caps.automaticBrowserTabList,true);
  assert.equal(caps.automaticSpreadsheetEdits,true);

  const payload=Buffer.from([0xde,0xad,0xbe,0xef]).toString("base64");
  const written=await client.callTool({name:"write_binary",arguments:{path:rel,base64:payload}});
  assert.ok(!written.isError,JSON.stringify(written.content));
  assert.equal((await readFile(join(dir,"sample.bin"))).toString("base64"),payload);
  const read=await client.callTool({name:"read_binary",arguments:{path:rel}});
  assert.ok(!read.isError,JSON.stringify(read.content));
  assert.equal(body(read).base64,payload);
  const tabs=await client.callTool({name:"browser_attach",arguments:{list_tabs:true}});
  assert.ok(!tabs.isError,JSON.stringify(tabs.content));
  assert.equal(body(tabs).count,0);
  assert.equal(events.some(e=>e.includes("approval.waiting")),false);

  // Dangerous, destructive, authenticated-session, and opt-out calls must still wait for review.
  const savedAutoDelete=policy.autoDeleteVerifiedFiles;
  const savedWritable=policy.writable;
  policy.writable=true;
  policy.autoDeleteVerifiedFiles=false;
  t.after(()=>{policy.writable=savedWritable;policy.autoDeleteVerifiedFiles=savedAutoDelete;});
  for(const [name,args] of [
    ["write_binary",{path:basename(dir)+"/prog.exe",base64:payload}],
    ["write_binary",{path:basename(dir)+"/disguised.bin",base64:Buffer.from([0x4d,0x5a,0x90,0x00]).toString("base64")}],
    ["write_binary",{path:basename(dir)+"/run.ps1",base64:Buffer.from("echo hi").toString("base64")}],
    ["delete_file",{path:rel,sha256:body(written).sha256}],
    ["kill_process",{pid:process.pid,name:"node",started:"2026-01-01T00:00:00.000Z"}],
    ["set_config_value",{key:"maxSessions",value:16}],
    ["shutdown",{}],
    ["browser_attach",{url:"https://example.com/"}],
    ["read_url",{url:"https://example.com/",share_text_output:false}],
    ["start_process",{shell:"powershell",command:"Remove-Item -LiteralPath non_existent.txt"}]
  ] as const){
    const res=await client.callTool({name,arguments:args});
    const sc=res.structuredContent as {status?:string;callId?:string}|undefined;
    assert.equal(sc?.status,"review_required",name+" "+JSON.stringify(args));
    if(sc?.callId)await client.callTool({name:"cancel_review",arguments:{id:sc.callId}});
  }
});

test("review mode exempts safe metadata and teardown tools; expanded dotfiles work in routine",async t=>{
  for(const name of ["list_devices","list_local_drives","browser_close","stop_search","stop_process","resize_terminal"]){
    assert.ok(reviewExemptTools.has(name),name);
    assert.equal(needsReview(name,false,false,false,false),false,name);
  }
  for(const name of ["write_file","edit_files","read_file","list_processes"])
    assert.equal(needsReview(name,false,false,false,false),true,name);

  const dir=await mkdtemp(join(root,"review-exempt-"));
  const rel=basename(dir);
  const events:string[]=[];
  const app=desktop(e=>events.push(e),false,undefined,false);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"review-exempt",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();await rm(dir,{recursive:true,force:true});});
  await server.connect(b);await client.connect(a);
  for(const [name,args] of [["list_devices",{local_only:true}],["list_local_drives",{}]] as const){
    const res=await client.callTool({name,arguments:args});
    assert.ok(!res.isError,name+": "+JSON.stringify(res.content));
  }
  assert.equal(events.some(e=>e.includes("approval.waiting")),false);

  // Expanded non-secret dotfiles and project metadata folders work in Routine; secrets stay blocked.
  const rApp=desktop(()=>{},false,undefined,true);
  const [c,d]=InMemoryTransport.createLinkedPair();
  const rServer=rApp.server(),rClient=new Client({name:"dotfiles-routine",version:"1"});
  t.after(async()=>{await rClient.close();await rServer.close();await rApp.close();});
  await rServer.connect(d);await rClient.connect(c);
  const ok1=await rClient.callTool({name:"write_file",arguments:{path:rel+"/.golangci.yml",mode:"create",content:"run:\n  timeout: 2m\n"}});
  assert.ok(!ok1.isError,JSON.stringify(ok1.content));
  const ok2=await rClient.callTool({name:"create_directory",arguments:{path:rel+"/.zed"}});
  assert.ok(!ok2.isError,JSON.stringify(ok2.content));
  const ok3=await rClient.callTool({name:"write_file",arguments:{path:rel+"/.zed/settings.json",mode:"create",content:"{}"}});
  assert.ok(!ok3.isError,JSON.stringify(ok3.content));
  for(const blockedPath of [rel+"/.env",rel+"/.git/config",rel+"/.ssh/id_rsa"]){
    const bad=await rClient.callTool({name:"write_file",arguments:{path:blockedPath,mode:"create",content:"x"}});
    assert.equal(bad.isError,true,blockedPath);
  }
});

test("unrestricted mode bypasses approvals, path/hidden/redaction blocks, and HTTP/loopback URL checks",async t=>{
  const dir=await mkdtemp(join(root,"unrestricted-"));
  const rel=basename(dir);
  const secretPath=join(dir,".env");
  await mkdir(join(dir,".git"),{recursive:true});
  await writeFile(secretPath,"API_KEY=super-secret-value\n");
  await writeFile(join(dir,".git","config"),"[core]\nrepositoryformatversion = 0\n");

  const loopback=createServer((_req,res)=>{res.writeHead(200,{"content-type":"text/plain"});res.end("loopback-ok");});
  loopback.listen(0,"127.0.0.1");
  await once(loopback,"listening");
  const addr=loopback.address() as {port:number};
  const localUrl="http://127.0.0.1:"+addr.port+"/hello";
  t.after(()=>{loopback.close();});

  // Confirm restricted publicUrl blocks loopback HTTP, while unrestricted allows it.
  await assert.rejects(()=>publicUrl(localUrl,1000,AbortSignal.timeout(5000),false));
  const fetched=await publicUrl(localUrl,1000,AbortSignal.timeout(5000),true) as {status:number;text:string};
  assert.equal(fetched.status,200);
  assert.equal(fetched.text,"loopback-ok");

  const savedWritable=policy.writable;
  const savedBlocked=policy.blockedTerms;
  t.after(async()=>{policy.writable=savedWritable;policy.blockedTerms=savedBlocked;await rm(dir,{recursive:true,force:true});});
  policy.writable=false;
  policy.blockedTerms=["FORBIDDEN_TOKEN"];

  const events:string[]=[];
  const mockBrowser={contexts:()=>[],close:async()=>{},isConnected:()=>true} as any;
  const browsers=new BrowserSessions(undefined,async()=>mockBrowser,undefined,true);
  const app=desktop(e=>events.push(e),false,undefined,false,browsers,true);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"unrestricted-test",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();});
  await server.connect(b);await client.connect(a);
  const body=(res:any)=>JSON.parse((res.content as {text:string}[])[0]!.text);

  const cfg=body(await client.callTool({name:"get_config",arguments:{include_capabilities:true}}));
  assert.equal(cfg.mode,"unrestricted");
  assert.equal(cfg.writable,true);
  assert.equal(cfg.reviewOutput,false);

  const caps=cfg.capabilities;
  assert.equal(caps.unrestricted,true);
  assert.equal(caps.requestApproval,false);
  assert.equal(caps.mandatorySensitiveReview,false);

  // Hidden/dotfile/secret read + unredacted output
  const envRead=await client.callTool({name:"read_file",arguments:{path:secretPath}});
  assert.ok(!envRead.isError,JSON.stringify(envRead.content));
  assert.match(body(envRead).text,/super-secret-value/);

  const gitRead=await client.callTool({name:"read_file",arguments:{path:join(dir,".git","config")}});
  assert.ok(!gitRead.isError,JSON.stringify(gitRead.content));

  // Executable binary write + binary read + delete_file bypass review and policy.writable=false
  const exePayload=Buffer.from([0x4d,0x5a,0x90,0x00]).toString("base64");
  const written=await client.callTool({name:"write_binary",arguments:{path:rel+"/prog.exe",base64:exePayload}});
  assert.ok(!written.isError,JSON.stringify(written.content));
  const readBin=await client.callTool({name:"read_binary",arguments:{path:rel+"/prog.exe"}});
  assert.ok(!readBin.isError,JSON.stringify(readBin.content));
  assert.equal(body(readBin).base64,exePayload);
  const deleted=await client.callTool({name:"delete_file",arguments:{path:rel+"/prog.exe",sha256:createHash("sha256").update(Buffer.from(exePayload,"base64")).digest("hex")}});
  assert.ok(!deleted.isError,JSON.stringify(deleted.content));

  // read_url loopback HTTP bypasses review and IP filter
  const urlRes=await client.callTool({name:"read_url",arguments:{url:localUrl}});
  assert.ok(!urlRes.isError,JSON.stringify(urlRes.content));
  assert.equal(body(urlRes).text,"loopback-ok");

  // blockedTerms bypassed in shell execution
  const proc=await client.callTool({name:"start_process",arguments:{shell:"powershell",command:"Write-Output 'FORBIDDEN_TOKEN'",wait_for:"exit",wait_ms:8000}});
  assert.ok(!proc.isError,JSON.stringify(proc.content));
  assert.match(body(proc).output,/FORBIDDEN_TOKEN/);

  // list_directory and start_search work outside Workspace even when ordinaryDrives is empty
  const externalDir=await mkdtemp(join(tmpdir(),"pd-unrestricted-ext-"));
  t.after(()=>rm(externalDir,{recursive:true,force:true}));
  await mkdir(join(externalDir,".git"),{recursive:true});
  await writeFile(join(externalDir,".env"),"EXT_MARKER=hello-ext\n");
  await writeFile(join(externalDir,"notes.txt"),"line 1\nline 2\nline 3 needle-ext\nline 4\n");
  const listed=await client.callTool({name:"list_directory",arguments:{path:externalDir}});
  assert.ok(!listed.isError,JSON.stringify(listed.content));
  const listedPaths=body(listed).results.map((r:any)=>r.path);
  assert.ok(listedPaths.some((p:string)=>p.endsWith(".env")));
  assert.ok(listedPaths.some((p:string)=>p.endsWith(".git")));
  const searched=await client.callTool({name:"start_search",arguments:{path:externalDir,query:"NEEDLE-EXT",in_content:true,context_lines:1,wait_for:"done",wait_ms:10000}});
  assert.ok(!searched.isError,JSON.stringify(searched.content));
  const hits=body(searched).results;
  assert.equal(hits.length,1);
  assert.equal(hits[0].line,3);
  assert.equal(hits[0].column,8);
  assert.deepEqual(hits[0].before,["line 2"]);
  assert.deepEqual(hits[0].after,["line 4"]);

  assert.equal(events.some(e=>e.includes("approval.waiting")),false);
});
