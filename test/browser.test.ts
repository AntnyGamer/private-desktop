import {test} from "node:test";
import assert from "node:assert/strict";
import {BrowserSessions} from "../src/browser.ts";
import {needsReview} from "../src/desktop.ts";
import {startBridge,localHeader} from "../src/bridge.ts";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {ImageResult} from "../src/extras.ts";

test("isolated Edge browser operates on a disposable fixture without accessing an existing profile",async t=>{
  const origin="https://fixture.invalid";
  const html='<!doctype html><title>Private Desktop fixture</title><h1>Fixture page</h1><label for="ordinary">Search words</label><input id="ordinary"><label for="password">Password</label><input id="password" type="password" value="placeholder"><button onclick="document.getElementById(\'result\').innerText=document.getElementById(\'ordinary\').value">Show result</button><p id="result">Original</p><a href="/next">Next page</a><a href="https://127.0.0.1/">Outside scope</a><div style="height:1600px"></div>';
  const manager=new BrowserSessions({origin,html});
  t.after(()=>manager.shutdown());
  const signal=AbortSignal.timeout(60000);
  const opened=await manager.open(origin+"/",[],true,signal);
  assert.equal(opened.isolated,true);
  assert.equal(manager.list().length,1);
  const id=opened.browser;
  const snapshot=await manager.snapshot(id,0,8000,0,30,signal);
  assert.match(snapshot.text??"",/Fixture page/);
  assert.doesNotMatch(JSON.stringify(snapshot),/placeholder/);
  const elements=snapshot.elements as {ref:string;label:string;editable:boolean}[];
  assert.ok(!elements.some(e=>e.label==="Password"));
  const field=elements.find(e=>e.label==="Search words");
  assert.ok(field?.editable);
  await assert.rejects(()=>manager.action(id,snapshot.snapshot,field!.ref,snapshot.url,"wrong label","fill","hello",signal),/Target does not match/);
  assert.equal((await manager.action(id,snapshot.snapshot,field!.ref,snapshot.url,field!.label,"fill","ordinary sample",signal)).performed,true);
  await assert.rejects(()=>manager.action(id,snapshot.snapshot,field!.ref,snapshot.url,field!.label,"fill","other",signal),/snapshot expired/);
  const second=await manager.snapshot(id,0,8000,0,30,signal);
  const button=(second.elements as {ref:string;label:string}[]).find(e=>e.label==="Show result")!;
  assert.ok(button);
  await manager.action(id,second.snapshot,button.ref,second.url,button.label,"click",undefined,signal);
  const third=await manager.snapshot(id,0,8000,0,30,signal);
  assert.match(third.text??"",/ordinary sample/);
  const scroll=await manager.scroll(id,600,signal);
  assert.ok(scroll.y>0);
  const shot=await manager.screenshot(id,signal);
  assert.ok(shot instanceof ImageResult);
  assert.ok(Buffer.from(shot.data,"base64").length<=85000);
  await assert.rejects(()=>manager.navigate(id,"https://127.0.0.1/",signal),/public HTTPS/);
  await assert.rejects(()=>manager.navigate(id,"https://example.com/",signal),/outside/);
  const next=await manager.navigate(id,origin+"/next?demo=1#fragment",signal);
  assert.equal(next.url,origin+"/next");
  await manager.close(id);
  assert.deepEqual(manager.list(),[]);
  await assert.rejects(()=>manager.snapshot(id,0,8000,0,30,signal),/closed or expired/);
});
test("browser tools are discoverable and require local consent for session creation and mutations",async t=>{
  const bridge=await startBridge(()=>{},"routine");
  const client=new Client({name:"browser-discovery",version:"1"});
  t.after(async()=>{await client.close();await bridge.stop();});
  await client.connect(new StreamableHTTPClientTransport(bridge.url,{requestInit:{headers:{[localHeader]:bridge.secret}}}));
  const names=(await client.listTools()).tools.map(x=>x.name);
  for(const name of ["browser_open","browser_attach","browser_resume","list_active","browser_navigate","browser_snapshot","browser_action","browser_wait","browser_scroll","browser_screenshot","browser_close"])assert.ok(names.includes(name));
  assert.equal(needsReview("browser_open",false,true,true,false),true);
  assert.equal(needsReview("browser_resume",false,true,true,false),true);
  assert.equal(needsReview("browser_action",false,true,true,false),true);
  assert.equal(needsReview("browser_wait",false,true,false,false),false);
  assert.equal(needsReview("browser_snapshot",false,true,false,false),false);
  const result=await client.callTool({name:"list_active",arguments:{kind:"browser"}});
  assert.ok(!result.isError);
  assert.deepEqual(JSON.parse((result.content as {text:string}[])[0]!.text),{browser:[]});
  const absent=await client.callTool({name:"browser_snapshot",arguments:{browser:"00000000-0000-4000-8000-000000000000"}});
  assert.ok(absent.isError);
});

test("scoped proxy authenticates CONNECT and rejects unapproved and private destinations",async t=>{
  const {scopedProxy}=await import("../src/browser.ts");
  const {connect}=await import("node:net");
  const proxy=await scopedProxy(new Set(["https://example.com"]));
  t.after(()=>proxy.close());
  async function request(authority:string,auth?:string){
    const u=new URL(proxy.url);
    return new Promise<string>((resolve,reject)=>{
      const socket=connect({host:u.hostname,port:Number(u.port)});
      let response="";
      socket.setTimeout(5000,()=>socket.destroy(new Error("timeout")));
      socket.on("error",reject);
      socket.on("connect",()=>socket.write("CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\n"+(auth?"Proxy-Authorization: "+auth+"\r\n":"")+"\r\n"));
      socket.on("data",chunk=>{response+=chunk; if(response.includes("\r\n\r\n")){socket.destroy();resolve(response);}});
      socket.on("end",()=>resolve(response));
    });
  }
  const auth="Basic "+Buffer.from(proxy.username+":"+proxy.password).toString("base64");
  assert.match(await request("example.com:443"),/^HTTP\/1.1 407/);
  assert.match(await request("example.com:443","Basic incorrect"),/^HTTP\/1.1 407/);
  assert.match(await request("127.0.0.1:443",auth),/^HTTP\/1.1 403/);
  assert.match(await request("example.org:443",auth),/^HTTP\/1.1 403/);
  assert.match(await request("example.com:80",auth),/^HTTP\/1.1 403/);
});
test("browser action rejects changed destination, external links, and credential fields",async t=>{
  const origin="https://fixture.invalid";
  const html='<title>Target changes</title><a id="change" href="/first">Same label</a><a href="https://example.com/">External link</a><input name="api_key" aria-label="API key"><textarea name="ordinary" aria-label="Note">initial textarea content</textarea><script>setTimeout(()=>document.getElementById("change").setAttribute("href","/second"),1500)</script>';
  const manager=new BrowserSessions({origin,html});
  t.after(()=>manager.shutdown());
  const signal=AbortSignal.timeout(30000);
  const opened=await manager.open(origin+"/",[],true,signal);
  const snap=await manager.snapshot(opened.browser,0,8000,0,30,signal);
  const elements=snap.elements as {ref:string;label:string;value?:string;hasValue?:boolean}[];
  assert.ok(!elements.some(e=>e.label==="API key"));
  assert.ok(elements.every(e=>!("fingerprint" in e) && !("destination" in e)));
  const note=elements.find(e=>e.label==="Note");
  assert.equal(note?.value,"initial textarea content");
  assert.equal(note?.hasValue,true);
  const same=elements.find(e=>e.label==="Same label")!;
  const external=elements.find(e=>e.label==="External link")!;
  await new Promise(resolve=>setTimeout(resolve,1800));
  await assert.rejects(()=>manager.action(opened.browser,snap.snapshot,same.ref,snap.url,same.label,"click",undefined,signal),/Target changed/);
  await assert.rejects(()=>manager.action(opened.browser,snap.snapshot,external.ref,snap.url,external.label,"click",undefined,signal),/outside the approved website/);
  const refreshed=await manager.snapshot(opened.browser,0,8000,0,30,signal);
  const updated=(refreshed.elements as {ref:string;label:string}[]).find(e=>e.label==="Same label")!;
  const clicked=await manager.action(opened.browser,refreshed.snapshot,updated.ref,refreshed.url,updated.label,"click",undefined,signal);
  assert.equal(clicked.url,origin+"/second");
});

test("isolated browser dismisses blocking dialogs, captures redacted pageerrors, and rejects detached targets",async t=>{
  const origin="https://fixture.invalid";
  const html='<title>Dialog and errors</title><button id="dlg" onclick="alert(\'dialog-secret-123\');document.getElementById(\'after\').textContent=\'Recovered\'">Trigger alert</button><p id="after">Waiting</p><button id="gone">Disappearing button</button><script>setTimeout(()=>{throw new Error("boom sk-1234567890abcdef");},50);</script>';
  const manager=new BrowserSessions({origin,html});
  t.after(()=>manager.shutdown());
  const signal=AbortSignal.timeout(30000);
  const opened=await manager.open(origin+"/",[],true,signal);
  const snap=await manager.snapshot(opened.browser,0,8000,0,30,signal,true);
  const elements=snap.elements as {ref:string;label:string}[];
  const dlg=elements.find(e=>e.label==="Trigger alert")!;
  await manager.action(opened.browser,snap.snapshot,dlg.ref,snap.url,dlg.label,"click",undefined,signal);
  const after=await manager.snapshot(opened.browser,0,8000,0,30,signal,true);
  assert.match(after.text??"",/Recovered/);
  const consoleDiag=(after.diagnostics?.console??[]) as {level:string;text:string}[];
  assert.ok(consoleDiag.some(x=>x.level==="warning"&&/dismissed.*alert dialog/i.test(x.text)));
  assert.ok(!JSON.stringify(consoleDiag).includes("dialog-secret-123"));
  assert.ok(consoleDiag.some(x=>x.level==="error"&&x.text.includes("pageerror:")));
  assert.ok(!JSON.stringify(consoleDiag).includes("sk-1234567890abcdef"));
  await manager.close(opened.browser);

  const detachHtml='<title>Detach</title><button id="gone">Disappearing button</button><script>setTimeout(()=>document.getElementById("gone")?.remove(),600);</script>';
  const detachManager=new BrowserSessions({origin,html:detachHtml});
  t.after(()=>detachManager.shutdown());
  const opened2=await detachManager.open(origin+"/",[],true,signal);
  const snap2=await detachManager.snapshot(opened2.browser,0,8000,0,30,signal);
  const btn=(snap2.elements as {ref:string;label:string}[]).find(e=>e.label==="Disappearing button")!;
  await new Promise(r=>setTimeout(r,800));
  await assert.rejects(()=>detachManager.action(opened2.browser,snap2.snapshot,btn.ref,snap2.url,btn.label,"click",undefined,signal),/Target changed or (?:detached|is protected)/);
});

test("browser screenshot downscales oversized quality=75 capture once and falls back when worker is unavailable",async t=>{
  const {Refusal}=await import("../src/local.ts");
  const origin="https://fixture.invalid";
  const html='<!doctype html><style>body{margin:0;overflow:hidden}</style><canvas id="c" width="1200" height="800"></canvas><script>const g=document.getElementById("c").getContext("2d");const d=g.createImageData(1200,800);let s=42;for(let i=0;i<d.data.length;i+=4){s=(s*1664525+1013904223)>>>0;d.data[i]=s&255;d.data[i+1]=(s>>>8)&255;d.data[i+2]=(s>>>16)&255;d.data[i+3]=255;}g.putImageData(d,0,0);</script>';
  let calls=0;
  let capturedBytes=0;
  const fakeJpeg=Buffer.from([0xff,0xd8,0xff,0xd9]).toString("base64");
  const manager=new BrowserSessions({origin,html},undefined,async(buffer)=>{
    calls++;
    capturedBytes=buffer.length;
    return {image:fakeJpeg,width:1200,height:800,previewWidth:600,previewHeight:400};
  });
  t.after(()=>manager.shutdown());
  const signal=AbortSignal.timeout(30000);
  const opened=await manager.open(origin+"/",[],true,signal);
  const shot=await manager.screenshot(opened.browser,signal);
  assert.ok(shot instanceof ImageResult);
  assert.equal(calls,1);
  assert.ok(capturedBytes>85000);
  assert.equal((shot.metadata as {previewWidth?:number}).previewWidth,600);
  await manager.close(opened.browser);

  let fallbackCalls=0;
  const fallbackManager=new BrowserSessions({origin,html},undefined,async()=>{
    fallbackCalls++;
    throw new Refusal("Python formats environment is missing.");
  });
  t.after(()=>fallbackManager.shutdown());
  const opened2=await fallbackManager.open(origin+"/",[],true,signal);
  await assert.rejects(()=>fallbackManager.screenshot(opened2.browser,signal),/Python formats environment is missing/);
  assert.equal(fallbackCalls,1);
});

test("browser listTabs reads titles in parallel and skips closing tabs without aborting",async()=>{
  let activeTitles=0,peakTitles=0;
  const makePage=(url:string,title:string,throwUrl=false)=>({
    isClosed:()=>false,
    url:()=>{if(throwUrl)throw new Error("Target closed");return url;},
    title:async()=>{peakTitles=Math.max(peakTitles,++activeTitles);await Promise.resolve();activeTitles--;return title;}
  });
  const pages=[
    makePage("","",true),
    makePage("http://insecure.example/","Insecure"),
    ...Array.from({length:6},(_,i)=>makePage(`https://site${i}.example/path?token=secret`,`Site ${i} sk-1234567890abcdef`))
  ];
  let closed=false;
  const fakeBrowser={
    contexts:()=>[{pages:()=>pages}],
    close:async()=>{closed=true;}
  };
  const manager=new BrowserSessions(undefined,async()=>fakeBrowser as any);
  const result=await manager.listTabs("edge",AbortSignal.timeout(5000));
  assert.equal(closed,true);
  assert.equal(result.count,6);
  assert.ok(peakTitles>1,"Expected parallel title reads");
  assert.ok(!JSON.stringify(result).includes("token=secret"));
  assert.ok(!JSON.stringify(result).includes("sk-1234567890abcdef"));
});
