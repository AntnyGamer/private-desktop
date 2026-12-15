import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdir,rm,writeFile} from "node:fs/promises";
import {join} from "node:path";
import {randomUUID} from "node:crypto";
import {setTimeout as pause} from "node:timers/promises";
import {root,approve,ApprovalFailure} from "../src/local.ts";
import {readText,browse,change} from "../src/files.ts";
import {Searches} from "../src/extras.ts";
import {Sessions} from "../src/sessions.ts";
import {startBridge,localHeader} from "../src/bridge.ts";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";

test("read and search boundaries: UTF-8, stale hashes, large search caps and final cursors",async t=>{
  const folder="review-test-"+randomUUID();
  const dir=join(root,folder);
  await mkdir(dir);
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const file=folder+"/text.txt";
  const initial="1234567😀é\n"+"needle\n".repeat(3001);
  const made=await change(file,"create",initial);
  let offset=0,assembled="";
  do {
    const page=await readText(file,offset,offset===0?8:48000);
    assembled+=page.text;
    if(page.next===null)break;
    assert.ok(typeof page.next==='number' && page.next>offset);
    offset=page.next;
  }while(true);
  assert.equal(assembled,initial);
  await assert.rejects(()=>change(file,"replace","unwanted","0".repeat(64)),/File changed/);
  assert.equal((await readText(file,0,48000)).sha256,made.sha256);
  await writeFile(join(dir,"invalid.txt"),Buffer.from([0xff,0xfe,0xff]));
  await assert.rejects(()=>readText(folder+"/invalid.txt",0,100),/Invalid UTF-8/);
  const listing=await browse(folder,undefined,false,false,0,1,AbortSignal.timeout(10000));
  assert.equal(listing.complete,false);
  const end=await browse(folder,undefined,false,false,listing.next!,10,AbortSignal.timeout(10000));
  assert.equal(end.complete,true);
  assert.equal(end.next,null);
  const searches=new Searches();
  t.after(()=>searches.close());
  const s=searches.start(folder,"needle",true);
  let page=searches.page(s.search,0,1);
  for(let i=0;i<100&&!page.done;i++){await pause(50);page=searches.page(s.search,0,1);}
  assert.equal(page.done,true);
  assert.equal(page.truncated,true);
  assert.equal(page.available,3000);
  assert.equal(searches.page(s.search,2999,1).next,null);
});

test("oversized approval payload rejected before launching GUI",async()=>{
  await assert.rejects(()=>approve("REQUEST diagnostic",{data:"x".repeat(250001)},AbortSignal.timeout(1000)),
    (e:unknown)=>e instanceof ApprovalFailure&&e.reason==="payload_too_large");
});

test("terminal completed timing stable and out-of-range cursor rejected",async t=>{
  const sessions=new Sessions();
  t.after(()=>sessions.close());
  const signal=AbortSignal.timeout(15000);
  let result=await sessions.start("powershell","Write-Output 'test'; exit 7",undefined,1500,signal);
  for(let i=0;i<10&&!result.done;i++)result=await sessions.output(result.session,result.next,1000,signal);
  assert.equal(result.done,true);
  assert.equal(result.state,"failed");
  assert.equal(result.exit,7);
  const duration=result.elapsedMs;
  await pause(50);
  assert.equal((await sessions.output(result.session,result.next,0,signal)).elapsedMs,duration);
  await assert.rejects(()=>sessions.output(result.session,result.next+1,0,signal),/cursor is beyond/);
});

test("throwing diagnostics sink does not turn a completed local operation into a failure",async t=>{
  const bridge=await startBridge(event=>{if(event.startsWith("tool."))throw new Error("Simulated diagnostic failure");},"routine");
  const client=new Client({name:"audit-failure-test",version:"1"});
  t.after(async()=>{await client.close();await bridge.stop();});
  await client.connect(new StreamableHTTPClientTransport(bridge.url,{requestInit:{headers:{[localHeader]:bridge.secret}}}));
  const result=await client.callTool({name:"who_am_i",arguments:{}});
  assert.ok(!result.isError);
  assert.equal(result._meta?.stage,"complete");
});
