import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdir,rm,readFile} from "node:fs/promises";
import {join} from "node:path";
import {randomUUID} from "node:crypto";
import {root} from "../src/local.ts";
import {startBridge,localHeader} from "../src/bridge.ts";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {Sessions} from "../src/sessions.ts";

test("line reads, atomic multi-edit, and filtered persistent search",async t=>{
  const dir="workflow-test-"+randomUUID();
  await mkdir(join(root,dir));
  t.after(()=>rm(join(root,dir),{recursive:true,force:true}));
  const app=await startBridge(()=>{},"routine");
  const client=new Client({name:"workflow-test",version:"1"});
  t.after(async()=>{await client.close();await app.stop();});
  await client.connect(new StreamableHTTPClientTransport(app.url,{requestInit:{headers:{[localHeader]:app.secret}}}));
  async function call(name:string,args:Record<string,unknown>){
    const res=await client.callTool({name,arguments:args});
    const text=(res.content as {text:string}[])[0]!.text;
    assert.ok(!res.isError,name+": "+text);return JSON.parse(text);
  }
  const folder=dir+"/日本語/"+("part-0123456789/".repeat(16))+"project";
  assert.ok((await call("create_directory",{path:folder,recursive:true})).createdCount>1);
  assert.equal((await call("create_directory",{path:folder,recursive:true})).alreadyExists,true);
  const config=folder+"/.pre-commit-config.yaml";
  await call("write_file",{path:config,mode:"create",content:"name: 東京"});
  const copied=folder+"/copy.yaml";
  const receipt=await call("transfer_file",{mode:"copy",path:config,destination:copied,additional:[
    {path:folder+"/missing.yaml",destination:folder+"/missing-copy.yaml"},
    {path:config,destination:folder+"/unattempted.yaml"}
  ]});
  assert.equal(receipt.completed.length,1);
  assert.equal(receipt.failedIndex,1);
  assert.equal(receipt.unattempted,1);
  const rows=await call("file_info",{paths:[config,copied,folder+"/unattempted.yaml"],continue_on_error:true});
  assert.equal(rows[0].bytes,rows[1].bytes);
  assert.ok(rows[2].error);
  const hit=await call("read_files",{paths:[config],known_stamp:rows[0].stamp});
  assert.equal(hit[0].unchanged,true);
  const filtered=await call("start_search",{path:folder,query:"yaml$",regex:true,name_only:true,exclude_globs:["copy*"],wait_for:"done",wait_ms:5000});
  assert.equal(filtered.available,1);
  assert.equal(filtered.results[0].path.replaceAll("\\","/"),config);
  const metrics=(await call("get_config",{include_stats:true})).stats;
  assert.ok(metrics.totals.responseBytes>0);
  assert.equal(metrics.totals.reviews,0);
  const path=dir+"/code.ts";
  const original="alpha\r\nbeta\r\nNeedle 😀\r\n";
  const created=await call("write_file",{path,mode:"create",content:original});
  const batch=await call("read_files",{paths:[path,dir+"/missing.ts"],continue_on_error:true});
  assert.equal(batch[0].text,original);
  assert.match(batch[1].error,/not found/i);
  const page=await call("read_file_lines",{path,line_offset:1,line_limit:1});
  assert.equal(page.text,"beta\r\n");
  assert.equal(page.nextLine,2);
  assert.equal(page.sha256,created.sha256);
  const sections=await call("read_file_lines",{sections:[{path,line_offset:0,line_limit:1},{path,line_offset:2,line_limit:1},{path:dir+"/missing.ts"}]});
  assert.equal(sections[0].text,"alpha\r\n");
  assert.equal(sections[0].sha256,created.sha256);
  assert.equal(sections[1].text,"Needle 😀\r\n");
  assert.match(sections[2].error,/not found/i);
  const tail=await call("read_file_lines",{path,line_offset:-1});
  assert.equal(tail.text,"Needle 😀\r\n");
  assert.equal(tail.nextLine,null);
  const invalid=await client.callTool({name:"edit_files",arguments:{files:[{path,sha256:created.sha256,edits:[{old_text:"alpha",new_text:"changed"},{old_text:"missing",new_text:"fail"}]}],apply:true}});
  assert.equal(invalid.isError,true);
  assert.equal(await readFile(join(root,dir,"code.ts"),"utf8"),original);
  await call("edit_files",{files:[{path,sha256:created.sha256,edits:[{old_text:"alpha",new_text:"first"},{old_text:"beta",new_text:"second"}]}],apply:true});
  assert.equal(await readFile(join(root,dir,"code.ts"),"utf8"),"first\r\nsecond\r\nNeedle 😀\r\n");
  await call("write_file",{path:dir+"/other.txt",mode:"create",content:"Needle"});
  await call("write_file",{path:dir+"/lower.ts",mode:"create",content:"needle"});
  await call("create_directory",{path:dir+"/excluded"});
  await call("write_file",{path:dir+"/excluded/other.ts",mode:"create",content:"Needle"});
  let page2=await call("start_search",{path:dir,query:"Needle",in_content:true,extensions:[".ts"],exclude_directories:["excluded"],case_sensitive:true,wait_ms:5000,wait_for:"done",limit:10});
  assert.equal(page2.done,true);
  for(let i=0;i<20&&!page2.done;i++)page2=await call("get_more_search_results",{search:page2.search,offset:0,wait_ms:1000});
  assert.equal(page2.done,true);
  assert.equal(page2.available,1);
  assert.equal(page2.results[0].path.replaceAll("\\","/"),path);
});
test("wait_for exit collects output and final state in one terminal call",async t=>{
  const sessions=new Sessions();
  t.after(()=>sessions.close());
  const result=await sessions.start("powershell","Write-Output 'one'; Start-Sleep -Milliseconds 200; Write-Output 'two'; exit 0",undefined,5000,AbortSignal.timeout(10000),"exit");
  assert.equal(result.done,true);
  assert.equal(result.exit,0);
  assert.match(result.output,/one/);
  assert.match(result.output,/two/);
  const tail=await sessions.output(result.session,0,0,AbortSignal.timeout(1000),"output",128,5);
  assert.match(tail.output,/two/);
  assert.equal(tail.more,false);
  assert.equal(tail.availableUntil,result.next);
});

test("terminal tail preserves newest output when JSON escape budgeting reduces length",async t=>{
  const sessions=new Sessions();
  t.after(()=>sessions.close());
  const signal=AbortSignal.timeout(15000);
  const result=await sessions.start("powershell","[Console]::Write(([string][char]1)*30000+'FINAL-MARKER')",undefined,10000,signal,"exit");
  assert.equal(result.done,true);
  const tail=await sessions.output(result.session,0,0,signal,"output",32000,32000);
  assert.ok(tail.output.endsWith("FINAL-MARKER"));
  assert.equal(tail.next,tail.availableUntil);
  assert.equal(tail.more,false);
  assert.ok(tail.returnedFrom>0);
});

test("idle waits for fresh output, plain text preserves the raw cursor, and stop confirms exit",async t=>{
  const sessions=new Sessions();
  t.after(()=>sessions.close());
  const signal=AbortSignal.timeout(20000);
  const result=await sessions.start("powershell",
    "[Console]::Write([string][char]27+'[32mready'+[char]27+'[0m'); Start-Sleep -Seconds 15",
    undefined,10000,signal,"idle",false,undefined,"pipe",120,30,{plain:true,idleMs:150});
  assert.equal(result.output,"ready");
  assert.ok(result.next>result.output.length);
  assert.equal(result.done,false);
  assert.equal(result.waitSatisfied,true);
  const empty=await sessions.output(result.session,result.next,75,signal,"idle");
  assert.equal(empty.waitSatisfied,false);
  assert.equal(empty.output,"");
  const stopped=await sessions.stopAndWait(result.session,signal);
  assert.equal(stopped.exited,true);
});
