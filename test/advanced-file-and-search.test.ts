import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdir,rm,writeFile,stat,readFile} from "node:fs/promises";
import {join} from "node:path";
import {randomUUID,createHash} from "node:crypto";
import {spawn,execFile} from "node:child_process";
import {promisify} from "node:util";
import {setTimeout as pause} from "node:timers/promises";
import {root,base,file,policy,env} from "../src/local.ts";
import {readLines,copyRegular,digest,scanMatches,change,browse} from "../src/files.ts";
import {Sessions} from "../src/sessions.ts";
import {supervise} from "../src/supervisor.ts";
import {startBridge,localHeader} from "../src/bridge.ts";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";

async function fixture(t:import("node:test").TestContext){
  const folder="parity-v13-"+randomUUID(),dir=join(root,folder);
  await mkdir(dir);t.after(()=>rm(dir,{recursive:true,force:true}));
  return {folder,dir,path:(name:string)=>folder+"/"+name};
}
test("native Rust regex, Unicode columns, globs, context, and invalid patterns",async t=>{
  const {folder,dir}=await fixture(t);
  await mkdir(join(dir,"src"));
  await writeFile(join(dir,"src","a.ts"),"before\n😀 value 42\nafter\n");
  await writeFile(join(dir,"src","a.txt"),"value 99");
  const rows:any[]=[];
  const signal=AbortSignal.timeout(20000);
  const stats={scanned:0,skipped:0,oversize:0};
  assert.equal(await scanMatches(folder,"value\\s+\\d+",true,signal,stats,{regex:true,globs:["src/**/*.ts"],contextLines:1},row=>{rows.push(row);return true;}),true);
  assert.equal(stats.skipped,0);
  assert.equal(rows.length,1);
  assert.equal(rows[0].line,2);
  assert.equal(rows[0].column,4);
  assert.deepEqual(rows[0].before,["before"]);
  assert.deepEqual(rows[0].after,["after"]);
  await assert.rejects(()=>scanMatches(folder,"[",true,signal,{scanned:0,skipped:0,oversize:0},{regex:true},()=>true),/Regex search failed/);
  await assert.rejects(()=>scanMatches(folder,"(?=value)",true,signal,{scanned:0,skipped:0,oversize:0},{regex:true},()=>true),/Regex search failed/);
  assert.equal((await browse(folder,undefined,false,false,0,50,signal,1)).results.length,1);
  assert.equal((await browse(folder,undefined,false,false,0,50,signal,2)).results.length,3);
});
test("large text line paging and streamed file copy preserve hashes and boundaries",async t=>{
  const {dir,path}=await fixture(t);
  const data=Buffer.from("12345678\n".repeat(1048576)+"😀tail\r\nlast");
  await writeFile(join(dir,"large.txt"),data);
  const signal=AbortSignal.timeout(30000),hash=createHash("sha256").update(data).digest("hex");
  const first=await readLines(path("large.txt"),0,2,90000,signal);
  assert.equal(first.text,"12345678\n12345678\n");assert.equal(first.sha256,hash);
  const tail=await readLines(path("large.txt"),-2,2,90000,signal);
  assert.equal(tail.totalLines,1048578);assert.equal(tail.text,"😀tail\r\nlast");
  assert.equal(tail.sha256,hash);assert.equal(tail.nextLine,null);
  const copy=await copyRegular(path("large.txt"),path("copy.txt"),signal);
  assert.equal(copy.bytes,data.length);assert.equal(copy.sha256,hash);
  assert.equal((await digest(path("copy.txt"),signal)).sha256,hash);
  await assert.rejects(()=>copyRegular(path("large.txt"),path("copy.txt"),signal),/Destination exists/);
  const cancelled=new AbortController();cancelled.abort();
  await assert.rejects(()=>copyRegular(path("large.txt"),path("cancelled.txt"),cancelled.signal));
  await assert.rejects(()=>stat(join(dir,"cancelled.txt")));
});
test("failed exact edits suggest a near match but do not mutate files",async t=>{
  const {dir,path}=await fixture(t);
  const source="const sampleValue = 42;\n";
  await change(path("a.ts"),"create",source);
  await assert.rejects(()=>change(path("a.ts"),"edit","const sampleValue = 43;",undefined,"const samplValue = 42;"),/Closest match \(\d+% similarity.*near line 1; diff:.*sampl\{--\}\{\+e\+\}Value/);
  assert.equal(await readFile(join(dir,"a.ts"),"utf8"),source);
});
test("working directory and explicit prompt wait retain owned process controls",async t=>{
  const {dir,folder}=await fixture(t);
  const sessions=new Sessions();t.after(()=>sessions.close());
  const signal=AbortSignal.timeout(15000);
  const location=await sessions.start("powershell","(Get-Location).Path",undefined,5000,signal,"exit",false,folder);
  assert.equal(location.done,true);
  assert.equal(location.output.trim().toLowerCase(),dir.toLowerCase());
  const prompt=await sessions.start("powershell","[Console]::Write('>>> '); Start-Sleep -Seconds 10",undefined,5000,signal,"prompt");
  assert.equal(prompt.possiblePrompt,true);
  assert.equal(prompt.done,false);
  assert.ok(sessions.stop(prompt.session).stopped);
  if(policy.ordinaryDrives.includes(process.env.USERPROFILE![0]!.toUpperCase()))
    assert.equal(file("~/Documents",true).toLowerCase(),join(process.env.USERPROFILE!,"Documents").toLowerCase());
});
test("format-aware read/write, DOCX table paging, early search result limit and approved-result recovery",async t=>{
  const {dir,folder,path}=await fixture(t);
  const events:string[]=[];
  const bridge=await startBridge(e=>events.push(e),"routine");
  const client=new Client({name:"parity-v13",version:"1"});
  t.after(async()=>{await client.close();await bridge.stop();});
  await client.connect(new StreamableHTTPClientTransport(bridge.url,{requestInit:{headers:{[localHeader]:bridge.secret}}}));
  async function call(name:string,args:Record<string,unknown>){
    const res=await client.callTool({name,arguments:args});
    assert.ok(!res.isError,name+": "+JSON.stringify(res.content));
    return {data:JSON.parse((res.content as {text:string}[])[0]!.text),id:res._meta?.call_id};
  }
  await call("write_file",{path:path("word.docx"),mode:"create",content:"# Header\nWord body"});
  const word=await call("read_file",{path:path("word.docx")});
  assert.equal(word.data.blocks[1].text,"Word body");
  assert.equal((await call("get_tool_result",{id:word.id})).data.result.blocks[1].text,"Word body");
  await call("write_file",{path:path("sheet.xlsx"),mode:"create",content:'{"Data":[["A",7],["B",8]]}'});
  assert.deepEqual((await call("read_file",{path:path("sheet.xlsx"),range:"A1:B2",sheet:"Data"})).data.rows,[["A",7],["B",8]]);
  const pdfRes=await client.callTool({name:"write_file",arguments:{path:path("paper.pdf"),mode:"create",content:"# Heading\nPDF text"}});
  assert.equal(pdfRes.isError,true);
  await call("write_pdf",{path:path("paper.pdf"),text:"# Heading\nPDF text needle-pdf-91"});
  assert.match((await call("read_file",{path:path("paper.pdf")})).data.pages[0].text,/PDF text needle-pdf-91/);
  const pdfSearch=(await call("start_search",{path:folder,query:"needle-pdf-91",in_content:true,include_office:true,wait_for:"done",wait_ms:10000})).data;
  assert.equal(pdfSearch.done,true);
  assert.equal(pdfSearch.available,1);
  assert.equal(pdfSearch.results[0].officeFormat,"pdf");
  assert.equal(pdfSearch.results[0].page,1);
  const python=join(base,".runtime","formats-env","Scripts","python.exe");
  const script="from docx import Document\nimport sys\nd=Document(); d.add_paragraph('first'); t=d.add_table(rows=3,cols=2)\nfor i,row in enumerate(t.rows):\n for j,cell in enumerate(row.cells): cell.text=f'{i},{j}'\nd.add_paragraph('last'); d.save(sys.argv[1])";
  await promisify(execFile)(python,["-I","-c",script,join(dir,"table.docx")],{env,windowsHide:true,timeout:15000});
  const doc=(await call("read_file",{path:path("table.docx"),document_limit:3,table_row_offset:1,table_row_limit:1,table_column_offset:1,table_column_limit:1})).data;
  assert.deepEqual(doc.blocks.map((b:any)=>b.type),["paragraph","table","paragraph"]);
  assert.deepEqual(doc.blocks[1].rows,[["1,1"]]);
  assert.equal(doc.blocks[1].nextRowOffset,2);
  await writeFile(join(dir,"matches.txt"),"match\n".repeat(10));
  const search=(await call("start_search",{path:folder,query:"match",in_content:true,result_limit:2,globs:["*.txt"],wait_for:"done",wait_ms:10000})).data;
  assert.equal(search.available,2);assert.equal(search.truncated,true);assert.equal(search.done,true);
  const invalid=(await call("start_search",{path:folder,query:"[",in_content:true,regex:true,wait_for:"done",wait_ms:10000})).data;
  assert.equal(invalid.done,true);assert.match(invalid.error,/Regex search failed/);
  assert.equal(events.some(e=>e.includes("approval.waiting")),false);
});
test("a tunnel process that stays unready restarts and respects retry cap",async()=>{
  const events:string[]=[];let launches=0;
  const children:ReturnType<typeof spawn>[]=[];
  const ok=await supervise({launch:()=>{launches++;const child=spawn(process.execPath,["-e","setInterval(()=>{},1000)"],{stdio:"ignore",windowsHide:true});children.push(child);return child;},
    ready:async()=>false,signal:AbortSignal.timeout(10000),maxFailures:2,unreadyMs:30,audit:e=>events.push(e),
    sleep:async(_ms,_value,options)=>pause(10,undefined,options)});
  assert.equal(ok,false);assert.equal(launches,2);
  assert.equal(events.filter(e=>e.startsWith("tunnel.readiness_timeout")).length,2);
  assert.ok(children.every(c=>c.exitCode!==null||c.signalCode!==null));
});

test("regex search aligns BOM columns, honors small limits and reports oversized native output",async t=>{
  const {folder,dir}=await fixture(t);
  const {Searches}=await import("../src/extras.ts");
  const searches=new Searches();t.after(()=>searches.close());
  const signal=AbortSignal.timeout(30000);
  await writeFile(join(dir,"bom.txt"),"\ufeffvalue 42\r\nvalue 43\n");
  const rows:any[]=[];
  const stats={scanned:0,skipped:0,oversize:0};
  await scanMatches(folder,"value\\s+\\d+",true,signal,stats,{regex:true},row=>{rows.push(row);return true;});
  assert.equal(rows.length,2);
  assert.equal(rows[0].column,2);
  assert.equal(rows[1].column,1);
  await writeFile(join(dir,"large.txt"),("match "+"x".repeat(5000)+"\n").repeat(2500));
  let started=searches.start(folder,"match",true,{regex:true,globs:["large.txt"]},2);
  const limited=await searches.waitPage(started.search,0,10,15000,signal,"done");
  assert.equal(limited.done,true);
  assert.equal(limited.available,2);
  assert.equal(limited.truncated,true);
  started=searches.start(folder,"match",true,{regex:true,globs:["large.txt"]});
  const overflow=await searches.waitPage(started.search,0,10,15000,signal,"done");
  assert.equal(overflow.done,true);
  assert.equal(overflow.truncated,true);
  assert.equal(overflow.regexTruncated,1);
  assert.ok(overflow.available>0&&overflow.available<2500);
});
test("DOCX table text pagination keeps each selected cell accessible",async t=>{
  const {dir,path}=await fixture(t);
  const python=join(base,".runtime","formats-env","Scripts","python.exe");
  const script="from docx import Document\nimport sys\nd=Document(); t=d.add_table(rows=3,cols=3)\nfor i,row in enumerate(t.rows):\n for j,cell in enumerate(row.cells): cell.text=f'{i}{j}'+('x'*4000)\nd.save(sys.argv[1])";
  await promisify(execFile)(python,["-I","-c",script,join(dir,"long-table.docx")],{env,windowsHide:true,timeout:15000});
  const {formatOp}=await import("../src/extras.ts");
  const signal=AbortSignal.timeout(15000);
  const params={offset:0,limit:1,table_row_limit:3,table_column_limit:3};
  const first:any=await formatOp(path("long-table.docx"),"docx","read",params,signal);
  const table=first.blocks[0];
  assert.equal(table.rows.length,3);
  assert.equal(table.rows[2].length,3);
  assert.ok(table.rows[2][2].startsWith("22"));
  assert.equal(table.nextTextOffset,table.cellTextLimit);
  const next:any=await formatOp(path("long-table.docx"),"docx","read",{...params,text_offset:table.nextTextOffset},signal);
  assert.equal(next.blocks[0].rows[2][2].length,table.cellTextLimit);
  assert.equal(next.blocks[0].nextTextOffset,table.cellTextLimit*2);
});
