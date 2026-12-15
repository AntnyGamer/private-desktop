import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdir,rm,writeFile} from "node:fs/promises";
import {join} from "node:path";
import {randomUUID} from "node:crypto";
import {root,file,policy} from "../src/local.ts";
import {scanMatches,type ScanStats} from "../src/files.ts";
import {regexMatches} from "../src/regex.ts";
import {startBridge,localHeader} from "../src/bridge.ts";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/sdk/client/streamableHttp.js";

test("batched native searches preserve individual file lines, columns, context, anchors and limits",async t=>{
  const folder="batch-regex-"+randomUUID(),dir=join(root,folder);
  await mkdir(dir);await mkdir(join(dir,"nested"));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const files:{path:string;data:string}[]=[];
  for(let i=0;i<96;i++){
    const path=(i%2?"nested/":"")+"f"+i+".txt";
    const data=i%3===0?"header\r\n😀 match "+i+"\r\n":i%3===1?"before\nmatch "+i+"\nafter":"match "+i;
    files.push({path,data});
    await writeFile(join(dir,path),data);
  }
  await writeFile(join(dir,"empty.txt"),"");
  await writeFile(join(dir,"bom.txt"),"\ufeffmatch 100\n");
  const stats:ScanStats={scanned:0,skipped:0,oversize:0};
  const rows:any[]=[];
  const signal=AbortSignal.timeout(30000);
  const begin=performance.now();
  assert.equal(await scanMatches(folder,"match\\s+\\d+",true,signal,stats,{regex:true,contextLines:1},row=>{rows.push(row);return true;}),true);
  const batchedMs=performance.now()-begin;
  assert.equal(rows.length,97);
  assert.equal(stats.skipped,0);
  assert.ok((stats.nativeRuns??Infinity)<=5,JSON.stringify(stats));
  assert.ok((stats.nativeBatches??0)>=2);
  for(const f of files){
    const row=rows.find(r=>r.path.replaceAll("\\","/")===folder+"/"+f.path);
    assert.ok(row,f.path);
    const lines=f.data.split(/\r?\n/);
    const i=lines.findIndex(v=>v.includes("match"));
    assert.equal(row.line,i+1);
    assert.equal(row.column,lines[i]!.indexOf("match")+1);
    assert.deepEqual(row.before,i?[lines[i-1]]:[]);
    assert.deepEqual(row.after,i+1<lines.length&&lines[i+1]!==""?[lines[i+1]]:[]);
  }
  assert.equal(rows.find(r=>r.path.endsWith("bom.txt")).column,2);
  const oldStart=performance.now();
  let priorMatches=0;
  for(const f of files)priorMatches+=(await regexMatches(Buffer.from(f.data),["match\\s+\\d+"],false,signal)).rows.length;
  const perFileMs=performance.now()-oldStart;
  assert.equal(priorMatches,96);
  console.log("Synthetic benchmark: "+files.length+" files; batched full filesystem search "+Math.round(batchedMs)+" ms, individual native engine calls alone "+Math.round(perFileMs)+" ms; native runs="+stats.nativeRuns);
  const anchored:any[]=[];
  assert.equal(await scanMatches(folder,"\\Amatch",true,signal,{scanned:0,skipped:0,oversize:0},{regex:true},row=>{anchored.push(row);return true;}),true);
  // Compare file-wide anchors against the prior individual native engine behavior.
  const expected:string[]=[];
  for(const f of files)if((await regexMatches(Buffer.from(f.data),["\\Amatch"],false,signal)).rows.length)expected.push(folder+"/"+f.path);
  expected.push(folder+"/bom.txt");
  assert.deepEqual([...new Set(anchored.map(r=>r.path.replaceAll("\\","/")))].sort(),expected.sort());
  const early:any[]=[];
  const earlyStats:ScanStats={scanned:0,skipped:0,oversize:0};
  assert.equal(await scanMatches(folder,"match",true,signal,earlyStats,{regex:true,resultLimit:3},row=>{early.push(row);return early.length<3;}),false);
  assert.equal(early.length,3);
});
test("ordinary drive aliases and normalized paths preserve protected boundaries; storage diagnostics are routine",async t=>{
  const drive=policy.ordinaryDrives[0];
  if(drive){
    assert.equal(file("@ordinary-"+drive.toLowerCase(),true),drive+":\\");
    assert.equal(file("@ordinary-"+drive.toLowerCase()+"/./",true),drive+":\\");
  }
  assert.equal(file(".//",true),root);
  assert.equal(file("folder//./example.txt"),join(root,"folder","example.txt"));
  assert.throws(()=>file("folder/../example.txt"));
  assert.throws(()=>file("\\\\server\\share\\file.txt"));
  assert.throws(()=>file("\\\\?\\C:\\Windows\\file.txt"));
  assert.throws(()=>file("C:relative.txt"));
  assert.throws(()=>file("C:\\Users\\other\\AppData\\file.txt"));
  assert.throws(()=>file(".ssh/id_ed25519"));
  const events:string[]=[];
  const bridge=await startBridge(e=>events.push(e),"routine");
  const client=new Client({name:"drive-test",version:"1"});
  t.after(async()=>{await client.close();await bridge.stop();});
  await client.connect(new StreamableHTTPClientTransport(bridge.url,{requestInit:{headers:{[localHeader]:bridge.secret}}}));
  const result=await client.callTool({name:"list_local_drives",arguments:{}});
  assert.ok(!result.isError);
  const data=JSON.parse((result.content as {text:string}[])[0]!.text);
  assert.equal(data.drives.length,new Set(policy.ordinaryDrives).size);
  for(const d of data.drives){if(!d.unavailable){assert.ok(d.totalBytes>=d.freeBytes);assert.ok(d.freeBytes>=0);}}
  assert.equal(events.some(e=>e.includes("approval.waiting")),false);
});
