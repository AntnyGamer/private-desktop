import {test} from "node:test";
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {mkdir,rm,readFile} from "node:fs/promises";
import {join} from "node:path";
import {randomUUID} from "node:crypto";
import {setTimeout as pause} from "node:timers/promises";
import {supervise,restartDelay} from "../src/supervisor.ts";
import {root} from "../src/local.ts";
import {change,editFiles,scanMatches} from "../src/files.ts";
import {needsReview} from "../src/desktop.ts";

test("tunnel supervisor retries unexpected exits with capped backoff and no replay",async()=>{
  const events:string[]=[];
  let launches=0;
  const ok=await supervise({
    launch:()=>{launches++;return spawn(process.execPath,["-e","process.exit(7)"],{stdio:"ignore",windowsHide:true});},
    ready:async()=>false,
    signal:AbortSignal.timeout(10000),audit:e=>events.push(e),
    maxFailures:3,sleep:async(_ms,_value,options)=>pause(10,undefined,options)
  });
  assert.equal(ok,false);
  assert.equal(launches,3);
  assert.equal(events.filter(e=>e.startsWith("tunnel.reconnecting")).length,2);
  assert.ok(events.some(e=>e.startsWith("tunnel.restart_limit")));
  assert.equal(restartDelay(1),1000);
  assert.equal(restartDelay(2),2000);
  assert.equal(restartDelay(10),30000);
});
test("local stop terminates supervised child without reconnecting",async()=>{
  const controller=new AbortController();
  let launches=0;
  let child:ReturnType<typeof spawn>|undefined;
  const ok=await supervise({
    launch:()=>{launches++;return child=spawn(process.execPath,["-e","setInterval(()=>{},1000)"],{stdio:"ignore",windowsHide:true});},
    ready:async()=>{controller.abort();return true;},
    signal:controller.signal,audit:()=>{}
  });
  assert.equal(ok,true);
  assert.equal(launches,1);
  assert.ok(child && (child.exitCode!==null || child.signalCode!==null));
});
test("an exited tunnel cancels its pending probe before a retry",{timeout:8000},async()=>{
  const events:string[]=[];
  let probes=0;
  const completed=await supervise({
    launch:()=>spawn(process.execPath,["-e","process.exit(1)"],{stdio:"ignore",windowsHide:true}),
    ready:async (_attempt,signal)=>{
      probes++;
      await pause(5000,undefined,{signal});
      return true;
    },
    signal:AbortSignal.timeout(6000),audit:e=>events.push(e),maxFailures:2,sleep:async()=>{}
  });
  assert.equal(completed,false);
  assert.equal(probes,2);
  assert.equal(events.filter(e=>e.startsWith("tunnel.reconnecting")).length,1);
  assert.ok(!events.includes("tunnel.ready"));
});
test("batch edits preview, preflight all hashes, commit and reject duplicates",async t=>{
  const folder="batch-test-"+randomUUID();
  const dir=join(root,folder);
  await mkdir(dir);
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const a=folder+"/a.txt",b=folder+"/b.txt";
  const first=await change(a,"create","original A"),second=await change(b,"create","original B");
  const items=[{path:a,sha256:first.sha256,edits:[{old_text:"original",new_text:"updated",expected:1}]},{path:b,sha256:second.sha256,edits:[{old_text:"original",new_text:"updated",expected:1}]}];
  const signal=AbortSignal.timeout(15000);
  assert.equal((await editFiles(items,false,signal)).status,"preview");
  assert.equal(await readFile(join(dir,"a.txt"),"utf8"),"original A");
  await assert.rejects(()=>editFiles([items[0]!,{...items[1]!,sha256:"0".repeat(64)}],true,signal),/File changed/);
  assert.equal(await readFile(join(dir,"a.txt"),"utf8"),"original A");
  await assert.rejects(()=>editFiles([items[0]!,items[0]!],true,signal),/Duplicate/);
  assert.equal((await editFiles(items,true,signal)).status,"completed");
  assert.equal(await readFile(join(dir,"a.txt"),"utf8"),"updated A");
  assert.equal(await readFile(join(dir,"b.txt"),"utf8"),"updated B");
  assert.equal(needsReview("edit_files",false,true,false,false),false);
});
test("literal alternatives find matches beyond the initial snippet and report column",async t=>{
  const folder="terms-test-"+randomUUID();
  const dir=join(root,folder);
  await mkdir(dir);
  t.after(()=>rm(dir,{recursive:true,force:true}));
  await change(folder+"/a.ts","create","x".repeat(600)+"secondTerm\nfirstTerm\nneither");
  const rows:any[]=[];
  const stats={scanned:0,skipped:0,oversize:0};
  assert.equal(await scanMatches(folder,"firstTerm",true,AbortSignal.timeout(10000),stats,{alternatives:["secondTerm"],caseSensitive:true},row=>{rows.push(row);return true;}),true);
  assert.equal(rows.length,2);
  assert.equal(rows[0].column,601);
  assert.match(rows[0].text,/secondTerm/);
  assert.equal(rows[1].column,1);
});

test("reconnect verifies executable integrity before relaunch and refuses changed executable",async()=>{
  const events:string[]=[];
  let verifications=0,launches=0;
  const ok=await supervise({
    verify:async()=>{if(++verifications===2)throw new Error("Integrity failure");},
    launch:()=>{launches++;return spawn(process.execPath,["-e","process.exit(1)"],{stdio:"ignore",windowsHide:true});},
    ready:async()=>false,signal:AbortSignal.timeout(10000),audit:e=>events.push(e),
    sleep:async(_ms,_value,options)=>pause(10,undefined,options)
  });
  assert.equal(ok,false);
  assert.equal(launches,1);
  assert.equal(verifications,2);
  assert.ok(events.some(e=>e.startsWith("tunnel.integrity_failed")));
});
test("literal case-insensitive search retains Unicode columns and escapes metacharacters",async t=>{
  const folder="unicode-search-test-"+randomUUID();
  const dir=join(root,folder);
  await mkdir(dir);
  t.after(()=>rm(dir,{recursive:true,force:true}));
  await change(folder+"/a.txt","create","\u0130 + A.*B\nAxxB");
  const rows:any[]=[];
  assert.equal(await scanMatches(folder,"a.*b",true,AbortSignal.timeout(10000),{scanned:0,skipped:0,oversize:0},{},row=>{rows.push(row);return true;}),true);
  assert.equal(rows.length,1);
  assert.equal(rows[0].column,5);
});
