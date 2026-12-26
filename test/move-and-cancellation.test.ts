import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdir,rm,readFile,stat} from "node:fs/promises";
import {join} from "node:path";
import {randomUUID} from "node:crypto";
import {root} from "../src/local.ts";
import {change,organize,putBinary,removeRegular,digest} from "../src/files.ts";

test("no-overwrite moves preserve files and directories, including Unicode names",async t=>{
  const folder="move-test-"+randomUUID();
  const dir=join(root,folder);
  await mkdir(dir);
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const path=(name:string)=>folder+"/"+name;
  const signal=AbortSignal.timeout(20000);
  await change(path("source-é.txt"),"create","original");
  await change(path("existing.txt"),"create","destination");
  await assert.rejects(()=>organize(path("source-é.txt"),path("existing.txt"),signal),/Destination exists/);
  assert.equal(await readFile(join(dir,"source-é.txt"),"utf8"),"original");
  assert.equal(await readFile(join(dir,"existing.txt"),"utf8"),"destination");
  await organize(path("source-é.txt"),path("moved-😀.txt"),signal);
  assert.equal(await readFile(join(dir,"moved-😀.txt"),"utf8"),"original");
  await assert.rejects(()=>stat(join(dir,"source-é.txt")),{code:"ENOENT"});
  await organize(path("old directory"),undefined,signal);
  await change(path("old directory/inside.txt"),"create","inside");
  await organize(path("old directory"),path("new directory"),signal);
  assert.equal(await readFile(join(dir,"new directory","inside.txt"),"utf8"),"inside");
});

test("already cancelled operations cannot commit file changes",async t=>{
  const folder="cancel-test-"+randomUUID();
  const dir=join(root,folder);
  await mkdir(dir);
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const path=folder+"/test.txt";
  const made=await change(path,"create","original");
  const signal=AbortSignal.abort();
  await assert.rejects(()=>change(path,"replace","changed",made.sha256,undefined,1,signal),{name:"AbortError"});
  await assert.rejects(()=>putBinary(path,Buffer.from("changed"),made.sha256,signal),{name:"AbortError"});
  await assert.rejects(()=>removeRegular(path,made.sha256,signal),{name:"AbortError"});
  await assert.rejects(()=>organize(path,folder+"/moved.txt",signal),{name:"AbortError"});
  await assert.rejects(()=>digest(path,signal),{name:"AbortError"});
  assert.equal(await readFile(join(dir,"test.txt"),"utf8"),"original");
  await assert.rejects(()=>stat(join(dir,"moved.txt")),{code:"ENOENT"});
});
