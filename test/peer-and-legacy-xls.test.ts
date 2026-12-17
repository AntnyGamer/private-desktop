import {test} from "node:test";
import assert from "node:assert/strict";
import {randomUUID} from "node:crypto";
import {spawnSync} from "node:child_process";
import {mkdir,rm,writeFile,unlink} from "node:fs/promises";
import {join} from "node:path";
import {root,base} from "../src/local.ts";
import {startBridge} from "../src/bridge.ts";
import {descriptor,protect,unprotect,runPipe} from "../src/peer.ts";
import {formatOp} from "../src/extras.ts";
import {editLegacyXls} from "../src/legacy-xls.ts";

test("DPAPI and peer relay: live loopback discovery, read and recursive routing refusal",async t=>{
  const signal=AbortSignal.timeout(25000);
  const cipher=await protect("disposable test string",signal);
  assert.notEqual(cipher,"disposable test string");
  assert.equal(await unprotect(cipher,signal),"disposable test string");
  const bridge=await startBridge(()=>{},"trusted");
  t.after(()=>bridge.stop());
  await writeFile(descriptor,await protect(JSON.stringify({url:bridge.url.href,secret:bridge.secret}),signal),{flag:"wx"});
  t.after(()=>unlink(descriptor));
  const proxy=(data:object)=>runPipe(process.execPath,[join(base,"src","peer-proxy.ts")],JSON.stringify(data),signal);
  const status=JSON.parse(await proxy({status:true}));
  assert.ok(status.tools.includes("device_call"));
  assert.ok(status.tools.includes("edit_legacy_spreadsheet"));
  const result=JSON.parse(await proxy({tool:"get_capabilities",args:{}}));
  assert.equal(result.result.isError,undefined);
  assert.ok(JSON.parse(result.result.content[0].text).formats.includes("xls"));
  await assert.rejects(()=>proxy({tool:"device_call",args:{}}));
});

const excelRegistered=spawnSync("C:\\Windows\\System32\\reg.exe",["query","HKCR\\Excel.Application\\CLSID"],{stdio:"ignore",windowsHide:true}).status===0;
test("legacy XLS native edit on a disposable workbook",{skip:excelRegistered?false:"Microsoft Excel COM is not registered"},async t=>{
  const signal=AbortSignal.timeout(65000);
  const folder="legacy-test-"+randomUUID();
  await mkdir(join(root,folder));
  t.after(()=>rm(join(root,folder),{recursive:true,force:true}));
  const file=folder+"/test.xls";
  const made=await formatOp(file,"xls","create",{sheets:{Sheet1:[["A","B"],[2,3]]}},signal) as any;
  await editLegacyXls(file,"Sheet1","B2:B2",[[9]],made.sha256,signal);
  const read=await formatOp(file,"xls","read",{sheet:"Sheet1",range:"A1:B2"},signal) as any;
  assert.deepEqual(read.rows,[["A","B"],[2,9]]);
});

import {parsePeers} from "../src/peer-policy.ts";

test("device aliases stay unique and remote paths use a single Windows representation",()=>{
  const peer={id:"pc",name:" Family PC ",host:"family-pc",install:"D:\\Private Desktop\\"};
  assert.deepEqual(parsePeers([peer]),[{...peer,name:"Family PC",install:"D:/Private Desktop"}]);
  assert.throws(()=>parsePeers([peer,{...peer,id:"PC"}]));
  assert.throws(()=>parsePeers([{...peer,install:"D:/../Other"}]));
  assert.throws(()=>parsePeers([{...peer,host:"-oOption"}]));
  assert.deepEqual(parsePeers([]),[]);
});
