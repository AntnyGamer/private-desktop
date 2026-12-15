import {test} from "node:test";
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {ApprovalFailure,waitForApprovalDialog,env} from "../src/local.ts";

const helper=(script:string,signal:AbortSignal)=>spawn(process.execPath,["-e",script],{env,windowsHide:true,signal});
const reason=(expected:string)=>(e:unknown)=>e instanceof ApprovalFailure&&e.reason===expected;

test("approval watchdog allows a full decision window after startup",async()=>{
  const signal=AbortSignal.timeout(10000);
  const child=helper("setTimeout(()=>{process.stdout.write('review.shown\\n');setTimeout(()=>process.exit(0),1800)},1600)",signal);
  let shown=0;
  await waitForApprovalDialog(child,signal,()=>{shown++;},3000,3500);
  assert.equal(shown,1);
});

test("approval watchdog rejects a missing window or a hung visible helper",async()=>{
  const signal=AbortSignal.timeout(5000);
  await assert.rejects(waitForApprovalDialog(helper("setInterval(()=>{},100)",signal),signal,undefined,400,1000),reason("unavailable"));
  await assert.rejects(waitForApprovalDialog(helper("process.stdout.write('review.shown\\n');setInterval(()=>{},100)",signal),signal,undefined,1500,400),reason("expired"));
});

test("approval completion requires a shown window and a positive decision",async()=>{
  const signal=AbortSignal.timeout(5000);
  for(const [script,expected] of [
    ["process.exit(0)","unavailable"],
    ["process.stdout.write('review.shown\\n',()=>process.exit(1))","declined"],
    ["process.stdout.write('review.shown\\n',()=>process.exit(3))","expired"]
  ]){
    await assert.rejects(waitForApprovalDialog(helper(script!,signal),signal,undefined,1500,1000),reason(expected!));
  }
});
