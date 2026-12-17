import {test} from "node:test";
import assert from "node:assert/strict";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {mkdtemp,rm,symlink,mkdir} from "node:fs/promises";
import {basename,join} from "node:path";
import {desktop} from "../src/desktop.ts";
import {ApprovalFailure,policy,root} from "../src/local.ts";
import {routineDiagnostic,savedWorkspaceCommand} from "../src/terminal-review.ts";
import {Sessions} from "../src/sessions.ts";

test("persistent rules match only a locally specified command in the default workspace",()=>{
  const saved=["powershell Write-Output 'hello'","cmd echo *"];
  const exact={shell:"powershell",command:"Write-Output 'hello'",terminal:"pipe"};
  assert.ok(savedWorkspaceCommand(exact,saved));
  assert.ok(!savedWorkspaceCommand(exact,[]));
  for(const change of [{command:exact.command+"; pwd"},{shell:"cmd"},{cwd:"."},{host:"other"},
    {terminal:"native"},{share_text_output:false},{shell:"cmd",command:"echo anything"}])
    assert.equal(savedWorkspaceCommand({...exact,...change},saved),false);
});

test("only exact pipe diagnostics qualify for routine output sharing",()=>{
  const base={shell:"cmd",terminal:"pipe",command:"echo pd-check-9172"};
  assert.equal(routineDiagnostic(base),true);
  for(const command of ["ver","cd","chdir","Echo OK 12.3"])assert.ok(routineDiagnostic({...base,command}));
  for(const command of ["echo ok\r\nver","echo %TEMP%","echo test>file","echo a & ver","echo a|ver",
    "echo !x!","echo ^x","echo \"hi\"","echo name\n","cd other","cmd /c ver","echo λ","ver > file",""])
    assert.equal(routineDiagnostic({...base,command}),false,command);
  for(const change of [{terminal:"native"},{shell:"ssh"},{share_text_output:false},{host:"any"}])
    assert.equal(routineDiagnostic({...base,...change}),false);
  const ps={...base,shell:"powershell"};
  assert.ok(routineDiagnostic({...ps,command:"Get-Location"}));
  for(const command of ["Get-Date; Get-Location","Get-Date | Out-File x","Get-Location\n","pwd > file"])
    assert.equal(routineDiagnostic({...ps,command}),false);
});

test("routine diagnostics avoid both approvals while explicit output review and REVIEW stay enforced",async t=>{
  for(const routine of [true,false]){
    let shown=0;
    const app=desktop(()=>{},false,undefined,routine,async()=>{
      shown++;throw new ApprovalFailure("declined","Declined by test.");
    },undefined,false);
    const [a,b]=InMemoryTransport.createLinkedPair();
    const server=app.server(),client=new Client({name:"terminal-policy",version:"1"});
    t.after(async()=>{await client.close();await server.close();await app.close();});
    await server.connect(b);await client.connect(a);
    const args={shell:"cmd",command:"echo pd-check-9172",wait_for:"exit",wait_ms:6000};
    const result=await client.callTool({name:"start_process",arguments:args});
    if(routine){
      assert.ok(!result.isError);
      assert.equal(JSON.parse((result.content as {text:string}[])[0]!.text).output.trim(),"pd-check-9172");
      assert.equal(shown,0);
    }else{assert.ok(result.isError);assert.equal(shown,1);}
    const separate=await client.callTool({name:"start_process",arguments:{...args,share_text_output:false}});
    assert.ok(separate.isError);
    assert.equal(shown,routine?1:2);
    assert.ok(!(await client.listTools()).tools.some(x=>x.name==="terminal_review_decision"));
  }
});

test("locally saved commands bypass repeated review only for the exact launch",async t=>{
  const saved=policy.workspaceCommands;
  policy.workspaceCommands=["powershell Write-Output 'Build check'"];
  t.after(()=>{policy.workspaceCommands=saved;});
  const app=desktop(()=>{},false,undefined,true,async()=>{
    throw new Error("unexpected native review");
  },undefined,true);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"saved-command-test",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();});
  await server.connect(b);await client.connect(a);
  const run=(command:string)=>client.callTool({name:"start_process",arguments:{
    shell:"powershell",command,wait_for:"exit",wait_ms:8000
  }});
  const exact="Write-Output 'Build check'";
  const result=await run(exact);
  assert.equal(JSON.parse((result.content as {text:string}[])[0]!.text).output.trim(),"Build check");
  assert.ok((await run(exact+"; pwd"))._meta?.terminalCard);
  policy.workspaceCommands=[];
  assert.ok((await run(exact))._meta?.terminalCard);
});

test("a card is single use, has no model-visible proof and cannot substitute a different command",async t=>{
  let started=0;
  const app=desktop(e=>{if(e.includes("start_process.execution.started"))started++;},false,undefined,true,
    async()=>{throw new Error("unexpected native review");},undefined,true);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"card-test",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();});
  await server.connect(b);await client.connect(a);
  const tools=(await client.listTools()).tools;
  assert.deepEqual((tools.find(x=>x.name==="terminal_review_decision")?._meta?.ui as any)?.visibility,["app"]);
  const uri=(tools.find(x=>x.name==="start_process")!._meta?.ui as any).resourceUri;
  const resource=await client.readResource({uri});
  assert.ok(resource.contents[0]?.mimeType?.includes("mcp-app"));
  const call=(name:string,args:Record<string,unknown>)=>client.callTool({name,arguments:args});
  const body=(res:any)=>JSON.parse(res.content[0].text);
  const args={shell:"cmd",command:"echo pending & echo approved",wait_for:"exit",wait_ms:8000};
  const result=await call("start_process",args);
  const {id,proof,exact}=result._meta?.terminalCard as any;
  assert.equal(body(result).operationMayHaveRun,false);
  assert.equal(JSON.parse(exact).command,args.command);
  assert.equal(JSON.stringify([result.content,result.structuredContent]).includes(proof),false);
  const prior=await call("get_tool_result",{id});
  assert.equal(body(prior).resultAvailable,false);
  assert.ok(!JSON.stringify(prior).includes(proof));
  const decision={id,proof,choice:"allow"};
  assert.ok((await call("terminal_review_decision",{...decision,proof:"A".repeat(43)})).isError);
  assert.ok((await call("terminal_review_decision",{...decision,command:"echo other"})).isError);
  assert.equal(started,0);
  const [first,again]=await Promise.all([call("terminal_review_decision",decision),call("terminal_review_decision",decision)]);
  assert.equal([first,again].filter(r=>!r.isError).length,1);
  assert.equal(started,1);
  const recovered=body(await call("get_tool_result",{id}));
  assert.equal(recovered.result.exit,0);
  assert.match(recovered.result.output,/approved/);
  const denied=await call("start_process",args);
  const card=denied._meta?.terminalCard as any;
  await call("terminal_review_decision",{id:card.id,proof:card.proof,choice:"deny"});
  const status=body(await call("get_tool_result",{id:card.id}));
  assert.equal(status.operationMayHaveRun,false);
  assert.equal(status.failureCode,"approval_declined");
  assert.equal(started,1);

  // Reviewing a later input must not authorize a previously queued one.
  const decide=async(res:any)=>{
    const {id,proof}=res._meta.terminalCard;
    return ((await call("terminal_review_decision",{id,proof,choice:"allow"})).structuredContent as any).status;
  };
  const opened=await call("start_process",{shell:"cmd",wait_for:"prompt",wait_ms:5000});
  assert.equal(await decide(opened),"completed");
  const session=body(await call("get_tool_result",{id:body(opened).callId})).result.session;
  const one=await call("send_input",{session,text:"echo first\r\n",wait_ms:1200});
  const two=await call("send_input",{session,text:"echo second\r\n",wait_ms:1200});
  assert.equal(await decide(two),"completed");
  assert.equal(await decide(one),"failed");
  const stale=body(await call("get_tool_result",{id:body(one).callId}));
  assert.equal(stale.operationMayHaveRun,false);
  await call("stop_process",{session});
});

test("guarded launch uses the selected folder, preserves stderr and refuses a junction",async t=>{
  const folder=await mkdtemp(join(root,"launch-test-"));
  const sessions=new Sessions();
  t.after(async()=>{sessions.close();await rm(folder,{recursive:true,force:true,maxRetries:4});});
  await mkdir(join(folder,"real"));
  await symlink(join(folder,"real"),join(folder,"link"),"junction");
  const signal=AbortSignal.timeout(15000);
  const run=(name:string)=>sessions.start("cmd","cd & echo diagnostic 1>&2",undefined,6000,signal,"exit",false,basename(folder)+"/"+name);
  const ok=await run("real");
  assert.equal(ok.exit,0);
  assert.ok(ok.output.includes(join(folder,"real")));
  assert.match(ok.output,/diagnostic/);
  await assert.rejects(run("link"),/linked|locked/);
  assert.ok(sessions.list().every(s=>s.done));
});
