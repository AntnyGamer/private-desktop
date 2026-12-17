import {reviewedCall} from "./review-client.ts";
import {test} from "node:test";
import assert from "node:assert/strict";
import {Sessions,detectPrompt} from "../src/sessions.ts";
import {desktop} from "../src/desktop.ts";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";

test("prompt recognition handles ANSI sequences, REPLs, shell and confirmation prompts",()=>{
  for(const [text,kind] of [
    ["\x1b]0;PowerShell\x07\x1b[32mPS C:\\Workspace>\x1b[0m ","shell"],
    ["C:\\Workspace>","shell"],["Windows banner\x1b[4;1HC:\\Workspace>\x1b[?25h","shell"],["In [3]: ","repl"],["\r\n>>> ","repl"],
    ["sqlite> ","database"],["postgres=> ","database"],
    ["Continue? [Y/n] ","confirmation"],["Password: ","sensitive_input"]
  ])assert.equal(detectPrompt(text!),kind,text);
  for(const text of ["completed > 5\n","ordinary output\n","value=","name#","PS C:\\Workspace>\nfinished"])assert.equal(detectPrompt(text),undefined,text);
});

test("prompt wait after input cannot reuse a stale prompt",async t=>{
  const sessions=new Sessions();t.after(()=>sessions.close());
  const signal=AbortSignal.timeout(15000);
  const command="[Console]::Write('>>> '); [Console]::ReadLine() | Out-Null; [Console]::Write([char]27+'[0m'); Start-Sleep -Milliseconds 550; [Console]::WriteLine(); [Console]::Write('>>> '); Start-Sleep -Seconds 5";
  const first=await sessions.start("powershell",command,undefined,5000,signal,"prompt");
  assert.equal(first.promptKind,"repl");
  const started=performance.now();
  const next=await sessions.input(first.session,"test\n",false,4000,signal,false,"prompt");
  assert.ok(performance.now()-started>=500,"Returned before fresh prompt");
  assert.equal(next.promptKind,"repl");
  assert.match(next.output,/>>>/);
});

test("local shell startup can combine output consent but new input still requires approval",async t=>{
  const reviews:string[]=[];
  const app=desktop(()=>{},false,undefined,true);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"shell-consent",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();});
  await server.connect(b);await client.connect(a);
  const call=reviewedCall(client,action=>{reviews.push(action);return "allow";});
  const result=await call("start_process",{shell:"cmd",terminal:"native",wait_for:"prompt",wait_ms:4000});
  assert.ok(!result.isError,JSON.stringify(result.content));
  const data=JSON.parse((result.content as {text:string}[])[0]!.text);
  assert.equal(data.promptKind,"shell",data.output);
  assert.equal(reviews.length,1);
  assert.match(reviews[0]!,/^REQUEST AND SHARE TEXT/);
  const output=await client.callTool({name:"read_process_output",arguments:{session:data.session,cursor:0,wait_ms:0}});
  assert.ok(!output.isError);
  assert.equal(reviews.length,1);
  const invalid=await client.callTool({name:"start_process",arguments:{shell:"ssh",host:"example.invalid",terminal:"native"}});
  assert.ok(invalid.isError);
  assert.equal(reviews.length,1);
  const input=await call("send_input",{session:data.session,text:"echo SHELL-OK\r",wait_for:"prompt",wait_ms:4000});
  assert.ok(!input.isError,JSON.stringify(input.content));
  assert.equal(reviews.length,2);
  assert.match(JSON.parse((input.content as {text:string}[])[0]!.text).output,/SHELL-OK/);
});
