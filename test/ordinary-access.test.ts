import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdir,rm,copyFile,writeFile,readFile,mkdtemp,symlink} from "node:fs/promises";
import {join} from "node:path";
import {homedir} from "node:os";
import {pathToFileURL} from "node:url";
import {randomUUID} from "node:crypto";
import {base,root,policy} from "../src/local.ts";
import {startBridge,localHeader} from "../src/bridge.ts";
import {Client} from "@modelcontextprotocol/client";
import {StreamableHTTPClientTransport} from "@modelcontextprotocol/client";
import {Sessions} from "../src/sessions.ts";

test("configured drives and aliases allow ordinary absolute paths but protect sensitive boundaries",async t=>{
  const dir=await mkdtemp(join(homedir(),"pd-scope-test-")),app=join(dir,"app"),extra=join(dir,"extra");
  await mkdir(join(app,"src"),{recursive:true});await mkdir(join(app,"Workspace"));await mkdir(join(app,"node_modules"));await mkdir(extra);
  const zodLink=join(app,"node_modules","zod");
  await symlink(join(base,"node_modules","zod"),zodLink,"junction");
  t.after(async()=>{await rm(zodLink,{force:true}).catch(()=>{});await rm(dir,{recursive:true,force:true});});
  await copyFile(join(base,"src","local.ts"),join(app,"src","local.ts"));
  await copyFile(join(base,"src","redact.ts"),join(app,"src","redact.ts"));
  await copyFile(join(base,"src","env.ts"),join(app,"src","env.ts"));
  await copyFile(join(base,"src","settings-policy.ts"),join(app,"src","settings-policy.ts"));
  await copyFile(join(base,"src","runtime-config.ts"),join(app,"src","runtime-config.ts"));
  const drive=dir[0]!.toUpperCase();
  await writeFile(join(app,"settings.json"),JSON.stringify({...policy,root:"Workspace",ordinaryDrives:[drive],additionalRoots:{extra}}));
  const m=await import(pathToFileURL(join(app,"src","local.ts")).href);
  assert.equal(m.file("@extra/a.txt"),join(extra,"a.txt"));
  assert.equal(m.file(join(extra,"a.txt")),join(extra,"a.txt"));
  assert.equal(m.file(drive+":\\",true),drive+":\\");
  assert.throws(()=>m.file(drive+":\\"));
  assert.throws(()=>m.file(join(app,"settings.json")));
  assert.throws(()=>m.file(dir));
  assert.throws(()=>m.file("@extra/../app/settings.json"));
  assert.throws(()=>m.file("@extra/.ssh/id_rsa"));
  assert.throws(()=>m.file(drive+":\\Windows\\System32\\test.txt"));
  assert.throws(()=>m.file(drive+":\\Users\\OtherPrivateProfile\\Documents\\x.txt"));
  assert.throws(()=>m.file(drive+":\\pagefile.sys"));
  assert.throws(()=>m.file(drive+":\\Program Files (x86)\\test.txt"));
  assert.throws(()=>m.file(drive+":\\$WINDOWS.~BT\\test.txt"));
  assert.equal(m.file("@extra/.gitignore"),join(extra,".gitignore"));
  assert.equal(m.file(join(extra,".editorconfig")),join(extra,".editorconfig"));
  assert.throws(()=>m.file("@extra/.gitignore/hidden.txt"));
  assert.throws(()=>m.file("@extra/.env"));
  assert.throws(()=>m.file("@extra/.git/config"));
  assert.equal(m.file("@extra/.github/workflows/ci.yml"),join(extra,".github","workflows","ci.yml"));
  assert.equal(m.file("@extra/.prettierrc.json"),join(extra,".prettierrc.json"));
  assert.throws(()=>m.file("@extra/.github/.env"));
  assert.throws(()=>m.file("@extra/.github/.ssh/id_rsa"));
  assert.throws(()=>m.file(drive+":\\foo\\..\\bar.txt"));
  assert.throws(()=>m.file("Z:\\test.txt"));
  assert.equal(m.file(m.workspacePath(join(extra,"a.txt"))),join(extra,"a.txt"));
});

test("routine batch editing and safe process diagnostics need no local dialog",async t=>{
  const dir="routine-access-"+randomUUID();await mkdir(join(root,dir));
  t.after(()=>rm(join(root,dir),{recursive:true,force:true}));
  const events:string[]=[];
  const bridge=await startBridge(e=>events.push(e),"routine");
  const client=new Client({name:"routine-access-test",version:"1"});
  t.after(async()=>{await client.close();await bridge.stop();});
  await client.connect(new StreamableHTTPClientTransport(bridge.url,{requestInit:{headers:{[localHeader]:bridge.secret}}}));
  async function call(name:string,args:Record<string,unknown>){
    const res=await client.callTool({name,arguments:args});
    assert.ok(!res.isError,JSON.stringify(res.content));
    return JSON.parse((res.content as {text:string}[])[0]!.text);
  }
  const path=dir+"/a.txt";
  const made=await call("write_file",{path,mode:"create",content:"old"});
  const batch={files:[{path,sha256:made.sha256,edits:[{old_text:"old",new_text:"new"}]}]};
  assert.equal((await call("edit_files",batch)).status,"preview");
  assert.equal((await call("edit_files",{...batch,apply:true})).status,"completed");
  assert.equal(await readFile(join(root,dir,"a.txt"),"utf8"),"new");
  await call("write_file",{path:dir+"/.gitignore",mode:"create",content:"node_modules/\\n"});
  assert.equal((await call("read_file",{path:dir+"/.gitignore"})).text,"node_modules/\\n");
  await call("create_directory",{path:dir+"/.github"});
  await call("write_file",{path:dir+"/.github/README.md",mode:"create",content:"ordinary repository metadata"});
  assert.equal((await call("read_file",{path:dir+"/.github/README.md"})).text,"ordinary repository metadata");
  await call("write_file",{path:dir+"/.prettierrc.json",mode:"create",content:"{}"});
  assert.equal((await call("read_file",{path:dir+"/.prettierrc.json"})).text,"{}");
  assert.equal((await call("list_directory",{path:dir})).results.some((v:any)=>v.path.endsWith(".github")),true);
  const hidden=await client.callTool({name:"create_directory",arguments:{path:dir+"/.editorconfig"}});
  assert.equal(hidden.isError,true);
  assert.equal((await call("list_directory",{path:dir})).results.some((v:any)=>v.path.endsWith(".gitignore")),true);
  assert.ok((await call("list_processes",{limit:2})).total>0);
  assert.equal((await call("list_processes",{pid:process.pid})).pid,process.pid);
  const refused=await client.callTool({name:"start_process",arguments:{shell:"ssh",host:"example.invalid",share_text_output:true}});
  assert.equal(refused.isError,true);
  assert.match((refused.content as {text:string}[])[0]!.text,/local shells and commands/);
  assert.equal(events.some(e=>e.includes("approval.waiting")),false);
});

test("one-shot output sharing is scoped to its session and new input revokes it",async t=>{
  const sessions=new Sessions();t.after(()=>sessions.close());
  const signal=AbortSignal.timeout(10000);
  const a=await sessions.start("powershell","Write-Output 'ready'; [Console]::ReadLine() | Out-Null",undefined,1000,signal,"output",true);
  assert.equal(sessions.canShare(a.session),true);
  const b=await sessions.start("powershell","Write-Output 'other'",undefined,1000,signal,"exit");
  assert.equal(sessions.canShare(b.session),false);
  await sessions.input(a.session,"\n",true,1000,signal);
  assert.equal(sessions.canShare(a.session),false);
});

test("directory paths accept trailing separators, byte pagination preserves escaped text",async t=>{
  const dir="pagination-test-"+randomUUID();await mkdir(join(root,dir));
  t.after(()=>rm(join(root,dir),{recursive:true,force:true}));
  const {readText,browse}=await import("../src/files.ts");
  const {file}=await import("../src/local.ts");
  assert.equal(file(dir+"/",true),join(root,dir));
  assert.equal(file(join(root,dir)+"\\",true),join(root,dir));
  const data="\u0001".repeat(48000)+"😀\nfinal";
  await writeFile(join(root,dir,"text.txt"),data,"utf8");
  const pages:string[]=[];let cursor=0;
  for(let i=0;i<20;i++){
    const page=await readText(dir+"/text.txt",cursor,48000);
    assert.ok(typeof page.text==="string");pages.push(page.text!);
    assert.ok(JSON.stringify(page).length<130000);
    if(page.next===null)break;
    assert.ok(typeof page.next==="number"&&page.next>cursor);cursor=page.next!;
  }
  assert.equal(pages.join(""),data);
  const listing=await browse(join(root,dir)+"\\",undefined,false,false,0,10,AbortSignal.timeout(10000));
  assert.equal(listing.results.length,1);
});

test("batch reads preserve successful items and result metadata recovery needs no approval",async t=>{
  const dir="recovery-test-"+randomUUID();await mkdir(join(root,dir));
  t.after(()=>rm(join(root,dir),{recursive:true,force:true}));
  await writeFile(join(root,dir,"present.txt"),"ordinary content");
  const events:string[]=[];
  const bridge=await startBridge(e=>events.push(e),"routine");
  const client=new Client({name:"recovery-test",version:"1"});
  t.after(async()=>{await client.close();await bridge.stop();});
  await client.connect(new StreamableHTTPClientTransport(bridge.url,{requestInit:{headers:{[localHeader]:bridge.secret}}}));
  const result=await client.callTool({name:"read_files",arguments:{paths:[dir+"/missing.txt",dir+"/present.txt"],continue_on_error:true}});
  assert.ok(!result.isError);
  const items=JSON.parse((result.content as {text:string}[])[0]!.text);
  assert.match(items[0].error,/not found/i);
  assert.equal(items[1].text,"ordinary content");
  const id=result._meta?.call_id;
  assert.equal(typeof id,"string");
  const recovered=await client.callTool({name:"get_tool_result",arguments:{id,include_result:false}});
  assert.ok(!recovered.isError);
  const status=JSON.parse((recovered.content as {text:string}[])[0]!.text);
  assert.equal(status.id,id);
  assert.equal(status.status,"returned");
  assert.equal(status.resultAvailable,true);
  assert.equal("result" in status,false);
  assert.equal(events.some(e=>e.includes("approval.waiting")),false);
});

test("search pages honor serialized response budget without dropping matches",async t=>{
  const dir="search-budget-"+randomUUID();await mkdir(join(root,dir));
  t.after(()=>rm(join(root,dir),{recursive:true,force:true}));
  const {browse}=await import("../src/files.ts");
  await writeFile(join(root,dir,"content.txt"),("needle"+String.fromCharCode(1).repeat(340)+"\n").repeat(150));
  let cursor=0;
  const lines:number[]=[];
  for(let i=0;i<10;i++){
    const page=await browse(dir,"needle",true,true,cursor,150,AbortSignal.timeout(10000));
    assert.ok(JSON.stringify(page).length<130000);
    lines.push(...page.results.map(row=>(row as {line:number}).line));
    if(page.next===null)break;
    assert.ok(page.next>cursor);cursor=page.next;
  }
  assert.deepEqual(lines,Array.from({length:150},(_,i)=>i+1));
});

test("conditional text reads detect same-size atomic replacement",async t=>{
  const dir="stamp-test-"+randomUUID();await mkdir(join(root,dir));
  t.after(()=>rm(join(root,dir),{recursive:true,force:true}));
  const {change,readText}=await import("../src/files.ts");
  const {stat,utimes}=await import("node:fs/promises");
  const path=dir+"/file.txt",absolute=join(root,path);
  const initial=await change(path,"create","first");
  const before=await readText(path,0,100);
  const dates=await stat(absolute);
  await change(path,"replace","other",initial.sha256);
  await utimes(absolute,dates.atime,dates.mtime);
  const after=await readText(path,0,100,before.stamp);
  assert.notEqual(after.stamp,before.stamp);
  assert.equal(after.text,"other");
});
