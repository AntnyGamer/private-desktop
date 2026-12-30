import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdir,rm,readFile} from "node:fs/promises";
import {join} from "node:path";
import {randomUUID} from "node:crypto";
import {root} from "../src/local.ts";
import {formatOp,ImageResult} from "../src/extras.ts";
import {desktop} from "../src/desktop.ts";
import {InMemoryTransport} from "@modelcontextprotocol/client";
import {Client} from "@modelcontextprotocol/client";

test("PDF Markdown creation, page edits, metadata, and atomic hash checks",async t=>{
  const folder="pdf-pages-"+randomUUID(),path=folder+"/sample.pdf";
  await mkdir(join(root,folder));t.after(()=>rm(join(root,folder),{recursive:true,force:true}));
  const app=desktop(()=>{},false,undefined,true);
  const [a,b]=InMemoryTransport.createLinkedPair();
  const server=app.server(),client=new Client({name:"pdf-test",version:"1"});
  t.after(async()=>{await client.close();await server.close();await app.close();});
  await server.connect(b);await client.connect(a);
  const call=(name:string,arguments_:Record<string,unknown>)=>client.callTool({name,arguments:arguments_});
  const data=(result:Awaited<ReturnType<typeof call>>)=>{assert.ok(!result.isError,JSON.stringify(result.content));return JSON.parse((result.content as {text:string}[])[0]!.text);};
  const made=data(await call("write_pdf",{path,page_size:"a4",text:"# First heading\n## Subheading\n- **Bold** and *italic*\n1. Numbered\n<literal>\n---page---\nSecond page"}));
  assert.match(made.sha256,/^[a-f0-9]{64}$/);
  const before=data(await call("read_file",{path,document_limit:5}));
  assert.equal(before.total,2);
  assert.match(before.pages[0].text,/First heading/);
  assert.match(before.pages[0].text,/Bold and italic/);
  assert.doesNotMatch(before.pages[0].text,/\*\*Bold\*\*/);
  assert.match(before.pages[0].text,/<literal>/);
  assert.ok(Math.abs(before.pages[0].widthPoints-595.28)<1);
  const oldBytes=await readFile(join(root,path));
  const invalid=await call("write_pdf",{path,sha256:made.sha256,page_operations:[{type:"delete",page_indexes:[1]},{type:"rotate",page_indexes:[9],degrees:90}]});
  assert.ok(invalid.isError);
  assert.deepEqual(await readFile(join(root,path)),oldBytes);
  const edited=data(await call("write_pdf",{path,sha256:made.sha256,page_operations:[{type:"delete",page_indexes:[1]},{type:"rotate",page_indexes:[0],degrees:90},{type:"insert",page_index:1,text:"# Inserted page"}]}));
  const after=data(await call("read_file",{path,document_limit:5}));
  assert.equal(after.total,2);
  assert.equal(after.pages[0].rotation,90);
  assert.match(after.pages[0].text,/First heading/);
  assert.match(after.pages[1].text,/Inserted page/);
  assert.doesNotMatch(after.pages[1].text,/Second page/);
  assert.equal(after.sha256,edited.sha256);
  const stale=await call("write_pdf",{path,sha256:made.sha256,page_operations:[{type:"delete",page_indexes:[0]}]});
  assert.ok(stale.isError);
  assert.equal(data(await call("read_file",{path})).sha256,edited.sha256);
  const preview=await formatOp(path,"pdf","render",{offset:0},AbortSignal.timeout(10000));
  assert.ok(preview instanceof ImageResult);
  assert.equal(Buffer.from(preview.data,"base64").subarray(0,2).toString("hex"),"ffd8");
});

test("PDF reading and rendering support a document larger than the default edit limit",async t=>{
  const {execFile}=await import("node:child_process");
  const {promisify}=await import("node:util");
  const {stat}=await import("node:fs/promises");
  const {base,env,policy}=await import("../src/local.ts");
  const pdfReadFloor=Math.max(policy.editMiB,32)*1024*1024;
  const targetBytes=policy.editMiB<32?Math.min((policy.editMiB+1)*1024*1024,pdfReadFloor-65536):9*1024*1024;
  const folder="large-pdf-"+randomUUID(),path=folder+"/large.pdf",absolute=join(root,path);
  await mkdir(join(root,folder));
  t.after(()=>rm(join(root,folder),{recursive:true,force:true}));
  const script=[
    "import sys",
    "from pypdf import PdfWriter",
    "from pypdf.generic import DecodedStreamObject, NameObject",
    "w=PdfWriter()",
    "p=w.add_blank_page(width=612,height=792)",
    "stream=DecodedStreamObject()",
    "stream.set_data(b'%'+b'a'*int(sys.argv[2])+b'\\n')",
    "p[NameObject('/Contents')]=w._add_object(stream)",
    "w.write(sys.argv[1])"
  ].join("\n");
  await promisify(execFile)(join(base,".runtime","formats-env","Scripts","python.exe"),["-I","-c",script,absolute,String(targetBytes)],{env,windowsHide:true,timeout:30000});
  const pdfSize=(await stat(absolute)).size;
  assert.ok(pdfSize>(policy.editMiB<32?policy.editMiB:8)*1024*1024);
  const signal=AbortSignal.timeout(30000);
  const result=await formatOp(path,"pdf","read",{offset:0,limit:1},signal) as {total:number;pages:{noExtractableText:boolean}[]};
  assert.equal(result.total,1);
  assert.equal(result.pages[0]?.noExtractableText,true);
  assert.ok(await formatOp(path,"pdf","render",{offset:0},signal) instanceof ImageResult);
});
