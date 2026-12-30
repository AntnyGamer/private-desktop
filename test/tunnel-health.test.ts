import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {probeReady,ready} from "../src/tunnel.ts";
import {supervise} from "../src/supervisor.ts";
import {spawn} from "node:child_process";

test("readiness checks reject invalid endpoints and bound the complete response lifecycle",{timeout:8000},async t=>{
  const dir=await mkdtemp(join(tmpdir(),"private-desktop-health-"));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const path=join(dir,"health.url");
  await writeFile(path,"http://example.com:1234");
  const fetchMock=t.mock.method(globalThis,"fetch",async (_url:Parameters<typeof fetch>[0],_init?:RequestInit)=>new Response(null,{status:200}));
  assert.equal(await ready(path),false);
  for(const port of ["0","01234","65536","1234/other"]){
    await writeFile(path,"http://127.0.0.1:"+port);
    assert.equal(await ready(path),false);
  }
  assert.equal(fetchMock.mock.callCount(),0);
  await writeFile(path,"http://127.0.0.1:1234\n");
  assert.equal(await ready(path),true);
  fetchMock.mock.mockImplementation(async()=>new Response(null,{status:503}));
  assert.equal(await ready(path),false);
  let requestSignal:AbortSignal|undefined;
  fetchMock.mock.mockImplementation(async (_url,init)=>{
    requestSignal=init?.signal??undefined;
    return new Response(new ReadableStream({cancel:()=>new Promise<void>(()=>{})}));
  });
  await assert.rejects(ready(path),/Local readiness timed out/);
  assert.equal(requestSignal?.aborted,true);
});

test("a disconnect aborts an in-flight readiness request",{timeout:5000},async t=>{
  const dir=await mkdtemp(join(tmpdir(),"private-desktop-cancel-"));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const path=join(dir,"health.url");
  await writeFile(path,"http://127.0.0.1:1234");
  const stop=new AbortController();
  const started=Promise.withResolvers<void>();
  t.mock.method(globalThis,"fetch",(_url:Parameters<typeof fetch>[0],init?:RequestInit)=>{
    const signal=init!.signal!;
    return new Promise<Response>((_resolve,reject)=>{
      signal.addEventListener("abort",()=>reject(signal.reason),{once:true});
      started.resolve();
    });
  });
  const check=ready(path,stop.signal);
  await started.promise;
  stop.abort(new Error("Stopped by user"));
  await assert.rejects(check,/Stopped by user/);
});

test("probeReady reports allowlisted reasons and supervisor ignores a single transient miss",{timeout:5000},async t=>{
  const dir=await mkdtemp(join(tmpdir(),"private-desktop-probe-"));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const path=join(dir,"health.url");
  await writeFile(path,"http://127.0.0.1:1234");
  const fetchMock=t.mock.method(globalThis,"fetch",async()=>new Response(null,{status:503}));
  assert.deepEqual(await probeReady(path),{ok:false,reason:"http_503"});
  fetchMock.mock.mockImplementation(async()=>{throw new TypeError("fetch failed");});
  assert.deepEqual(await probeReady(path),{ok:false,reason:"network_error"});
  const events:string[]=[];
  const stop=new AbortController();
  const sequence=[true,false,true,false,false,true];
  let i=0;
  const ok=await supervise({
    launch:()=>spawn(process.execPath,["-e","setInterval(()=>{},1000)"],{stdio:"ignore",windowsHide:true}),
    ready:async()=>true,
    probeReady:async()=>{
      const next=sequence[i++];
      if(i>=sequence.length)stop.abort();
      return next?{ok:true}:{ok:false,reason:i===2?"http_503":"timeout"};
    },
    signal:stop.signal,audit:e=>events.push(e),sleep:async()=>{}
  });
  assert.equal(ok,true);
  const readinessEvents = events
    .filter(e=>e==="tunnel.waiting"||e==="tunnel.ready"||e.startsWith("tunnel.readiness_"))
    .map(e=>{
      const [name] = e.split(" | ");
      const reason = /\breason=([a-z0-9_]+)/.exec(e)?.[1];
      return reason ? { name, reason } : { name };
    });
  assert.deepEqual(readinessEvents,[
    { name: "tunnel.ready" },
    { name: "tunnel.readiness_transient", reason: "http_503" },
    { name: "tunnel.readiness_transient", reason: "timeout" },
    { name: "tunnel.waiting" },
    { name: "tunnel.readiness_reason", reason: "timeout" }
  ]);
});
