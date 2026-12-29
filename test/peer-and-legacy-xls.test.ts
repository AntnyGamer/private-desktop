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
  assert.ok(status.tools.includes("edit_spreadsheet"));
  const result=JSON.parse(await proxy({tool:"get_config",args:{include_capabilities:true}}));
  assert.equal(result.result.isError,undefined);
  assert.ok(JSON.parse(result.result.content[0].text).capabilities.formats.includes("xls"));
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

import {parsePeers,parseEndpoint,parseSshTarget,suggestDeviceName,generateDeviceId} from "../src/peer-policy.ts";
import {classifySshError,PipeError} from "../src/peer.ts";
import {
  callLocalPeerControl,
  DirectPeerError,
  encodePairingCode,
  exchangeDirectPeer,
  generatePeerIdentity,
  pairDirectPeer,
  parsePairingCode,
  pinnedPost,
  sha256Base64Url,
  startDirectPeerServer,
  type PairedControllerRecord
} from "../src/peer-direct.ts";

test("device aliases stay unique and remote paths use a single Windows representation",()=>{
  const peer={id:"pc",name:" Family PC ",host:"family-pc",install:"D:\\Private Desktop\\"};
  assert.deepEqual(parsePeers([peer]),[{...peer,name:"Family PC",install:"D:/Private Desktop"}]);
  assert.throws(()=>parsePeers([peer,{...peer,id:"PC"}]));
  assert.throws(()=>parsePeers([{...peer,install:"D:/../Other"}]));
  assert.throws(()=>parsePeers([{...peer,host:"-oOption"}]));
  assert.throws(()=>parsePeers([{...peer,host:"host;whoami"}]));
  assert.deepEqual(parsePeers([]),[]);

  // Alias-free SSH targets and optional auto-detected install folder
  assert.deepEqual(parsePeers([{id:"direct-ssh",name:"Laptop",host:"alice@192.168.1.42:2222"}]),[
    {id:"direct-ssh",name:"Laptop",host:"alice@192.168.1.42:2222"}
  ]);
  assert.deepEqual(parsePeers([{id:"blank-install",name:"Laptop",host:"laptop.local",install:"  "}]),[
    {id:"blank-install",name:"Laptop",host:"laptop.local"}
  ]);
  assert.deepEqual(parsePeers([{id:"parens",name:"Office",host:"office",install:"C:\\Program Files (x86)\\Private Desktop"}]),[
    {id:"parens",name:"Office",host:"office",install:"C:/Program Files (x86)/Private Desktop"}
  ]);
  assert.deepEqual(parseSshTarget("alice@[fe80::1]:2222"),{
    target:"alice@fe80::1",user:"alice",host:"fe80::1",port:2222,displayHost:"alice@[fe80::1]:2222"
  });
  assert.equal(suggestDeviceName("alice@office-pc.local:2222"),"Office PC");
  assert.equal(suggestDeviceName("192.168.1.42"),"PC 192.168.1.42");
  assert.equal(generateDeviceId("Office PC",["local","office-pc"]),"office-pc-2");

  // Direct peer schema rejects missing pin or embedded secrets
  const pin=sha256Base64Url("sample-cert");
  const direct={id:"office",name:"Office",transport:"direct" as const,endpoints:["192.168.1.42:47832"],certPin:pin};
  assert.deepEqual(parsePeers([direct]),[direct]);
  assert.throws(()=>parsePeers([{...direct,token:"must-not-be-in-peers-json"}]));
  assert.throws(()=>parsePeers([{...direct,endpoints:["bad-endpoint"]}]));
  assert.throws(()=>parsePeers([{...direct,certPin:"short"}]));
  assert.deepEqual(parseEndpoint("[::1]:47832"),{host:"::1",port:47832});
  assert.equal(parseEndpoint("[::1]:99999"),null);
});

test("SSH errors produce clear actionable messages without leaking secrets",()=>{
  assert.match(classifySshError("my-pc",undefined,new PipeError("err",255,"Host key verification failed."),false),/not trusted yet/i);
  assert.match(classifySshError("my-pc",undefined,new PipeError("err",255,"WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!"),false),/changed/i);
  assert.match(classifySshError("my-pc",undefined,new PipeError("err",255,"Permission denied (publickey)."),false),/key auth/i);
  assert.match(classifySshError("my-pc",2222,new PipeError("err",255,"ssh: connect to host my-pc port 2222: Connection refused"),false),/sshd/i);
  assert.match(classifySshError("my-pc",undefined,new PipeError(JSON.stringify({code:"peer_not_running",error:"not running"}),1,""),false),/Start sharing/i);
  assert.match(classifySshError("my-pc",undefined,new PipeError("spawn ENOENT",null,"","ENOENT"),false),/Direct Pairing/i);
  const redacted=classifySshError("my-pc",undefined,new PipeError("err",255,"Authorization: Bearer supersecretvalue123"),false);
  assert.ok(!redacted.includes("supersecretvalue123"));
});

test("direct pairing: TLS 1.3 pin verification, single-use code, lockout, RPC, and revocation",async t=>{
  const signal=AbortSignal.timeout(25000);
  const bridge=await startBridge(()=>{},"trusted");
  t.after(()=>bridge.stop());

  let controllers:PairedControllerRecord[]=[];
  const identity=generatePeerIdentity();
  const peerVersion="test-peer-version";
  let stopped=false;
  const server=await startDirectPeerServer({
    identity,
    bridge:{url:bridge.url.href,secret:bridge.secret},
    deviceName:"Test-Peer-PC",
    version:peerVersion,
    preferredPort:0,
    bindHost:"127.0.0.1",
    preferLoopbackHosts:true,
    loadControllers:async()=>controllers,
    saveControllers:async next=>{controllers=next;},
    onStopRequested:()=>{stopped=true;},
    createPairingOnStart:true
  });
  t.after(()=>server.stop());

  const initial=await callLocalPeerControl(server.control,"/control/status",{},signal);
  assert.equal(initial.running,true);
  assert.ok(initial.pairingCode?.startsWith("pd1:"));
  const parsed=parsePairingCode(initial.pairingCode!);
  assert.equal(parsed.p,server.port);
  assert.equal(parsed.k,identity.certPin);

  // Wrong certificate pin fails BEFORE transmitting credentials.
  const badPin=sha256Base64Url("different-certificate");
  await assert.rejects(
    ()=>pinnedPost("127.0.0.1:"+server.port,badPin,"/pair",{secret:parsed.s},{},signal),
    (err:any)=>err instanceof DirectPeerError && err.code==="pin_mismatch" && err.fatal
  );

  // Control endpoint refuses unauthenticated requests.
  const unauthCtrl=await pinnedPost("127.0.0.1:"+server.port,identity.certPin,"/control/status",{},{"X-Private-PC-Control":"wrong"},signal);
  assert.equal(unauthCtrl.status,401);

  // 5 invalid pairing secrets lock out the active code.
  const wrongCode=encodePairingCode({...parsed,s:"wrongsecret1234567890"});
  for(let i=0;i<5;i++){
    await assert.rejects(
      ()=>pairDirectPeer(wrongCode,"Controller",signal),
      (err:any)=>err instanceof DirectPeerError && err.code==="pairing_rejected"
    );
  }
  await assert.rejects(
    ()=>pairDirectPeer(initial.pairingCode!,"Controller",signal),
    (err:any)=>err instanceof DirectPeerError && err.code==="pairing_expired"
  );

  // Generate a fresh code, pair cleanly, confirm single-use enforcement.
  const fresh=await callLocalPeerControl(server.control,"/control/new-code",{},signal);
  assert.ok(fresh.pairingCode);
  const paired=await pairDirectPeer(fresh.pairingCode!,"My-Laptop",signal);
  assert.equal(paired.name,"Test-Peer-PC");
  assert.equal(paired.certPin,identity.certPin);
  assert.ok(paired.token.length===43);
  await assert.rejects(
    ()=>pairDirectPeer(fresh.pairingCode!,"Replay",signal),
    (err:any)=>err instanceof DirectPeerError && err.code==="pairing_expired"
  );

  // Stored controller record contains hash only, never plaintext bearer token.
  assert.equal(controllers.length,1);
  assert.notEqual(controllers[0]!.tokenHash,paired.token);
  assert.equal(controllers[0]!.tokenHash,sha256Base64Url(paired.token));

  // Status and tool calls succeed over pinned TLS 1.3; recursive device_call refused.
  const status=JSON.parse(await exchangeDirectPeer(paired,paired.token,{status:true},signal));
  assert.equal(status.version,peerVersion);
  assert.ok(status.tools.includes("get_config"));
  const caps=JSON.parse(await exchangeDirectPeer(paired,paired.token,{tool:"get_config",args:{include_capabilities:true}},signal));
  assert.equal(caps.result.isError,undefined);
  const recursive=JSON.parse(await exchangeDirectPeer(paired,paired.token,{tool:"device_call",args:{}},signal));
  assert.equal(recursive.code,"invalid_request");

  // Wrong token fails; revoking controller immediately blocks the real token.
  await assert.rejects(
    ()=>exchangeDirectPeer(paired,"A".repeat(43),{status:true},signal),
    (err:any)=>err instanceof DirectPeerError && err.code==="peer_auth_failed"
  );
  const revoked=await callLocalPeerControl(server.control,"/control/revoke",{controllerId:paired.controllerId},signal);
  assert.equal(revoked.pairedCount,0);
  await assert.rejects(
    ()=>exchangeDirectPeer(paired,paired.token,{status:true},signal),
    (err:any)=>err instanceof DirectPeerError && err.code==="peer_auth_failed"
  );
  assert.equal(stopped,false);
});
