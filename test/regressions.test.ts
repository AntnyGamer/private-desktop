import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { EventEmitter, once } from "node:events";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import { startBridge, localHeader } from "../src/bridge.ts";
import { clientOptions, createTunnelLogParser, testId } from "../src/tunnel.ts";
import { supervise } from "../src/supervisor.ts";
import { maintainLink, authorization } from "../src/public-link.ts";
import { computeUnifiedDiff, replaceInFiles, scanMatches } from "../src/files.ts";
import { formatOp } from "../src/extras.ts";
import { base, root } from "../src/local.ts";
import { BrowserSessions } from "../src/browser.ts";
import {
  generatePeerIdentity,
  sha256Base64Url,
  startDirectPeerServer,
  type PairedControllerRecord
} from "../src/peer-direct.ts";
import { forwardToBridge, PeerRpcError } from "../src/peer-rpc.ts";
import { formatsPythonPath } from "../src/runtime-config.ts";

function fakeChild() {
  const child = new EventEmitter() as any;
  child.pid = 99999;
  child.kill = () => {
    setImmediate(() => child.emit("close", 0, "SIGTERM"));
    return true;
  };
  return child;
}

test("clientOptions validates tunnel IDs, keys, and strips ambient env", () => {
  const app = { url: new URL("http://127.0.0.1:12345/mcp"), secret: "secret-abc" } as any;
  assert.throws(() => clientOptions(app, "bad-id", "valid-key"), /Invalid tunnel settings/);
  assert.throws(() => clientOptions(app, testId, "sk-admin-123456"), /Invalid tunnel settings/);
  assert.throws(() => clientOptions(app, testId, "has space"), /Invalid tunnel settings/);
  const opts = clientOptions(app, testId, "runtime-key");
  assert.equal(opts.env.CONTROL_PLANE_API_KEY, "runtime-key");
  assert.equal(opts.env.HTTP_PROXY, undefined);
  assert.equal(opts.env.NODE_OPTIONS, undefined);
});

test("createTunnelLogParser allowlists diagnostics, drops secrets/oversized lines, and rate-limits", () => {
  const events: string[] = [];
  const parser = createTunnelLogParser(e => events.push(e));
  const stream = new EventEmitter() as any;
  stream.setEncoding = () => {};
  parser(stream);

  const secretPayload = JSON.stringify({
    level: "error",
    msg: "failed to poll https://secret.example/token?api_key=TOPSECRET123",
    error: "controlplane client: rate_limit_exceeded Bearer LEAKME999",
    status: 429,
    rpc_method: "tools/call"
  });
  stream.emit("data", secretPayload + "\n");
  // Duplicate within 15 s dedup window must be ignored.
  stream.emit("data", secretPayload + "\n");
  // Oversized line (>8 KiB) must be dropped without breaking subsequent lines.
  stream.emit("data", "x".repeat(9000) + "\n");
  stream.emit("data", JSON.stringify({ level: "warn", msg: "connect timeout secret-xyz" }) + "\n");
  stream.emit("end");

  const joined = events.join("\n");
  assert.equal(events.length, 2, joined);
  assert.match(events[0]!, /tunnel\.upstream_status.*status=429.*error_code=rate_limit_exceeded/);
  assert.match(events[1]!, /tunnel\.connect_error/);
  assert.doesNotMatch(joined, /TOPSECRET123|LEAKME999|secret-xyz|secret\.example/);
});

test("supervisor handles persistent backoff, launch throws, and stop_timeout cleanly", async () => {
  // Synchronous launch throw respects maxFailures.
  const launchEvents: string[] = [];
  const launchOk = await supervise({
    launch: () => { throw new Error("boom"); },
    ready: async () => false,
    signal: AbortSignal.timeout(5000),
    audit: e => launchEvents.push(e),
    maxFailures: 2,
    sleep: async () => {}
  });
  assert.equal(launchOk, false);
  assert.ok(launchEvents.some(e => e.startsWith("tunnel.launch_failed")));
  assert.ok(launchEvents.some(e => e.startsWith("tunnel.restart_limit")));

  // Persistent mode retries past maxFailures without exiting early.
  const stop = new AbortController();
  let persistentLaunches = 0;
  const delays: number[] = [];
  const persistentOk = await supervise({
    launch: () => {
      persistentLaunches++;
      const c = fakeChild();
      if (persistentLaunches >= 4) setImmediate(() => stop.abort());
      else setImmediate(() => c.emit("close", 1, null));
      return c;
    },
    ready: async () => false,
    signal: stop.signal,
    audit: () => {},
    maxFailures: 2,
    persistent: true,
    sleep: async ms => { delays.push(ms); await new Promise<void>(r => setImmediate(r)); }
  });
  assert.equal(persistentOk, true);
  assert.ok(persistentLaunches >= 4);
  assert.ok(delays.length >= 3 && delays[1]! > delays[0]!);
});

test("bridge returns 429 above concurrency limit and keeps keep-alive sockets open on GET/HEAD 405", async t => {
  const bridge = await startBridge(() => {}, "routine");
  t.after(() => bridge.stop());

  const getRes = await fetch(bridge.url, {
    method: "GET",
    headers: { [localHeader]: bridge.secret }
  });
  assert.equal(getRes.status, 405);
  assert.equal(getRes.headers.get("allow"), "POST");
  assert.notEqual(getRes.headers.get("connection"), "close");

  const { request: httpRequest } = await import("node:http");
  const held: ReturnType<typeof httpRequest>[] = [];
  t.after(() => { for (const r of held) r.destroy(); });
  // Fill all 16 active request slots with incomplete bodies so the 17th deterministically hits HTTP 429.
  for (let i = 0; i < 16; i++) {
    const req = httpRequest(bridge.url, {
      method: "POST",
      headers: { [localHeader]: bridge.secret, "Content-Type": "application/json", "Content-Length": "2" }
    });
    req.on("error", () => {});
    req.write("{");
    held.push(req);
  }
  let saw429 = false;
  for (let attempt = 0; attempt < 40 && !saw429; attempt++) {
    const res = await fetch(bridge.url, {
      method: "POST",
      headers: { [localHeader]: bridge.secret, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_local_drives", arguments: {} } })
    });
    saw429 = res.status === 429;
    if (!saw429) await pause(5);
  }
  assert.equal(saw429, true, "Expected HTTP 429 when all 16 active slots are occupied");
  for (const r of held) r.destroy();
});

test("maintainLink returns explicit busy error above 8 concurrent calls", async t => {
  const wsMagic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  let busyReply: any;
  const busySeen = Promise.withResolvers<void>();
  const releaseCalls = Promise.withResolvers<void>();

  const encodeServerText = (text: string) => {
    const payload = Buffer.from(text, "utf8");
    const hdr = payload.length < 126
      ? Buffer.from([0x81, payload.length])
      : Buffer.from([0x81, 126, (payload.length >> 8) & 0xff, payload.length & 0xff]);
    return Buffer.concat([hdr, payload]);
  };

  const server = createServer();
  server.on("upgrade", (req, socket) => {
    const accept = createHash("sha1").update(String(req.headers["sec-websocket-key"]) + wsMagic).digest("base64");
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    let buf = Buffer.alloc(0);
    socket.on("data", chunk => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const op = buf[0]! & 0x0f;
        let len = buf[1]! & 0x7f;
        let off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        if (buf.length < off + 4 + len) return;
        const mask = buf.subarray(off, off + 4);
        const data = Buffer.from(buf.subarray(off + 4, off + 4 + len));
        for (let i = 0; i < data.length; i++) data[i] = data[i]! ^ mask[i & 3]!;
        buf = buf.subarray(off + 4 + len);
        if (op === 0x1) {
          const parsed = JSON.parse(data.toString("utf8"));
          if (parsed.id === "00000000-0000-4000-8000-000000000009") {
            busyReply = parsed;
            busySeen.resolve();
          }
        }
      }
    });
    const deadline = Date.now() + 10000;
    for (let i = 1; i <= 9; i++) {
      socket.write(encodeServerText(JSON.stringify({
        id: `00000000-0000-4000-8000-00000000000${i}`,
        deadline,
        call: { tool: "list_directory", args: {} }
      })));
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const stop = new AbortController();
  t.after(() => { stop.abort(); releaseCalls.resolve(); server.close(); server.closeAllConnections(); });
  const origin = `http://127.0.0.1:${(server.address() as any).port}`;
  const pc = { account: "a".repeat(64), id: randomUUID(), secret: "b".repeat(64) };
  assert.ok(authorization(pc).startsWith("Device "));
  const link = maintainLink(origin, pc, stop.signal, async () => {
    await releaseCalls.promise;
    return { content: [{ type: "text", text: "ok" }] };
  }, () => {});
  const busyTimer = new AbortController();
  try {
    await Promise.race([busySeen.promise, pause(5000, undefined, { signal: busyTimer.signal }).then(() => assert.fail("Timed out waiting for busy reply"))]);
  } finally { busyTimer.abort(); }
  assert.equal(busyReply?.data?.isError, true);
  assert.match(busyReply?.data?.content?.[0]?.text ?? "", /busy/i);
  stop.abort();
  releaseCalls.resolve();
  await link;
});

test("edit_spreadsheet rejects formulas on xlsx unless allow_formulas=true", async t => {
  const folder = "xlsx-formula-" + randomUUID();
  const dir = join(root, folder);
  await mkdir(dir, { recursive: true });
  t.after(() => rm(dir, { recursive: true, force: true }));
  const rel = folder + "/calc.xlsx";
  const sig = AbortSignal.timeout(15000);
  const created = await formatOp(rel, "xlsx", "create", { sheets: { S1: [["x"]] } }, sig) as { sha256: string };
  await assert.rejects(
    () => formatOp(rel, "xlsx", "edit", { sheet: "S1", range: "A1:A1", rows: [["=1+1"]], allow_formulas: false }, sig, created.sha256),
    /Formulas are disabled/i
  );
  const edited = await formatOp(rel, "xlsx", "edit", { sheet: "S1", range: "A1:A1", rows: [["=1+1"]], allow_formulas: true }, sig, created.sha256) as { sha256: string };
  assert.ok(edited.sha256 !== created.sha256);
});

test("files: jsOnlyRegex replaceInFiles, multiline literal scanMatches, and encoding diff flag", async t => {
  const folder = "files-reg-" + randomUUID();
  const dir = join(root, folder);
  await mkdir(dir, { recursive: true });
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(join(dir, "sample.txt"), "foo_123 foo_456 ab-ab cd-ef\nline1\nline2\n", "utf8");
  await writeFile(join(dir, "bin.dat"), Buffer.from("foo_123 ab-ab\0binary"));
  const sig = AbortSignal.timeout(15000);

  // Lookbehind and named backreference must search text contents and skip binary files.
  const preview = await replaceInFiles({
    path: folder,
    query: "(?<=foo_)\\d+",
    replacement: "NUM",
    regex: true,
    apply: false
  }, sig) as { totalFiles: number; totalReplacements: number };
  assert.equal(preview.totalFiles, 1);
  assert.equal(preview.totalReplacements, 2);

  const backRefPreview = await replaceInFiles({
    path: folder,
    query: "(?<word>[a-z]{2})-\\k<word>",
    replacement: "DUP",
    regex: true,
    apply: false
  }, sig) as { totalFiles: number; totalReplacements: number };
  assert.equal(backRefPreview.totalFiles, 1);
  assert.equal(backRefPreview.totalReplacements, 1);

  // Multi-line literal needle must match across line boundary, including case-insensitive alternatives.
  const rows: any[] = [];
  await scanMatches(folder, "line1\nline2", true, sig, { scanned: 0, skipped: 0, oversize: 0 }, {}, r => { rows.push(r); return true; });
  assert.equal(rows.length, 1);
  assert.equal(rows[0].line, 2);

  const altRows: any[] = [];
  await scanMatches(folder, "LINE1\nLINE2", true, sig, { scanned: 0, skipped: 0, oversize: 0 }, { alternatives: ["FOO_456"] }, r => { altRows.push(r); return true; });
  assert.equal(altRows.length, 2);
  assert.deepEqual(altRows.map(r => r.line).sort((a, b) => a - b), [1, 2]);

  // Same normalized text with BOM difference is not merely a line-ending change.
  const diffBom = computeUnifiedDiff("\ufeffhello\n", "hello\n", "a", "b");
  assert.ok(!diffBom.lineEndingOnly);
  const diffCrLf = computeUnifiedDiff("hello\r\n", "hello\n", "a", "b");
  assert.equal(diffCrLf.lineEndingOnly, true);
});

test("BrowserSessions canShareScreenshot does not fall through to lastAttach for live out-of-scope session", () => {
  const mgr = new BrowserSessions(undefined, undefined, undefined, false);
  const id = randomUUID();
  (mgr as any).lastAttach = {
    id, engine: "edge", url: "https://example.com/", match: "address",
    origin: "https://example.com", shareScreenshots: true, maxExpires: Date.now() + 60000
  };
  (mgr as any).entry = {
    id, attached: true, engine: "edge", manualSignIn: true, shareScreenshots: false,
    origin: "https://example.com", expires: Date.now() + 60000, maxExpires: Date.now() + 60000,
    browser: { isConnected: () => true }, page: { isClosed: () => false, url: () => "https://example.com/" }
  };
  assert.equal(mgr.canShareScreenshot(id), false);
});

test("direct peer server protects pairing code on capacity limit, rejects bad control JSON, and awaits saves on stop", async t => {
  const saved: PairedControllerRecord[][] = [];
  let releaseSave: (() => void) | undefined;
  const saveStarted = Promise.withResolvers<void>();
  let blockSave = false;
  const initial: PairedControllerRecord[] = Array.from({ length: 32 }, (_, i) => ({
    id: "ctrl-" + i,
    name: "Ctrl " + i,
    tokenHash: sha256Base64Url(randomBytes(32).toString("base64url")),
    pairedAt: new Date().toISOString()
  }));
  const identity = generatePeerIdentity();
  const handle = await startDirectPeerServer({
    identity,
    bridge: { url: "http://127.0.0.1:1/mcp", secret: "x".repeat(43) },
    deviceName: "TestPC",
    version: "2.0.0",
    preferredPort: 0,
    bindHost: "127.0.0.1",
    preferLoopbackHosts: true,
    loadControllers: async () => [...initial],
    saveControllers: async list => {
      if (blockSave) {
        saveStarted.resolve();
        await new Promise<void>(resolve => { releaseSave = resolve; });
      }
      saved.push(list);
    },
    onStopRequested: () => {},
    createPairingOnStart: true
  });
  t.after(() => { releaseSave?.(); return handle.stop(); });
  const baseUrl = `https://127.0.0.1:${handle.port}`;
  const tlsReq = async (path: string, body: string, headers: Record<string, string> = {}) => {
    const https = await import("node:https");
    return new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = https.request(baseUrl + path, {
        method: "POST",
        rejectUnauthorized: false,
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body), ...headers }
      }, res => {
        let data = "";
        res.setEncoding("utf8");
        res.on("data", c => { data += c; });
        res.on("end", () => resolve({ status: res.statusCode ?? 0, body: data }));
      });
      req.on("error", reject);
      req.end(body);
    });
  };

  // Malformed JSON on /control/* returns 400 (not 500).
  const badJson = await tlsReq("/control/revoke", "{bad", { "x-private-pc-control": handle.control.secret });
  assert.equal(badJson.status, 400);

  // Full capacity (32) returns 409 without consuming the active pairing code.
  const statusBefore = handle.getStatus();
  assert.ok(statusBefore.pairingCode);
  const rawSecret = JSON.parse(Buffer.from(statusBefore.pairingCode.slice(4), "base64url").toString("utf8")).s;
  const fullResp = await tlsReq("/pair", JSON.stringify({ secret: rawSecret, clientName: "Extra" }));
  assert.equal(fullResp.status, 409);
  assert.equal(handle.getStatus().pairingCode, statusBefore.pairingCode, "Pairing code must stay active after 409");

  // stop() must wait for an in-flight controller write.
  blockSave = true;
  const revokePromise = tlsReq("/control/revoke", JSON.stringify({ controllerId: "ctrl-0" }), {
    "x-private-pc-control": handle.control.secret
  });
  await saveStarted.promise;
  let stopped = false;
  const stopPromise = handle.stop().then(() => { stopped = true; });
  await pause(40);
  assert.equal(stopped, false, "stop() must wait for controllerWrites");
  releaseSave?.();
  await Promise.all([revokePromise, stopPromise]);
  assert.equal(stopped, true);
  assert.equal(saved.at(-1)?.length, 31);
});

test("forwardToBridge maps mid-body abort/timeout to PeerRpcError peer_timeout (504)", async t => {
  const srv = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.write('{"partial":');
  });
  srv.listen(0, "127.0.0.1");
  await once(srv, "listening");
  t.after(() => { srv.close(); srv.closeAllConnections(); });
  const endpoint = { url: `http://127.0.0.1:${(srv.address() as any).port}/mcp`, secret: "s".repeat(43) };
  await assert.rejects(
    () => forwardToBridge(endpoint, { status: true }, "2.0.0", AbortSignal.timeout(150)),
    (err: unknown) => err instanceof PeerRpcError && err.code === "peer_timeout" && err.status === 504
  );
});

test("read-sqlite.py handles non-finite floats, EXPLAIN write denial, and public-url.py enforces IPv6/RGBA/downscaling", () => {
  const py = formatsPythonPath(base);
  const res = spawnSync(py, ["-I", "-c", `
import base64, importlib.util, io, json, os, sqlite3, subprocess, sys, tempfile
from PIL import Image

sspec = importlib.util.spec_from_file_location("read_sqlite", sys.argv[1])
sm = importlib.util.module_from_spec(sspec)
sspec.loader.exec_module(sm)
assert json.dumps(sm.format_cell(float("inf")), allow_nan=False) == '"inf"'
assert json.dumps(sm.format_cell(float("nan")), allow_nan=False) == '"nan"'

with tempfile.TemporaryDirectory() as td:
    db = os.path.join(td, "t.sqlite")
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE t (x TEXT)")
    con.execute("INSERT INTO t VALUES (?)", ("a" * 4000,))
    con.commit()
    con.close()
    denied = subprocess.run([sys.executable, "-I", sys.argv[1]], input=json.dumps({
        "path": db, "action": "query", "query": "EXPLAIN INSERT INTO t VALUES ('x')"
    }), text=True, capture_output=True)
    assert denied.returncode == 1
    assert "Refused non-read-only SQL operation." in denied.stdout

pspec = importlib.util.spec_from_file_location("public_url", sys.argv[2])
pm = importlib.util.module_from_spec(pspec)
pspec.loader.exec_module(pm)
assert pm.allowed_ip("2606:4700:4700::1111") is True
assert pm.allowed_ip("fe80::1") is False
assert pm.allowed_ip("fd00::1") is False
buf = io.BytesIO()
Image.new("RGBA", (8, 8), (0, 0, 0, 0)).save(buf, format="PNG")
class Resp:
    status = 200
    def getheader(self, k, d=""):
        return "image/png" if k.lower() == "content-type" else d
    def read(self, n=-1):
        return self._b.read(n)
    def __init__(self, b): self._b = io.BytesIO(b)
out = pm.handle_response("https://example.com/t.png", Resp(buf.getvalue()), 1024)
rendered = Image.open(io.BytesIO(base64.b64decode(out["image"])))
r, g, b = rendered.getpixel((4, 4))
assert r > 240 and g > 240 and b > 240, f"Expected white canvas, got {(r, g, b)}"

# Noisy 1200x1200 image must downscale to fit preview budget rather than failing.
noisy = Image.frombytes("RGB", (1200, 1200), os.urandom(1200 * 1200 * 3))
nbuf = io.BytesIO()
noisy.save(nbuf, format="PNG")
nout = pm.handle_response("https://example.com/noisy.png", Resp(nbuf.getvalue()), 1024)
assert nout["isImage"] is True and len(nout["image"]) <= 115000 and nout["previewWidth"] < 1200
print("py-reg-ok")
`, join(base, "src", "read-sqlite.py"), join(base, "src", "public-url.py")], { encoding: "utf8", windowsHide: true });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stdout.trim(), "py-reg-ok");
});

test("sanitizeConsoleUrl keeps [redacted] unencoded and needsOutputReview respects peerApproved for read_binary", async () => {
  const { sanitizeConsoleUrl } = await import("../src/redact.ts");
  const { needsOutputReview } = await import("../src/desktop.ts");
  assert.equal(sanitizeConsoleUrl("https://example.com/p?next=sk-123456789012"), "https://example.com/p?next=[redacted]");
  assert.equal(sanitizeConsoleUrl("https://example.com/p?next=Bearer+sk-123456789012"), "https://example.com/p?next=Bearer%20[redacted]");
  assert.equal(needsOutputReview({
    name: "read_binary", trusted: false, external: false, reviewOutput: true,
    combined: false, sharedSession: false, outputGrant: false, publicFetchCombined: false,
    image: false, screenshotGrant: false, peerApproved: true
  }), false);
});
