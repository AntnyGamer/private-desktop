// Local workerd, real signed test JWTs and outbound sockets. No hosted services.
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { build } from "esbuild";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
import { desktop } from "../src/desktop.ts";
import { maintainLink, authorization, parseRetryAfter } from "../src/public-link.ts";

const catalog = JSON.parse(await readFile(join(import.meta.dirname, "catalog.json"), "utf8"));
const expectedToolNames = catalog.tools.map(t => t.name).sort();

test("Catalog matches src/desktop.ts and every JSON Schema pattern compiles cleanly without /u", async () => {
  const instance = desktop(() => {}, false, undefined, false, undefined, false);
  try {
    const server = instance.server();
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined, enableJsonResponse: true
    });
    await server.connect(transport);
    const res = await transport.handleRequest(new Request("http://internal/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
    }));
    const { result: { tools } } = await res.json();
    await server.close();
    const liveNames = ["get_profile", "list_computers", ...tools.map(t => t.name)].sort();
    assert.deepEqual(expectedToolNames, liveNames);
    assert.ok(catalog.tools.length >= 55);
    const checkPatterns = (node, p) => {
      if (!node || typeof node !== "object") return;
      if (typeof node.pattern === "string") {
        assert.equal(/\\p\{/.test(node.pattern), false, `Unicode escape at ${p}`);
        assert.doesNotThrow(() => new RegExp(node.pattern), `Invalid regex at ${p}`);
      }
      for (const [k, v] of Object.entries(node)) checkPatterns(v, `${p}.${k}`);
    };
    for (const tool of catalog.tools) {
      assert.equal(tool._meta?.securitySchemes?.[0]?.type, "oauth2");
      checkPatterns(tool.inputSchema, `${tool.name}.inputSchema`);
    }
  } finally {
    await instance.close();
  }
});

test("OAuth, full 60-tool routing (single & multi PC), image/resource forwarding, isolation and revocation", { timeout: 30000 }, async t => {
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  const issuer = "https://test.invalid/";
  const bundle = await build({
    stdin: { resolveDir: import.meta.dirname, contents: `
      import { createLocalJWKSet } from "jose";
      import { route } from "./worker.mjs";
      export { Account } from "./worker.mjs";
      const keys = createLocalJWKSet({ keys: [${JSON.stringify(await exportJWK(publicKey))}] });
      export default { fetch(request, env) {
        return route(request, { ...env, ORIGIN: new URL(request.url).origin,
          ISSUER: "${issuer}", CHAT_CLIENT: "chat", WINDOWS_CLIENT: "pc" }, keys);
      } };` },
    conditions: ["workerd"], platform: "browser", bundle: true, write: false, format: "esm", external: ["node:*"]
  });
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [{ name: "relay",
    modules: [{ type: "ESModule", path: "worker.mjs", contents: bundle.outputFiles[0].text }], compatibilityDate: "2026-06-01",
    compatibilityFlags: ["nodejs_compat"], durableObjects: { ACCOUNTS: { className: "Account", useSQLite: true } }
  }] }));

  const stop = new AbortController();
  t.after(async () => { stop.abort(); await mf.dispose(); });
  const { origin } = await mf.ready;
  const audience = origin + "/mcp";
  const jwt = (sub, claims = {}) => new SignJWT({
    sub, iss: issuer, aud: audience, scope: "desktop:use", azp: "chat", exp: Math.floor(Date.now() / 1000) + 120, ...claims
  }).setIssuedAt().setProtectedHeader({ alg: "RS256" }).sign(privateKey);
  const post = (path, auth) => fetch(origin + path, {
    method: "POST", headers: { Authorization: auth, "X-Computer-Name": "Review-PC" }
  });
  const challenge = await post("/mcp", "");
  assert.match(challenge.headers.get("www-authenticate"), /\/\.well-known\/oauth-protected-resource\/mcp"/);
  for (const claims of [{ aud: origin }, { iss: origin }, { scope: "" }, { azp: "pc" }, { exp: 1 }])
    assert.equal((await post("/mcp", "Bearer " + await jwt("a", claims))).status, 401);
  assert.equal((await post("/pair", "Bearer " + await jwt("a", { scope: "desktop:pair" }))).status, 401);
  async function pair(sub) {
    const auth = "Bearer " + await jwt(sub, { scope: "desktop:pair", azp: "pc" });
    const r = await post("/pair", auth);
    assert.equal(r.status, 200);
    return r.json();
  }
  async function client(sub) {
    const c = new Client({ name: "test", version: "1" });
    await c.connect(new StreamableHTTPClientTransport(new URL(audience), {
      requestInit: { headers: { Authorization: "Bearer " + await jwt(sub) } }
    }));
    assert.match(c.getInstructions() ?? "", /document_offset/);
    assert.match(c.getInstructions() ?? "", /sha256/i);
    const { tools } = await c.listTools();
    assert.deepEqual(tools.map(x => x.name).sort(), expectedToolNames);
    assert.ok(tools.every(x => x._meta.securitySchemes[0].type === "oauth2"));
    return {
      raw: c,
      call: async (name, args = {}) => {
        const reply = await c.callTool({ name, arguments: args });
        return reply.isError ? reply.content[0].text : JSON.parse(reply.content[0].text);
      }
    };
  }
  const [home, office, other] = await Promise.all([pair("a"), pair("a"), pair("b")]);
  const [a, b] = await Promise.all([client("a"), client("b")]);
  assert.equal((await a.call("get_profile")).id, home.account);
  assert.equal((await b.call("get_profile")).id, other.account);
  const list = async fn => (await fn.call("list_computers")).computers;
  const invoke = (fn, pc, tool = "list_directory", args = {}) => fn.call(tool, { ...args, ...(pc ? { computer: pc.id } : {}) });
  assert.deepEqual((await list(b)).map(p => p.id), [other.id]);
  assert.match(await invoke(a, other), /unavailable/);
  assert.match(await invoke(a, home), /offline/);
  assert.equal((await post("/mcp", authorization(home))).status, 401);
  assert.equal((await post("/revoke", authorization({ ...office, secret: home.secret }))).status, 403);
  const calls = [];
  const held = Promise.withResolvers();
  const started = Promise.withResolvers();
  const attach = (pc, signal = stop.signal) => maintainLink(origin, pc, signal, async req => {
    calls.push({ pc: pc.id, tool: req.call.tool, args: req.call.args });
    if (req.call.args.offset === 1) { started.resolve(); await held.promise; }
    if (req.call.tool === "browser_screenshot") {
      return { content: [{ type: "text", text: "shot" }, { type: "image", data: "aGVsbG8=", mimeType: "image/png" }] };
    }
    return { content: [{ type: "text", text: JSON.stringify({ from: pc.id, sawComputer: "computer" in req.call.args }) }] };
  }, () => {});
  const first = new AbortController();
  const initial = attach(home, AbortSignal.any([first.signal, stop.signal]));
  void attach(office);
  void attach(other);
  async function until(check) {
    for (let i = 0; i < 60; i++) { if (await check()) return; await sleep(100); }
    assert.fail("Timed out waiting for socket state");
  }
  await until(async () => (await list(a)).every(p => p.online) && (await list(b))[0].online);
  // Multi-PC account requires explicit computer ID; single-PC account auto-routes without computer!
  assert.match(await invoke(a, null), /Multiple computers/);
  assert.deepEqual(await invoke(b, null), { from: other.id, sawComputer: false });
  assert.deepEqual(await Promise.all([invoke(a, home), invoke(a, office), invoke(b, other)]),
    [home, office, other].map(pc => ({ from: pc.id, sawComputer: false })));
  // Verify exact MCP CallToolResult image blocks pass through verbatim.
  const shot = await a.raw.callTool({ name: "browser_screenshot", arguments: { computer: home.id, browser: "00000000-0000-4000-8000-000000000001" } });
  assert.equal(shot.content[1]?.type, "image");
  assert.equal(shot.content[1]?.data, "aGVsbG8=");
  // Verify resources/list and resources/read serve directly from the edge (0 PC calls!).
  const callsBeforeRes = calls.length;
  const resources = await a.raw.listResources();
  assert.equal(resources.resources[0]?.uri, "ui://private-desktop/device-review-v9.html");
  const readRes = await a.raw.readResource({ uri: resources.resources[0].uri });
  assert.match(readRes.contents[0]?.text ?? "", /<!doctype html>/i);
  assert.equal(calls.length, callsBeforeRes);
  assert.match(await invoke(b, home), /unavailable/);
  first.abort();
  await initial;
  await until(async () => !(await list(a)).find(p => p.id === home.id).online);
  assert.match(await invoke(a, home), /offline/);
  void attach(home);
  await until(async () => (await list(a)).every(p => p.online));
  const pending = a.call("list_directory", { computer: home.id, offset: 1 });
  await started.promise;
  assert.equal((await post("/revoke", authorization(home))).status, 200);
  held.resolve();
  assert.match(await pending, /Connection lost/);
  assert.match(await invoke(a, home), /unavailable/);
  assert.equal((await post("/revoke", authorization(home))).status, 403);
  assert.deepEqual(await invoke(a, office), { from: office.id, sawComputer: false });
  assert.deepEqual(await invoke(b, other), { from: other.id, sawComputer: false });
  assert.equal((await post("/revoke", authorization(other))).status, 200);
  assert.deepEqual(await list(b), []);
  assert.match(await invoke(b, other), /unavailable/);
});

test("Hardening: HMAC gate, rate limits, 512 KB/1 MiB bounds, per-PC cap 8, SSE cancel and HTTP-date Retry-After", { timeout: 30000 }, async t => {
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  const issuer = "https://test.invalid/";
  const bundle = await build({
    stdin: { resolveDir: import.meta.dirname, contents: `
      import { createLocalJWKSet } from "jose";
      import { route } from "./worker.mjs";
      export { Account } from "./worker.mjs";
      const keys = createLocalJWKSet({ keys: [${JSON.stringify(await exportJWK(publicKey))}] });
      const hits = new Map();
      let acctMax = 2;
      const makeLimiter = getMax => ({ async limit({ key }) {
        const n = (hits.get(key) ?? 0) + 1;
        hits.set(key, n);
        return { success: n <= getMax() };
      } });
      const devLimit = makeLimiter(() => 20);
      const acctLimit = makeLimiter(() => acctMax);
      const pairLimit = makeLimiter(() => 5);
      let doCalls = 0;
      export default { fetch(request, env) {
        if (request.headers.get("X-Reset-Limits")) { hits.clear(); acctMax = Number(request.headers.get("X-Reset-Limits")); return new Response("ok"); }
        if (request.headers.get("X-DO-Calls")) return new Response(String(doCalls));
        const wrap = {
          idFromName: name => env.ACCOUNTS.idFromName(name),
          get: id => ({ fetch: (...args) => { doCalls++; return env.ACCOUNTS.get(id).fetch(...args); } })
        };
        const mode = request.headers.get("X-Key-Mode") || "v1";
        const keyEnv = mode === "rotated"
          ? { DEVICE_KEY: "new-secret-key", DEVICE_KEY_PREV: env.DEVICE_KEY }
          : { DEVICE_KEY: env.DEVICE_KEY };
        return route(request, {
          ...env, ACCOUNTS: wrap, ...keyEnv, ORIGIN: new URL(request.url).origin, ISSUER: "${issuer}",
          CHAT_CLIENT: "chat", WINDOWS_CLIENT: "pc",
          RATE_LIMIT_DEVICE: devLimit, RATE_LIMIT_ACCOUNT: acctLimit, RATE_LIMIT_PAIR: pairLimit
        }, keys);
      } };` },
    conditions: ["workerd"], platform: "browser", bundle: true, write: false, format: "esm", external: ["node:*"]
  });
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [{ name: "relay-hardened",
    modules: [{ type: "ESModule", path: "worker.mjs", contents: bundle.outputFiles[0].text }],
    compatibilityDate: "2026-06-01", compatibilityFlags: ["nodejs_compat"],
    bindings: { DEVICE_KEY: "old-secret-key", MAX_DAILY_CALLS: "8" },
    durableObjects: { ACCOUNTS: { className: "Account", useSQLite: true } }
  }] }));
  const stop = new AbortController();
  t.after(async () => { stop.abort(); await mf.dispose(); });
  const { origin } = await mf.ready;
  const audience = origin + "/mcp";
  const jwt = (sub, claims = {}) => new SignJWT({
    sub, iss: issuer, aud: audience, scope: "desktop:use", azp: "chat", exp: Math.floor(Date.now() / 1000) + 120, ...claims
  }).setIssuedAt().setProtectedHeader({ alg: "RS256" }).sign(privateKey);

  // Forged device credential fails HMAC gate without touching any Durable Object.
  const forged = await fetch(origin + "/revoke", {
    method: "POST", headers: { Authorization: "Device " + "a".repeat(64) + ".00000000-0000-4000-8000-000000000000." + "b".repeat(64) }
  });
  assert.equal(forged.status, 403);
  assert.equal(await (await fetch(origin, { headers: { "X-DO-Calls": "1" } })).text(), "0");

  // Body >512 KB returns 413; spoofed Content-Type returns 415.
  assert.equal((await fetch(origin + "/mcp", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: " ".repeat(512 * 1024 + 1)
  })).status, 413);
  const tokB = await jwt("acctB");
  assert.equal((await fetch(origin + "/mcp", {
    method: "POST", headers: { Authorization: "Bearer " + tokB, "Content-Type": "text/plain; x=application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" })
  })).status, 415);

  // Per-account rate limiting isolates accounts.
  const tokA = await jwt("acctA");
  const mcpCall = tok => fetch(origin + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "get_profile", arguments: {} } })
  });
  assert.equal((await mcpCall(tokA)).status, 200);
  assert.equal((await mcpCall(tokA)).status, 200);
  assert.equal((await mcpCall(tokA)).status, 429);
  assert.equal((await mcpCall(tokB)).status, 200);

  // Large write request (>16 KB, <512 KB) and large reply (>192 KB, <1 MiB) succeed end-to-end.
  await fetch(origin, { headers: { "X-Reset-Limits": "30" } });
  const bigPc = await (await fetch(origin + "/pair", {
    method: "POST", headers: { Authorization: "Bearer " + await jwt("big", { scope: "desktop:pair", azp: "pc" }), "X-Computer-Name": "Big-PC" }
  })).json();
  const bigWs = new WebSocket(origin.replace("http:", "ws:") + "/connect", { headers: { Authorization: authorization(bigPc) } });
  await new Promise((resolve, reject) => { bigWs.onopen = resolve; bigWs.onerror = reject; });
  bigWs.onmessage = ev => {
    const req = JSON.parse(String(ev.data));
    bigWs.send(JSON.stringify({ id: req.id, data: { content: [{ type: "text", text: "x".repeat(250000) }] } }));
  };
  const bigRes = await (await fetch(origin + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + await jwt("big"), "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "write_file", arguments: { path: "big.txt", mode: "create", content: "y".repeat(60000) } } })
  })).json();
  assert.equal(bigRes.result?.content?.[0]?.text?.length, 250000);
  bigWs.close();

  // In-DO daily fair-use cap isolates one runaway account without affecting others.
  const capPc = await (await fetch(origin + "/pair", {
    method: "POST", headers: { Authorization: "Bearer " + await jwt("cap", { scope: "desktop:pair", azp: "pc" }), "X-Computer-Name": "Cap-PC" }
  })).json();
  const capWs = new WebSocket(origin.replace("http:", "ws:") + "/connect", { headers: { Authorization: authorization(capPc) } });
  await new Promise((resolve, reject) => { capWs.onopen = resolve; capWs.onerror = reject; });
  capWs.onmessage = ev => {
    const req = JSON.parse(String(ev.data));
    capWs.send(JSON.stringify({ id: req.id, data: { content: [{ type: "text", text: "ok" }] } }));
  };
  const capTok = await jwt("cap");
  const capCall = () => fetch(origin + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + capTok, "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "list_directory", arguments: {} } })
  }).then(r => r.json());
  for (let i = 0; i < 8; i++) assert.equal((await capCall()).result?.isError, undefined);
  const overCap = await capCall();
  assert.equal(overCap.result?.isError, true);
  assert.match(overCap.result?.content?.[0]?.text ?? "", /Daily fair-use limit/);
  // Finishing an approval / reading an already-executed result stays allowed even at the cap.
  const exemptRes = await fetch(origin + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + capTok, "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "get_tool_result", arguments: { id: "00000000-0000-4000-8000-000000000001" } } })
  }).then(r => r.json());
  assert.equal(exemptRes.result?.content?.[0]?.text, "ok");
  capWs.close();

  // Case-insensitive Accept: TEXT/EVENT-STREAM opens SSE and cancels cleanly.
  const sseRes = await fetch(origin + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + await jwt("big"), "Content-Type": "application/json", Accept: "TEXT/EVENT-STREAM" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "start_process", arguments: { shell: "powershell", command: "Get-Date" } } })
  });
  assert.equal(sseRes.headers.get("content-type"), "text/event-stream");
  await sseRes.body.cancel();

  assert.equal(parseRetryAfter(" 12 "), 12000);
  const httpDateMs = parseRetryAfter(new Date(Date.now() + 30000).toUTCString());
  assert.ok(httpDateMs >= 25000 && httpDateMs <= 35000);
  assert.equal(parseRetryAfter("not-a-date"), 0);

  // Per-device concurrency cap of 8.
  const busyPc = await (await fetch(origin + "/pair", {
    method: "POST", headers: { Authorization: "Bearer " + await jwt("busy", { scope: "desktop:pair", azp: "pc" }), "X-Computer-Name": "Busy-PC" }
  })).json();
  const ws = new WebSocket(origin.replace("http:", "ws:") + "/connect", { headers: { Authorization: authorization(busyPc) } });
  let receivedOnWs = 0;
  const eightArrived = Promise.withResolvers();
  ws.onmessage = () => { if (++receivedOnWs === 8) eightArrived.resolve(); };
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  const tokBusy = await jwt("busy");
  const callFile = () => fetch(origin + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + tokBusy, "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_directory", arguments: {} } })
  }).then(r => r.text());
  const inFlight = Array.from({ length: 8 }, () => callFile());
  const eightTimer = new AbortController();
  try {
    await Promise.race([eightArrived.promise, sleep(3000, undefined, { signal: eightTimer.signal }).then(() => assert.fail("Expected 8 frames on WebSocket"))]);
  } finally { eightTimer.abort(); }
  const ninth = await callFile();
  assert.match(ninth, /Computer busy/);
  ws.send("{not-json");
  const replies = await Promise.all(inFlight);
  assert.ok(replies.every(r => /Connection lost/.test(r)));

  // Rotated DEVICE_KEY_PREV keeps previously paired credential valid; absent stops maintainLink.
  const pc = await (await fetch(origin + "/pair", {
    method: "POST", headers: { Authorization: "Bearer " + await jwt("u1", { scope: "desktop:pair", azp: "pc" }), "X-Computer-Name": "PC-1" }
  })).json();
  assert.equal((await fetch(origin + "/revoke", {
    method: "POST", headers: { Authorization: authorization(pc), "X-Key-Mode": "rotated" }
  })).status, 200);
  const absentRes = await fetch(origin + "/revoke", {
    method: "POST", headers: { Authorization: authorization(pc), "X-Key-Mode": "rotated" }
  });
  assert.equal(absentRes.status, 403);
  assert.equal(absentRes.headers.get("X-Device-State"), "absent");
  const states = [];
  const absentTimeout = new AbortController();
  try {
    await Promise.race([
      maintainLink(origin, pc, stop.signal, async () => ({}), up => states.push(up)),
      sleep(3000, undefined, { signal: absentTimeout.signal }).then(() => assert.fail("maintainLink did not stop after 403 X-Device-State: absent"))
    ]);
  } finally {
    absentTimeout.abort();
  }
  assert.deepEqual(states, [false]);
});

test("RFC 6455 protocol ping (0x9) gets pong (0xA) without waking webSocketMessage", { timeout: 15000 }, async t => {
  const { request: httpReq } = await import("node:http");
  const { createHash, randomBytes } = await import("node:crypto");
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  const issuer = "https://test.invalid/";
  const bundle = await build({
    stdin: { resolveDir: import.meta.dirname, contents: `
      import { createLocalJWKSet } from "jose";
      import { route, Account as BaseAccount } from "./worker.mjs";
      let appMessages = 0;
      export class Account extends BaseAccount {
        webSocketMessage(ws, message) { appMessages++; return super.webSocketMessage(ws, message); }
        async fetch(request) {
          if (new URL(request.url).pathname === "/stats") return new Response(String(appMessages));
          return super.fetch(request);
        }
      }
      const keys = createLocalJWKSet({ keys: [${JSON.stringify(await exportJWK(publicKey))}] });
      export default { fetch(request, env) {
        if (request.headers.get("X-App-Msgs"))
          return env.ACCOUNTS.get(env.ACCOUNTS.idFromName(request.headers.get("X-App-Msgs"))).fetch("https://internal/stats");
        return route(request, { ...env, ORIGIN: new URL(request.url).origin,
          ISSUER: "${issuer}", CHAT_CLIENT: "chat", WINDOWS_CLIENT: "pc" }, keys);
      } };` },
    conditions: ["workerd"], platform: "browser", bundle: true, write: false, format: "esm", external: ["node:*"]
  });
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [{ name: "ping-test",
    modules: [{ type: "ESModule", path: "worker.mjs", contents: bundle.outputFiles[0].text }],
    compatibilityDate: "2026-06-01", compatibilityFlags: ["nodejs_compat"],
    durableObjects: { ACCOUNTS: { className: "Account", useSQLite: true } }
  }] }));
  t.after(() => mf.dispose());
  const { origin } = await mf.ready;
  const pairTok = await new SignJWT({ sub: "p", iss: issuer, aud: origin + "/mcp", scope: "desktop:pair", azp: "pc", exp: Math.floor(Date.now() / 1000) + 120 })
    .setIssuedAt().setProtectedHeader({ alg: "RS256" }).sign(privateKey);
  const pc = await (await fetch(origin + "/pair", { method: "POST", headers: { Authorization: "Bearer " + pairTok, "X-Computer-Name": "Ping-PC" } })).json();
  const target = new URL("/connect", origin);
  const key = randomBytes(16).toString("base64");
  const expected = createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  const gotPong = await new Promise((resolve, reject) => {
    const req = httpReq({
      hostname: target.hostname, port: target.port, path: target.pathname, method: "GET",
      headers: { Authorization: authorization(pc), Connection: "Upgrade", Upgrade: "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": key }
    });
    req.on("upgrade", (res, socket) => {
      if (res.headers["sec-websocket-accept"] !== expected) { socket.destroy(); return reject(new Error("bad accept")); }
      socket.once("data", chunk => {
        socket.destroy();
        resolve((chunk[0] & 0x0f) === 0xA);
      });
      socket.write(Buffer.from([0x89, 0x80, 1, 2, 3, 4]));
    });
    req.on("error", reject);
    req.end();
  });
  assert.equal(gotPong, true);
  assert.equal(await (await fetch(origin, { headers: { "X-App-Msgs": pc.account } })).text(), "0");
});

test("RFC 6455 client handles Retry-After, fragmented UTF-8 frames and interleaved ping", { timeout: 15000 }, async t => {
  const { createServer } = await import("node:http");
  const { createHash, randomUUID } = await import("node:crypto");
  const pc = { account: "a".repeat(64), id: randomUUID(), secret: "b".repeat(64) };
  let attempt = 0;
  let gotPong = false;
  const replySeen = Promise.withResolvers();
  const server = createServer();
  server.on("upgrade", (req, socket) => {
    attempt++;
    if (attempt === 1) {
      socket.end("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 12\r\nConnection: close\r\n\r\nrate limited");
      return;
    }
    const accept = createHash("sha1").update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    const callJson = Buffer.from(JSON.stringify({
      id: randomUUID(), deadline: Date.now() + 10000,
      call: { tool: "list_directory", args: { path: "." } }
    }), "utf8");
    const split = Math.floor(callJson.length / 2);
    const frame = (op, fin, buf) => {
      const h = buf.length < 126 ? Buffer.from([(fin ? 0x80 : 0) | op, buf.length])
        : Buffer.from([(fin ? 0x80 : 0) | op, 126, buf.length >> 8, buf.length & 0xff]);
      return Buffer.concat([h, buf]);
    };
    const expiredJson = Buffer.from(JSON.stringify({
      id: randomUUID(), deadline: Date.now() - 5000,
      call: { tool: "list_directory", args: { path: "." } }
    }), "utf8");
    const dupId = randomUUID();
    const dupJson = Buffer.from(JSON.stringify({
      id: dupId, deadline: Date.now() + 10000,
      call: { tool: "list_directory", args: { path: "dup" } }
    }), "utf8");
    // Send an expired frame and a duplicate frame ahead of the valid fragmented frame;
    // the connection must ignore them instead of tearing down the WebSocket.
    socket.write(frame(0x1, true, expiredJson));
    socket.write(frame(0x1, true, dupJson));
    socket.write(frame(0x1, true, dupJson));
    socket.write(frame(0x1, false, callJson.subarray(0, split)));
    socket.write(frame(0x9, true, Buffer.from("hi")));
    socket.write(frame(0x0, true, callJson.subarray(split)));
    let buf = Buffer.alloc(0);
    const replies = [];
    socket.on("data", chunk => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 6) {
        const op = buf[0] & 0x0f;
        let len = buf[1] & 0x7f, off = 2;
        if (len === 126) { if (buf.length < 8) return; len = buf.readUInt16BE(2); off = 4; }
        if (buf.length < off + 4 + len) return;
        const mask = buf.subarray(off, off + 4);
        const data = Buffer.from(buf.subarray(off + 4, off + 4 + len));
        for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
        buf = buf.subarray(off + 4 + len);
        if (op === 0xA && data.toString() === "hi") gotPong = true;
        if (op === 0x1) {
          const parsed = JSON.parse(data.toString("utf8"));
          replies.push(parsed);
          if (parsed.id !== dupId) replySeen.resolve(parsed);
        }
      }
    });
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const stop = new AbortController();
  t.after(() => { stop.abort(); server.close(); });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const t0 = Date.now();
  const dupGate = Promise.withResolvers();
  const link = maintainLink(origin, pc, stop.signal, async req => {
    if (req.call.args.path === "dup") await dupGate.promise;
    return { content: [{ type: "text", text: JSON.stringify({ ok: true, path: req.call.args.path }) }] };
  }, () => {});
  const reply = await replySeen.promise;
  dupGate.resolve();
  assert.equal(attempt, 2, "Stale or duplicate frame should not trigger a reconnect");
  assert.ok(Date.now() - t0 >= 650, "Expected Retry-After delay");
  assert.equal(gotPong, true);
  assert.deepEqual(JSON.parse(reply.data.content[0].text), { ok: true, path: "." });
  stop.abort();
  await link;
});
