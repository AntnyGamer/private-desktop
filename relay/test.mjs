// Local workerd, real signed test JWTs and outbound sockets. No hosted services.
import test from "node:test";
import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";
import { build } from "esbuild";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { z } from "zod";
import { commandFrame, inputs } from "../src/public-tools.ts";
import { maintainLink, authorization, parseRetryAfter } from "../src/public-link.ts";

test("OAuth, concurrent PCs, isolation, revocation and reconnect", { timeout: 30000 }, async t => {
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
  const mf = new Miniflare(convertV4MiniflareOptions({workers: [{ name: "relay",
    modules: [{ type: "ESModule", path: "worker.mjs", contents: bundle.outputFiles[0].text }], compatibilityDate: "2026-06-01",
    compatibilityFlags: ["nodejs_compat"], durableObjects: { ACCOUNTS: { className: "Account", useSQLite: true } }
  }] }));

  const stop = new AbortController();
  t.after(async () => { stop.abort(); await mf.dispose(); });
  const { origin } = await mf.ready;
  const audience = origin + "/mcp";
  const jwt = (sub, claims = {}) => new SignJWT({
    sub, iss: issuer, aud: audience, scope: "desktop:use", azp: "chat", exp: Math.floor(Date.now()/1000) + 120, ...claims
  }).setIssuedAt().setProtectedHeader({ alg: "RS256" }).sign(privateKey);
  const post = (path, auth) => fetch(origin + path, {
    method: "POST", headers: { Authorization: auth, "X-Computer-Name": "Review-PC" }
  });
  const challenge = await post("/mcp", "");
  assert.match(challenge.headers.get("www-authenticate"), /oauth-protected-resource/);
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
    const { tools } = await c.listTools();
    assert.deepEqual(tools.map(x => x.name).sort(), ["get_profile", "inspect_web_page", "list_computers",
      "list_shared_files", "read_shared_text", "run_diagnostic"]);
    assert.ok(tools.every(x => x._meta.securitySchemes[0].type === "oauth2"));
    assert.equal(tools.find(x => x.name === "inspect_web_page").annotations.openWorldHint, true);
    return async (name, args = {}) => {
      const reply = await c.callTool({ name, arguments: args });
      return reply.isError ? reply.content[0].text : JSON.parse(reply.content[0].text);
    };
  }
  const [home, office, other] = await Promise.all([pair("a"), pair("a"), pair("b")]);
  const [a, b] = await Promise.all([client("a"), client("b")]);
  assert.equal((await a("get_profile")).id, home.account);
  assert.equal((await b("get_profile")).id, other.account);
  const list = async fn => (await fn("list_computers")).computers;
  const invoke = (fn, pc) => fn("list_shared_files", { computer: pc.id });
  assert.deepEqual((await list(b)).map(p => p.id), [other.id]);
  assert.match(await invoke(a, other), /unavailable/);
  assert.match(await invoke(a, home), /offline/);
  assert.equal((await post("/mcp", authorization(home))).status, 401);
  assert.equal((await post("/revoke", authorization({ ...office, secret: home.secret }))).status, 403);
  const calls = [];
  const held = Promise.withResolvers();
  const started = Promise.withResolvers();
  const attach = (pc, signal = stop.signal) => maintainLink(origin, pc, signal, async call => {
    calls.push(pc.id);
    if (call.args.offset === 1) { started.resolve(); await held.promise; }
    return { from: pc.id };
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
  assert.deepEqual(await Promise.all([invoke(a, home), invoke(a, office), invoke(b, other)]),
    [home, office, other].map(pc => ({ from: pc.id })));
  assert.equal(calls.length, 3);
  assert.match(await invoke(b, home), /unavailable/);
  first.abort();
  await initial;
  await until(async () => !(await list(a)).find(p => p.id === home.id).online);
  assert.match(await invoke(a, home), /offline/);
  void attach(home);
  await until(async () => (await list(a)).every(p => p.online));
  assert.equal(calls.length, 3);
  // Force an unplanned socket replacement. The previous agent must reconnect by itself.
  const drop = new WebSocket(origin.replace("http:", "ws:") + "/connect", {
    headers: { Authorization: authorization(home) }
  });
  await new Promise((resolve, reject) => { drop.onopen = resolve; drop.onerror = reject; });
  drop.close();
  await until(async () => !(await list(a)).find(p => p.id === home.id).online);
  await until(async () => (await list(a)).every(p => p.online));
  assert.deepEqual(await invoke(a, home), { from: home.id });
  const pending = a("list_shared_files", { computer: home.id, offset: 1 });
  await started.promise;
  assert.equal((await post("/revoke", authorization(home))).status, 200);
  held.resolve();
  assert.match(await pending, /Connection lost/);
  assert.match(await invoke(a, home), /unavailable/);
  assert.equal((await post("/revoke", authorization(home))).status, 403);
  assert.deepEqual(await invoke(a, office), { from: office.id });
  assert.deepEqual(await invoke(b, other), { from: other.id });
  assert.equal((await post("/revoke", authorization(other))).status, 200);
  assert.deepEqual(await list(b), []);
  assert.match(await invoke(b, other), /unavailable/);
  const replacement = await pair("b");
  assert.deepEqual((await list(b)).map(p => p.id), [replacement.id]);
});

test("Hardening: HMAC gate, strict checks, rate limits, per-PC cap and metadata caching", { timeout: 30000 }, async t => {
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
      const pairLimit = makeLimiter(() => 2);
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
    bindings: { DEVICE_KEY: "old-secret-key" },
    durableObjects: { ACCOUNTS: { className: "Account", useSQLite: true } }
  }] }));
  const stop = new AbortController();
  t.after(async () => { stop.abort(); await mf.dispose(); });
  const { origin } = await mf.ready;
  const audience = origin + "/mcp";
  const jwt = (sub, claims = {}) => new SignJWT({
    sub, iss: issuer, aud: audience, scope: "desktop:use", azp: "chat", exp: Math.floor(Date.now() / 1000) + 120, ...claims
  }).setIssuedAt().setProtectedHeader({ alg: "RS256" }).sign(privateKey);

  // Metadata is cacheable on the edge/client.
  const meta = await fetch(origin + "/.well-known/oauth-protected-resource");
  assert.equal(meta.status, 200);
  assert.equal(meta.headers.get("cache-control"), "public, max-age=3600");

  // Strict UUID, HTTP method and oversized header/body rejections before auth or DO.
  assert.equal((await fetch(origin + "/revoke", {
    method: "POST", headers: { Authorization: "Device " + "a".repeat(64) + "." + "-".repeat(36) + "." + "b".repeat(64) }
  })).status, 403);
  assert.equal((await fetch(origin + "/revoke", {
    method: "GET", headers: { Authorization: "Device " + "a".repeat(64) + ".00000000-0000-4000-8000-000000000000." + "b".repeat(64) }
  })).status, 405);
  assert.equal((await fetch(origin + "/connect", {
    method: "GET", headers: { Authorization: "Device " + "a".repeat(64) + ".00000000-0000-4000-8000-000000000000." + "b".repeat(64) }
  })).status, 400);
  assert.equal((await fetch(origin + "/mcp", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: " ".repeat(16385)
  })).status, 413);
  assert.equal((await fetch(origin + "/mcp", {
    method: "POST", headers: { Authorization: "Bearer " + "x".repeat(5000) }
  })).status, 401);

  // Forged device credential fails HMAC gate without touching any Durable Object.
  const forged = await fetch(origin + "/revoke", {
    method: "POST", headers: { Authorization: "Device " + "a".repeat(64) + ".00000000-0000-4000-8000-000000000000." + "b".repeat(64) }
  });
  assert.equal(forged.status, 403);
  assert.equal(forged.headers.get("X-Device-State"), null);
  assert.equal(await (await fetch(origin, { headers: { "X-DO-Calls": "1" } })).text(), "0");

  // Pair real PC under old DEVICE_KEY, verify rotated DEVICE_KEY_PREV keeps it valid.
  const pairAuth = "Bearer " + await jwt("u1", { scope: "desktop:pair", azp: "pc" });
  const pcRes = await fetch(origin + "/pair", { method: "POST", headers: { Authorization: pairAuth, "X-Computer-Name": "PC-1" } });
  assert.equal(pcRes.status, 200);
  const pc = await pcRes.json();
  const rotatedRes = await fetch(origin + "/revoke", {
    method: "POST", headers: { Authorization: authorization(pc), "X-Key-Mode": "rotated" }
  });
  assert.equal(rotatedRes.status, 200);
  // Now genuinely revoked credential with valid HMAC reaches DO and reports absent.
  const absentRes = await fetch(origin + "/revoke", {
    method: "POST", headers: { Authorization: authorization(pc), "X-Key-Mode": "rotated" }
  });
  assert.equal(absentRes.status, 403);
  assert.equal(absentRes.headers.get("X-Device-State"), "absent");

  // Per-account rate limiting isolates accounts (acct A gets 429; acct B still succeeds).
  const tokA = await jwt("acctA"), tokB = await jwt("acctB");
  const mcpCall = tok => fetch(origin + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + tok, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "get_profile", arguments: {} } })
  });
  assert.equal((await mcpCall(tokA)).status, 200);
  assert.equal((await mcpCall(tokA)).status, 200);
  const limitedRes = await mcpCall(tokA);
  assert.equal(limitedRes.status, 429);
  assert.equal(limitedRes.headers.get("retry-after"), "60");
  assert.equal((await mcpCall(tokB)).status, 200);

  // Verify per-device concurrency cap of 4 on Account DO directly (plus immediate cleanup on bad frame).
  await fetch(origin, { headers: { "X-Reset-Limits": "20" } });
  const pcPair = await fetch(origin + "/pair", {
    method: "POST", headers: { Authorization: "Bearer " + await jwt("busy", { scope: "desktop:pair", azp: "pc" }), "X-Computer-Name": "Busy-PC" }
  });
  const busyPc = await pcPair.json();
  const ws = new WebSocket(origin.replace("http:", "ws:") + "/connect", { headers: { Authorization: authorization(busyPc) } });
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  const tokBusy = await jwt("busy");
  const callFile = () => fetch(origin + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + tokBusy, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_shared_files", arguments: { computer: busyPc.id } } })
  }).then(r => r.text());
  const inFlight = [callFile(), callFile(), callFile(), callFile()];
  await sleep(200);
  const fifth = await callFile();
  assert.match(fifth, /Computer busy/);
  // Sending invalid JSON closes socket and immediately releases the 4 in-flight calls.
  ws.send("{not-json");
  const replies = await Promise.all(inFlight);
  assert.ok(replies.every(r => /Connection lost/.test(r)));

  // Schema parity against src/public-tools.ts (zod) for all tool definitions & negative validation cases.
  const listRes = await fetch(origin + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + tokB, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list", params: {} })
  });
  assert.equal(listRes.status, 200);
  const { result: { tools } } = await listRes.json();
  for (const [name, schema] of Object.entries(inputs)) {
    const def = tools.find(tool => tool.name === name);
    assert.ok(def, `Missing tool ${name}`);
    assert.deepEqual(def.inputSchema, z.toJSONSchema(schema), `Schema drift on ${name}`);
  }
  const namePattern = tools.find(tool => tool.name === "read_shared_text").inputSchema.properties.name.pattern;
  assert.doesNotThrow(() => new RegExp(namePattern));
  assert.equal(new RegExp(namePattern).test("NOTES.TXT"), true);
  assert.equal(new RegExp(namePattern).test("../a.txt"), false);
  const badCases = [
    ["list_computers", { extra: 1 }],
    ["list_shared_files", { computer: busyPc.id, offset: -1 }],
    ["list_shared_files", { computer: busyPc.id, offset: 50001 }],
    ["list_shared_files", { computer: busyPc.id, offset: 1.5 }],
    ["read_shared_text", { computer: busyPc.id, name: "../a.txt" }],
    ["read_shared_text", { computer: busyPc.id, name: "a.exe" }],
    ["run_diagnostic", { computer: busyPc.id, command: "whoami" }],
    ["inspect_web_page", { computer: busyPc.id, url: "http://example.com/" }],
    ["inspect_web_page", { computer: busyPc.id, url: "https://example.com/?a=1" }],
    ["inspect_web_page", { computer: busyPc.id, url: "https://u:p@example.com/" }],
    ["inspect_web_page", { computer: busyPc.id, url: "https://example.com:8443/" }]
  ];
  await fetch(origin, { headers: { "X-Reset-Limits": "50" } });
  for (const [name, args] of badCases) {
    if (name !== "list_computers") assert.equal(commandFrame.safeParse({ tool: name, args }).success, false);
    const badRes = await fetch(origin + "/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer " + tokB, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } })
    });
    const badJson = await badRes.json();
    assert.equal(badJson.result?.isError, true, `Expected validation error for ${name}`);
  }

  // Spoofed Content-Type rejected with 415.
  assert.equal((await fetch(origin + "/mcp", {
    method: "POST", headers: { Authorization: "Bearer " + tokB, "Content-Type": "text/plain; x=application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 11, method: "ping" })
  })).status, 415);

  // Non-JWT garbage rejected without hitting cache/JWKS; chunked >16 KB body returns 413.
  assert.equal((await fetch(origin + "/mcp", {
    method: "POST", headers: { Authorization: "Bearer not-a-jwt", "Content-Type": "application/json" }, body: "{}"
  })).status, 401);
  const chunked = new ReadableStream({ start(c) { c.enqueue(new Uint8Array(17000)); c.close(); } });
  assert.equal((await fetch(origin + "/mcp", {
    method: "POST", headers: { Authorization: "Bearer " + tokB, "Content-Type": "application/json" },
    body: chunked, duplex: "half"
  })).status, 413);

  // Valid token cache hit returns identical profile across consecutive requests; unknown tool returns -32602.
  const p1 = await (await mcpCall(tokB)).json();
  const p2 = await (await mcpCall(tokB)).json();
  assert.deepEqual(p1.result.structuredContent, p2.result.structuredContent);
  // Unknown tool returns -32602; parseRetryAfter supports both numeric seconds and HTTP-date.
  const unknownTool = await (await fetch(origin + "/mcp", {
    method: "POST", headers: { Authorization: "Bearer " + tokB, "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "nope", arguments: {} } })
  })).json();
  assert.equal(unknownTool.error?.code, -32602);
  assert.equal(parseRetryAfter(" 12 "), 12000);
  const httpDateMs = parseRetryAfter(new Date(Date.now() + 30000).toUTCString());
  assert.ok(httpDateMs >= 25000 && httpDateMs <= 35000, "Expected HTTP-date Retry-After ~30 s");
  assert.equal(parseRetryAfter("not-a-date"), 0);

  // Case-insensitive Accept: TEXT/EVENT-STREAM opens SSE and cancels cleanly on early close.
  const sseRes = await fetch(origin + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + tokB, "Content-Type": "application/json", Accept: "TEXT/EVENT-STREAM" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 12, method: "tools/call", params: { name: "run_diagnostic", arguments: { computer: busyPc.id, command: "Get-Date" } } })
  });
  assert.equal(sseRes.headers.get("content-type"), "text/event-stream");
  await sseRes.body.cancel();

  // Escaped 24 KB-equivalent JSON reply (>128 KB, <192 KB) succeeds without closing socket with 1009.
  const bigPc = await (await fetch(origin + "/pair", {
    method: "POST", headers: { Authorization: "Bearer " + await jwt("esc", { scope: "desktop:pair", azp: "pc" }), "X-Computer-Name": "Esc-PC" }
  })).json();
  const bigWs = new WebSocket(origin.replace("http:", "ws:") + "/connect", { headers: { Authorization: authorization(bigPc) } });
  await new Promise((resolve, reject) => { bigWs.onopen = resolve; bigWs.onerror = reject; });
  bigWs.onmessage = ev => {
    const req = JSON.parse(String(ev.data));
    bigWs.send(JSON.stringify({ id: req.id, data: { text: "\u0001".repeat(24000) } }));
  };
  const escRes = await (await fetch(origin + "/mcp", {
    method: "POST",
    headers: { Authorization: "Bearer " + await jwt("esc"), "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 13, method: "tools/call", params: { name: "read_shared_text", arguments: { computer: bigPc.id, name: "esc.txt" } } })
  })).json();
  assert.equal(escRes.result?.isError, undefined);
  assert.equal(JSON.parse(escRes.result.content[0].text).text.length, 24000);
  bigWs.close();

  // maintainLink stops permanently on 403 X-Device-State: absent (no zombie reconnect loop).
  const states = [];
  await Promise.race([
    maintainLink(origin, pc, stop.signal, async () => ({}), up => states.push(up)),
    sleep(3000).then(() => assert.fail("maintainLink did not stop after 403 X-Device-State: absent"))
  ]);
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
      call: { tool: "list_shared_files", args: { computer: pc.id } }
    }), "utf8");
    const split = Math.floor(callJson.length / 2);
    const frame = (op, fin, buf) => {
      const h = buf.length < 126 ? Buffer.from([(fin ? 0x80 : 0) | op, buf.length])
        : Buffer.from([(fin ? 0x80 : 0) | op, 126, buf.length >> 8, buf.length & 0xff]);
      return Buffer.concat([h, buf]);
    };
    socket.write(frame(0x1, false, callJson.subarray(0, split)));
    socket.write(frame(0x9, true, Buffer.from("hi")));
    socket.write(frame(0x0, true, callJson.subarray(split)));
    let buf = Buffer.alloc(0);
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
        if (op === 0x1) replySeen.resolve(JSON.parse(data.toString("utf8")));
      }
    });
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const stop = new AbortController();
  t.after(() => { stop.abort(); server.close(); });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const t0 = Date.now();
  const link = maintainLink(origin, pc, stop.signal, async () => ({ ok: true }), () => {});
  const reply = await replySeen.promise;
  assert.ok(attempt >= 2);
  assert.ok(Date.now() - t0 >= 650, "Expected Retry-After delay");
  assert.equal(gotPong, true);
  assert.deepEqual(reply.data, { ok: true });
  stop.abort();
  await link;
});

test("Reviewer flow (6 tools), mid-session expiry, restart reconnect and Error 1027 backoff", { timeout: 25000 }, async t => {
  const { createServer } = await import("node:http");
  const { randomUUID } = await import("node:crypto");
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
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [{ name: "reviewer-flow",
    modules: [{ type: "ESModule", path: "worker.mjs", contents: bundle.outputFiles[0].text }],
    compatibilityDate: "2026-06-01", compatibilityFlags: ["nodejs_compat"],
    durableObjects: { ACCOUNTS: { className: "Account", useSQLite: true } }
  }] }));
  const stop = new AbortController();
  t.after(async () => { stop.abort(); await mf.dispose(); });
  const { origin } = await mf.ready;
  const audience = origin + "/mcp";
  const jwt = (sub, claims = {}, expOffset = 120) => new SignJWT({
    sub, iss: issuer, aud: audience, scope: "desktop:use", azp: "chat", exp: Math.floor(Date.now() / 1000) + expOffset, ...claims
  }).setIssuedAt().setProtectedHeader({ alg: "RS256" }).sign(privateKey);

  // Pair one simulated reviewer PC with synthetic fixture responses.
  const pc = await (await fetch(origin + "/pair", {
    method: "POST", headers: { Authorization: "Bearer " + await jwt("reviewer", { scope: "desktop:pair", azp: "pc" }), "X-Computer-Name": "Review-PC" }
  })).json();
  const sampleFiles = { "briefing.md": "The sample is cobalt blue.\n", "agenda.txt": "Review the sample on Monday.\n" };
  let agentStop = new AbortController();
  const startAgent = () => maintainLink(origin, pc, AbortSignal.any([stop.signal, agentStop.signal]), async call => {
    switch (call.tool) {
      case "list_shared_files": return { files: Object.entries(sampleFiles).map(([name, text]) => ({ name, bytes: text.length })), next: null };
      case "read_shared_text": return sampleFiles[call.args.name] ? { text: sampleFiles[call.args.name] } : null;
      case "run_diagnostic": return { output: "Days: 1, Hours: 2" };
      case "inspect_web_page": return { status: 200, title: "Example Domain", text: "This domain is for use in illustrative examples." };
    }
  }, () => {});
  let online = false;
  const waitOnline = async (want) => {
    for (let i = 0; i < 60; i++) {
      const r = await fetch(audience, {
        method: "POST", headers: { Authorization: "Bearer " + await jwt("reviewer"), "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_computers", arguments: {} } })
      }).then(x => x.json());
      const list = JSON.parse(r.result.content[0].text).computers;
      online = !!list.find(c => c.id === pc.id)?.online;
      if (online === want) return;
      await sleep(100);
    }
    assert.fail("Timed out waiting for online=" + want);
  };
  let agent = startAgent();
  await waitOnline(true);

  const client = new Client({ name: "reviewer", version: "1" });
  const tok = await jwt("reviewer");
  await client.connect(new StreamableHTTPClientTransport(new URL(audience), {
    requestInit: { headers: { Authorization: "Bearer " + tok } }
  }));
  const call = async (name, args = {}) => {
    const r = await client.callTool({ name, arguments: args });
    return r.isError ? { isError: true, text: r.content[0].text } : JSON.parse(r.content[0].text);
  };
  // Positive reviewer cases P1-P5 + profile.
  assert.equal((await call("get_profile")).id, pc.account);
  assert.equal((await call("list_computers")).computers[0].online, true);
  assert.deepEqual((await call("list_shared_files", { computer: pc.id })).files.map(f => f.name).sort(), ["agenda.txt", "briefing.md"]);
  assert.match((await call("read_shared_text", { computer: pc.id, name: "briefing.md" })).text, /cobalt blue/i);
  assert.match((await call("run_diagnostic", { computer: pc.id, command: "Get-Uptime" })).output, /Days/i);
  assert.equal((await call("inspect_web_page", { computer: pc.id, url: "https://example.com/" })).title, "Example Domain");

  // Simulated Windows restart: disconnect, confirm offline & nothing queued, reconnect.
  agentStop.abort();
  await agent;
  await waitOnline(false);
  assert.match((await call("read_shared_text", { computer: pc.id, name: "briefing.md" })).text, /offline/i);
  agentStop = new AbortController();
  agent = startAgent();
  await waitOnline(true);
  assert.match((await call("read_shared_text", { computer: pc.id, name: "briefing.md" })).text, /cobalt blue/i);

  // Mid-session short-lived JWT expiry must return 401 (never served past exp from token cache).
  const expiring = await jwt("reviewer-exp", {}, 1);
  assert.equal((await fetch(audience, {
    method: "POST", headers: { Authorization: "Bearer " + expiring, "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" })
  })).status, 200);
  await sleep(1150);
  assert.equal((await fetch(audience, {
    method: "POST", headers: { Authorization: "Bearer " + expiring, "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" })
  })).status, 401);

  // Error 1027 quota exhaustion: maintainLink backs off until UTC midnight instead of spinning.
  let hits = 0;
  const quotaServer = createServer();
  quotaServer.on("upgrade", (_req, socket) => {
    hits++;
    const body = "<html><body><p>error code: 1027</p></body></html>";
    socket.end(`HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/html\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
  });
  await new Promise(resolve => quotaServer.listen(0, "127.0.0.1", resolve));
  const quotaStop = new AbortController();
  t.after(() => { quotaStop.abort(); quotaServer.close(); });
  const quotaLink = maintainLink(`http://127.0.0.1:${quotaServer.address().port}`,
    { account: "c".repeat(64), id: randomUUID(), secret: "d".repeat(64) }, quotaStop.signal, async () => ({}), () => {});
  await sleep(2500);
  assert.equal(hits, 1, "Expected Error 1027 to stop rapid retries until UTC reset");
  quotaStop.abort();
  await quotaLink;
});
