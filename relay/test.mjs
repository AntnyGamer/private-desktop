// Local workerd, real signed test JWTs and outbound sockets. No hosted services.
import test from "node:test";
import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";
import { build } from "esbuild";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { maintainLink, authorization } from "../src/public-link.ts";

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
