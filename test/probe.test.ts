import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { readFile, writeFile, rename, rm, rmdir, stat, symlink, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { request } from "node:http";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { startBridge, localHeader } from "../src/bridge.ts";

async function fixture(t: TestContext) {
  const events: string[] = [];
  const bridge = await startBridge(event => events.push(event));
  const clients: Client[] = [];
  t.after(async () => {
    await Promise.all(clients.map(c => c.close()));
    await bridge.stop();
  });
  const headers = { [localHeader]: bridge.secret };
  async function connect() {
    const client = new Client({ name: "local-verifier", version: "1" });
    await client.connect(new StreamableHTTPClientTransport(bridge.url, { requestInit: { headers } }));
    clients.push(client);
    return client;
  }
  return { ...bridge, headers, events, connect };
}

async function call(client: Client, name: string, args: Record<string, unknown>) {
  const result = await client.callTool({ name, arguments: args });
  assert.ok(!result.isError, "MCP rejected valid test call");
  const item = (result.content as { text: string }[])[0]!;
  return JSON.parse(item.text);
}

test("discovery, actual file write, independent clients, read-back and cleanup", async t => {
  const app = await fixture(t);
  const client = await app.connect();
  assert.equal(client.getServerVersion()?.name, "private-pc-probe");
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map(v => [v.name, v.annotations?.readOnlyHint]).sort(),
    [["read_probe", true], ["write_probe", false]]);
  const args = { surface: "chat" };
  const before = await call(client, "read_probe", args);
  assert.match(before.challenge, /^[a-f0-9]{32}$/);
  assert.equal(before.receipt, null);
  const file = join(app.directory, "chat.json");
  assert.deepEqual(JSON.parse(await readFile(file, "utf8")), before);
  const result = await call(client, "write_probe", { ...args, challenge: before.challenge });
  assert.deepEqual(result, { saved: true, next: "read_probe" });
  await client.close();
  const next = await app.connect();
  const after = await call(next, "read_probe", args);
  assert.match(after.receipt, /^[a-f0-9]{32}$/);
  assert.deepEqual(JSON.parse(await readFile(file, "utf8")), after);
  assert.equal((await call(next, "read_probe", { surface: "work" })).receipt, null);
  for (const value of [app.secret, after.challenge, after.receipt, app.directory]) {
    assert.ok(!app.events.join(" ").includes(value));
  }
  await app.stop();
  await assert.rejects(stat(app.directory), { code: "ENOENT" });
  await assert.rejects(fetch(app.url, { headers: app.headers }));
});

test("concurrent duplicate writes are idempotent, and each surface is isolated", async t => {
  const app = await fixture(t);
  const client = await app.connect();
  const receipts = await Promise.all(["chat", "work"].map(async surface => {
    const { challenge } = await call(client, "read_probe", { surface });
    await Promise.all(Array.from({ length: 5 }, () => call(client, "write_probe", { surface, challenge })));
    assert.equal(app.events.filter(e => e === surface + ".written").length, 1);
    return (await call(client, "read_probe", { surface })).receipt;
  }));
  assert.notEqual(receipts[0], receipts[1]);
});

test("reject missing, wrong, stale and cross-origin access, oversized bodies, bad hosts and batches", async t => {
  const app = await fixture(t);
  const other = await fixture(t);
  const send = async (headers: Record<string,string>, body = "{}") =>
    (await fetch(app.url, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body })).status;
  assert.equal(await send({}), 401);
  assert.equal(await send({ [localHeader]: "wrong" }), 401);
  await other.stop();
  assert.equal(await send(other.headers), 401);
  assert.equal(await send({ ...app.headers, Origin: "http://untrusted.invalid" }), 403);
  assert.equal(await send(app.headers, "x".repeat(65537)), 413);
  assert.equal(await send(app.headers, "["), 400);
  assert.equal(await send(app.headers, "[]"), 400);
  const status = await new Promise((resolve, reject) => {
    const req = request(app.url, { headers: { ...app.headers, Host: "other.invalid" } },
      res => { res.resume(); resolve(res.statusCode); });
    req.on("error", reject);
    req.end();
  });
  assert.equal(status, 403);
});

test("wrong challenges, unexpected paths, shell requests and local file tampering fail closed", async t => {
  const app = await fixture(t);
  const client = await app.connect();
  const surface = "chat";
  const { challenge } = await call(client, "read_probe", { surface });
  for (const args of [
    { surface, challenge: "0".repeat(32) },
    { surface: "work", challenge },
    { surface, challenge, path: "..\\outside" },
    { surface, challenge, content: "untrusted" },
    { surface: "..\\file:stream", challenge }
  ]) {
    assert.equal((await client.callTool({ name: "write_probe", arguments: args })).isError, true);
  }
  assert.ok(!app.events.some(e => e.endsWith(".written")));
  assert.equal((await client.callTool({ name: "start_process", arguments: {} })).isError, true);
  const file = join(app.directory, "chat.json");
  const unexpected = "INJECTED_TEXT_MUST_STAY_LOCAL";
  await writeFile(file, unexpected);
  for (const name of ["read_probe", "write_probe"]) {
    const r = await client.callTool({ name, arguments: name === "read_probe" ? { surface } : { surface, challenge } });
    assert.equal(r.isError, true);
    assert.ok(!JSON.stringify(r).includes(unexpected));
  }
  assert.equal(await readFile(file, "utf8"), unexpected);
  assert.ok(!app.events.join(" ").includes(unexpected));
});

test("a directory replaced by a junction cannot redirect probe reads or writes", async t => {
  const app = await fixture(t);
  const client = await app.connect();
  const other = await mkdtemp(join(tmpdir(), "probe-control-"));
  const target = join(other, "chat.json");
  const moved = join(other, "moved.json");
  await writeFile(target, "control", { flag: "wx" });
  let replaced = false;
  try {
    // NTFS won't rename a directory containing open files. Move the files first.
    await rename(join(app.directory, "chat.json"), moved);
    await rename(join(app.directory, "work.json"), join(other, "second.json"));
    await rmdir(app.directory);
    await symlink(other, app.directory, "junction");
    replaced = true;
    const { challenge } = await call(client, "read_probe", { surface: "chat" });
    await call(client, "write_probe", { surface: "chat", challenge });
    await app.stop();
    assert.equal(await readFile(target, "utf8"), "control");
    assert.ok(JSON.parse(await readFile(moved, "utf8")).receipt);
  } finally {
    await app.stop();
    if (replaced) await rm(app.directory, { force: true });
    await rm(other, { recursive: true });
  }
});
