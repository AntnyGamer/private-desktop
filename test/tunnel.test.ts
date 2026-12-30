import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { once } from "node:events";
import { join } from "node:path";
import { unlink, readFile, stat } from "node:fs/promises";
import { setTimeout as pause } from "node:timers/promises";
import { startBridge } from "../src/bridge.ts";
import { checkExecutable, clientOptions, doctor, ready, runClient, testId } from "../src/tunnel.ts";

// Real Windows client, synthetic localhost queue. This cannot establish ChatGPT access.
test("tunnel-client doctor, local polling recovery, discovery and write/read with private header", {
  timeout: 35_000
}, async t => {
  const events: string[] = [];
  const app = await startBridge(event => events.push(event));
  const healthFile = join(app.directory, "probe-health.url");
  let child: ReturnType<typeof runClient> | undefined;
  t.after(async () => {
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const exit = once(child, "exit");
      child.kill();
      await exit;
    }
    await unlink(healthFile).catch(() => {});
    await app.stop();
    await assert.rejects(stat(app.directory), { code: "ENOENT" });
  });
  const config = clientOptions(app, testId, "local-placeholder");
  assert.ok(!config.args.join(" ").includes(app.secret));
  assert.ok(!config.args.join(" ").includes("local-placeholder"));
  await checkExecutable();

  let polls = 0;
  const replies: any[] = [];
  let replyWaiter: (() => void) | undefined;
  const violations: string[] = [];
  let pending: object | null = null;
  const queue = createServer(async (req, res) => {
    const path = req.url?.split("?")[0] ?? "";
    const chunks: Buffer[] = [];
    for await (const part of req) chunks.push(part);
    const body = Buffer.concat(chunks).toString("utf8");
    if (body.includes(app.secret) || JSON.stringify(req.headers).includes(app.secret)) {
      violations.push("private credential escaped loopback hop");
    }
    if (req.headers.authorization !== "Bearer local-placeholder") {
      violations.push("missing control plane credential");
      res.writeHead(401).end();
      return;
    }
    res.setHeader("Content-Type", "application/json");
    if (path.endsWith("/poll")) {
      if (++polls === 1) { req.socket.destroy(); return; }
      if (!pending) { await pause(80); res.writeHead(204).end(); return; }
      res.end(JSON.stringify({ commands: [pending] }));
      pending = null;
    } else if (path.endsWith("/response")) {
      replies.push(JSON.parse(body));
      replyWaiter?.();
      res.end('{"status":"ok"}');
    } else {
      res.end(JSON.stringify({ id: testId, name: "local-only" }));
    }
  });
  queue.listen(0, "127.0.0.1");
  await once(queue, "listening");
  t.after(() => { queue.close(); queue.closeAllConnections(); });
  const addr = queue.address();
  assert.ok(addr && typeof addr !== "string");
  config.args.push("--control-plane.base-url", "http://127.0.0.1:" + addr.port);
  await doctor(config);
  const running = child = runClient(config, healthFile);

  async function rpc(method: string, params: object) {
    const id = replies.length + 1;
    const done = Promise.withResolvers<void>();
    replyWaiter = () => { if (replies.length >= id) done.resolve(); };
    const onExit = () => done.resolve();
    running.once("exit", onExit);
    pending = { request_id: "local-" + id, channel: "main", command_type: "jsonrpc",
      shard_token: "local-only", created_at: new Date().toISOString(), response_timeout: "15s",
      jsonrpc: { jsonrpc: "2.0", method, params, id } };
    const rpcTimer = new AbortController();
    try {
      await Promise.race([done.promise, pause(12_000, undefined, { signal: rpcTimer.signal })]);
    } finally {
      rpcTimer.abort();
      replyWaiter = undefined;
      running.off("exit", onExit);
    }
    const r = replies[id - 1];
    assert.ok(r, "No reply for " + method + ", polls=" + polls + ", exit=" + running.exitCode);
    assert.equal(r.resp_code, 200, method + " " + JSON.stringify(events));
    assert.ok(r.resp_json?.result && !r.resp_json.result.isError);
    return r.resp_json.result;
  }

  await rpc("initialize", { protocolVersion: "2025-11-25", capabilities: {},
    clientInfo: { name: "local-queue", version: "1" } });
  const list = await rpc("tools/list", {});
  assert.deepEqual(list.tools.map((tool: {name: string}) => tool.name).sort(), ["read_probe", "write_probe"]);
  const read = () => rpc("tools/call", { name: "read_probe", arguments: { surface: "work" } });
  const first = JSON.parse((await read()).content[0].text);
  await rpc("tools/call", { name: "write_probe", arguments: { surface: "work", challenge: first.challenge } });
  const last = JSON.parse((await read()).content[0].text);
  assert.match(last.receipt, /^[a-f0-9]{32}$/);
  assert.deepEqual(JSON.parse(await readFile(join(app.directory, "work.json"), "utf8")), last);
  assert.deepEqual(violations, []);
  assert.equal(await ready(healthFile), true);
});
