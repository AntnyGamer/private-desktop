import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
import { parsePublicModeAction, requestFrame } from "../src/public-tools.ts";

test("public relay frame accepts full desktop tool calls strictly", () => {
  const id = randomUUID();
  const deadline = Date.now() + 30000;
  assert.equal(requestFrame.safeParse({ id, deadline, call: { tool: "list_directory", args: { path: "." } } }).success, true);
  assert.equal(requestFrame.safeParse({ id, deadline, call: { tool: "start_process", args: { shell: "powershell", command: "Get-Date" } } }).success, true);
  assert.equal(requestFrame.safeParse({ id, deadline, call: { tool: "BAD-NAME!", args: {} } }).success, false);
  assert.equal(requestFrame.safeParse({ id, deadline, call: { tool: "read_file", args: {} }, extra: 1 }).success, false);
});

test("public mode command parser accepts plain and sequenced modes strictly", () => {
  assert.deepEqual(parsePublicModeAction("mode:review"), { mode: "review" });
  assert.deepEqual(parsePublicModeAction("mode:routine"), { mode: "routine" });
  assert.deepEqual(parsePublicModeAction("mode:unrestricted"), { mode: "unrestricted" });
  assert.deepEqual(parsePublicModeAction("mode:unrestricted:42"), { mode: "unrestricted", seq: 42 });
  assert.deepEqual(parsePublicModeAction("mode:routine:1"), { mode: "routine", seq: 1 });
  for (const invalid of ["mode:trust", "mode:review:0", "mode:review:-1", "mode:review:abc", "mode:review:1234567890", "mode:review:1:extra", ""]) {
    assert.equal(parsePublicModeAction(invalid), null, invalid);
  }
});

test("Windows grants keep DPAPI round-trip intact and desktop() serves workspace fixtures", {
  skip: process.platform !== "win32"
}, async t => {
  const { execFile } = await import("node:child_process");
  const { promisify } = await import("node:util");
  const { readdir } = await import("node:fs/promises");
  const { desktop } = await import("../src/desktop.ts");
  const { root, closeGuardPool } = await import("../src/local.ts");
  const { protect, unprotect } = await import("../src/peer.ts");
  const execFileAsync = promisify(execFile);
  const id = randomUUID();
  assert.equal(await unprotect(await protect(id, AbortSignal.timeout(30000)), AbortSignal.timeout(30000)), id);
  const folder = "ChatGPT-" + id;
  const dir = join(root, folder);
  const script = join(process.cwd(), "scripts", "Prepare-Reviewer-Environment.ps1");
  await mkdir(dir, { recursive: true });
  const instance = desktop(() => {}, true, undefined, false, undefined, false);
  t.after(async () => {
    await instance.close();
    closeGuardPool();
    await rm(dir, { recursive: true, force: true });
  });

  await execFileAsync("pwsh", ["-NoProfile", "-File", script, "-SharedFolder", dir, "-IncludeNegativeFixture"]);
  const callTool = async (name: string, args: Record<string, unknown>) => {
    const server = instance.server();
    const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    await server.connect(transport);
    try {
      const body = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } };
      const res = await transport.handleRequest(new Request("http://internal/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
        body: JSON.stringify(body)
      }), { parsedBody: body });
      return await res.json() as { result?: { content?: { type: string; text?: string }[]; isError?: boolean } };
    } finally {
      await server.close().catch(() => {});
    }
  };
  const listed = await callTool("list_directory", { path: folder });
  assert.match(listed.result?.content?.[0]?.text ?? "", /briefing\.md/);
  const note = await callTool("read_file", { path: folder + "/briefing.md" });
  assert.match(note.result?.content?.[0]?.text ?? "", /cobalt blue/i);
  const secret = await callTool("read_file", { path: folder + "/synthetic-secret.txt" });
  assert.match(secret.result?.content?.[0]?.text ?? "", /redacted/i);
  await execFileAsync("pwsh", ["-NoProfile", "-File", script, "-SharedFolder", dir, "-Reset"]);
  assert.deepEqual(await readdir(dir), []);
});
