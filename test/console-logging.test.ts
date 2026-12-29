import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { connect } from "node:net";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
import { createConsoleLogger, parseLogLevel, readLogLevelPreference, sanitizeConsoleText, shouldUseColor, type ToolActivityEvent } from "../src/presentation.ts";
import { isSensitiveCommand, isSensitivePath, redactConsoleText, sanitizeConsoleUrl } from "../src/redact.ts";
import { parsePublicLogAction } from "../src/public-tools.ts";
import { publicConsolePipeName, startPublicControlPipe } from "../src/public-control.ts";
import { desktop } from "../src/desktop.ts";
import { closeGuardPool } from "../src/local.ts";

const fixedNow = () => new Date("2026-12-28T02:50:17.000Z");

function makeRecorder(level: "off" | "standard" | "detailed", color = false) {
  const lines: string[] = [];
  const logger = createConsoleLogger({ level, color, now: fixedNow, write: line => lines.push(line) });
  return { lines, logger, text: () => lines.join("\n") };
}

test("parsePublicLogAction and parseLogLevel enforce strict values and Standard default", async () => {
  assert.deepEqual(parsePublicLogAction("log:off"), { level: "off" });
  assert.deepEqual(parsePublicLogAction("log:standard"), { level: "standard" });
  assert.deepEqual(parsePublicLogAction("log:detailed:12"), { level: "detailed", seq: 12 });
  for (const bad of ["log:verbose", "log:compact", "log:off:0", "log:off:-1", "log:detailed:1:2", ""]) {
    assert.equal(parsePublicLogAction(bad), null, bad);
  }
  assert.equal(parseLogLevel("off"), "off");
  assert.equal(parseLogLevel("standard"), "standard");
  assert.equal(parseLogLevel("detailed"), "detailed");
  assert.equal(parseLogLevel("compact"), "standard");
  assert.equal(parseLogLevel("invalid"), null);

  const dir = await mkdtemp(join(tmpdir(), "pd-log-pref-"));
  try {
    assert.equal(readLogLevelPreference(join(dir, "missing.txt")), "standard");
    const valid = join(dir, "level.txt");
    await writeFile(valid, "detailed\n", "utf8");
    assert.equal(readLogLevelPreference(valid), "detailed");
    await writeFile(valid, "bogus", "utf8");
    assert.equal(readLogLevelPreference(valid), "standard");
    await writeFile(valid, "x".repeat(32), "utf8");
    assert.equal(readLogLevelPreference(valid), "standard");
    const link = join(dir, "link.txt");
    try {
      await symlink(valid, link);
      assert.equal(readLogLevelPreference(link), "standard");
    } catch {
      // Symlink creation may require privilege on some Windows setups.
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("Off, Standard, and Detailed levels emit the expected verbosity", () => {
  const sampleStart: ToolActivityEvent = {
    type: "started", callId: "c1", tool: "start_process", mode: "unrestricted",
    summary: "PowerShell command; pipe; wait for exit",
    args: { shell: "powershell", command: "Get-Date; hostname", wait_for: "exit" }
  };
  const sampleDone: ToolActivityEvent = {
    type: "completed", callId: "c1", tool: "start_process", mode: "unrestricted",
    elapsedMs: 694, responseBytes: 120, summary: "process exited 0; 44 characters",
    args: { shell: "powershell", command: "Get-Date; hostname", wait_for: "exit" },
    text: JSON.stringify({ done: true, exit: 0, output: "Monday, December 28, 2026 9:50:18 PM\nBongiovanni_PC\n" })
  };

  const off = makeRecorder("off");
  off.logger.status("alice@example.com is online (all tools ready).");
  off.logger.activity({ type: "approval_waiting", callId: "p1", tool: "start_process", mode: "review", phase: "request", args: { shell: "powershell", command: "dir" } }, "alice@example.com");
  off.logger.activity(sampleStart, "alice@example.com");
  off.logger.activity(sampleDone, "alice@example.com");
  off.logger.activity({ type: "failed", callId: "d1", tool: "start_process", mode: "review", stage: "declined", failureCode: "approval_declined", operationMayHaveRun: false, elapsedMs: 120, errorMessage: "Declined in ChatGPT." }, "alice@example.com");
  off.logger.activity({ type: "failed", callId: "e1", tool: "read_file", mode: "routine", stage: "execution", failureCode: "ENOENT", operationMayHaveRun: true, elapsedMs: 12, errorMessage: "File not found." }, "alice@example.com");
  assert.equal(off.lines.length, 2, off.text());
  assert.match(off.lines[0]!, /alice@example\.com is online/);
  assert.match(off.lines[1]!, /Error.*Read file.*ENOENT/);

  const std = makeRecorder("standard");
  std.logger.activity(sampleStart, "alice@example.com");
  std.logger.activity(sampleDone, "alice@example.com");
  assert.equal(std.lines.length, 2, std.text());
  assert.doesNotMatch(std.text(), /Get-Date|Bongiovanni_PC|approval\.not_required/);
  assert.match(std.text(), /PowerShell.*Unrestricted/);
  assert.match(std.text(), /694 ms.*Exit 0/);

  const det = makeRecorder("detailed");
  det.logger.activity(sampleStart, "alice@example.com");
  det.logger.activity(sampleDone, "alice@example.com");
  assert.match(det.text(), /\[alice@example\.com\] PowerShell · Unrestricted/);
  assert.match(det.text(), /> Get-Date; hostname/);
  assert.match(det.text(), /Bongiovanni_PC/);
  assert.match(det.text(), /Completed successfully · 694 ms · Exit 0/);
  assert.doesNotMatch(det.text(), /approval\.not_required|tool\.start_process/);
});

test("approval decisions, non-zero exit, failure, cancellation, concurrency, and multiple accounts", () => {
  const { lines, logger, text } = makeRecorder("detailed");
  // Review mode: approval pending -> allowed -> completed (no duplicate standalone approved line)
  logger.activity({ type: "approval_waiting", callId: "r1", tool: "start_process", mode: "review", phase: "request", args: { shell: "powershell", command: "Write-Output ok" } }, "alice@example.com");
  logger.activity({ type: "approval_decided", callId: "r1", tool: "start_process", mode: "review", phase: "request", decision: "allow", source: "chatgpt" }, "alice@example.com");
  logger.activity({ type: "started", callId: "r1", tool: "start_process", mode: "review", args: { shell: "powershell", command: "Write-Output ok" } }, "alice@example.com");
  logger.activity({ type: "completed", callId: "r1", tool: "start_process", mode: "review", elapsedMs: 55, responseBytes: 40, args: { shell: "powershell", command: "Write-Output ok" }, text: JSON.stringify({ done: true, exit: 2, output: "problem\n" }) }, "alice@example.com");
  assert.match(text(), /Approval pending/);
  assert.match(text(), /Approved in ChatGPT/);
  assert.match(text(), /Exited with code 2 · 55 ms · Exit 2/);

  // Output approval flow
  logger.activity({ type: "approval_waiting", callId: "o1", tool: "read_binary", mode: "routine", phase: "output", responseBytes: 2048 }, "alice@example.com");
  logger.activity({ type: "approval_decided", callId: "o1", tool: "read_binary", mode: "routine", phase: "output", decision: "allow", source: "chatgpt" }, "alice@example.com");
  logger.activity({ type: "completed", callId: "o1", tool: "read_binary", mode: "routine", elapsedMs: 300, responseBytes: 2048, text: JSON.stringify({ size: 4096, next: 1024, base64: "QUJDREVGR0hJSktMTU5PUA==" }) }, "alice@example.com");
  assert.match(text(), /Output approval pending/);
  assert.match(text(), /Output approved in ChatGPT/);
  assert.doesNotMatch(text(), /QUJDREVGR0hJSktMTU5PUA/);

  // Denied (request vs output), and cancelled
  logger.activity({ type: "failed", callId: "d1", tool: "delete_file", mode: "review", stage: "declined", failureCode: "approval_declined", operationMayHaveRun: false, elapsedMs: 1200, errorMessage: "Declined in ChatGPT." }, "alice@example.com");
  logger.activity({ type: "failed", callId: "d2", tool: "start_process", mode: "review", stage: "declined", failureCode: "approval_declined", operationMayHaveRun: true, elapsedMs: 800, errorMessage: "Declined in ChatGPT." }, "alice@example.com");
  logger.activity({ type: "failed", callId: "x1", tool: "start_process", mode: "routine", stage: "execution", failureCode: "request_cancelled", operationMayHaveRun: true, elapsedMs: 400, errorMessage: "Cancelled." }, "bob@example.com");
  assert.match(text(), /Denied in ChatGPT · Delete file · 1\.20 s/);
  assert.match(text(), /Output sharing denied · Start process · 800 ms · may have already run/);
  assert.match(text(), /\[bob@example\.com\] Cancelled · Start process · 400 ms · may have already run/);

  // Concurrent requests across two linked accounts keep distinct tags and headers
  logger.activity({ type: "started", callId: "cA", tool: "start_process", mode: "routine", args: { shell: "powershell", command: "Start-Sleep 1" } }, "alice@example.com");
  logger.activity({ type: "started", callId: "cB", tool: "read_file", mode: "routine", args: { path: "notes.txt" } }, "bob@example.com");
  logger.activity({ type: "completed", callId: "cA", tool: "start_process", mode: "routine", elapsedMs: 900, responseBytes: 40, args: { shell: "powershell", command: "Start-Sleep 1" }, text: JSON.stringify({ done: true, exit: 0, output: "doneA\n" }) }, "alice@example.com");
  logger.activity({ type: "completed", callId: "cB", tool: "read_file", mode: "routine", elapsedMs: 25, responseBytes: 120, args: { path: "notes.txt" }, text: JSON.stringify({ content: "hello", bytes: 5, lineCount: 1 }) }, "bob@example.com");
  const joined = lines.join("\n");
  assert.match(joined, /\[alice@example\.com\] PowerShell.*#\d+/);
  assert.match(joined, /\[bob@example\.com\] Read file.*#\d+/);
  assert.match(joined, /\[alice@example\.com\] Completed successfully · 900 ms · Exit 0  #\d+/);
  assert.match(joined, /\[bob@example\.com\] Completed successfully · 25 ms  #\d+/);
});

test("sensitive redaction, interactive input hiding, truncation, control sanitization, and colors", () => {
  assert.equal(isSensitiveCommand("Get-Date; hostname"), false);
  assert.equal(isSensitiveCommand("Get-Content .env.example"), false);
  assert.equal(isSensitiveCommand("Get-Content .env"), true);
  assert.equal(isSensitiveCommand("gh auth token"), true);
  assert.equal(isSensitiveCommand("ConvertTo-SecureString 'abc' -AsPlainText -Force"), true);
  assert.equal(isSensitivePath("notes.txt"), false);
  assert.equal(isSensitivePath(".env.example"), false);
  assert.equal(isSensitivePath("C:\\app\\.env"), true);
  assert.equal(isSensitivePath("C:\\Users\\me\\.ssh\\id_rsa"), true);

  assert.doesNotMatch(redactConsoleText("API_KEY=super-secret-value-12345"), /super-secret/);
  assert.doesNotMatch(redactConsoleText("https://alice:hunter2@example.com/repo"), /hunter2/);
  assert.doesNotMatch(redactConsoleText("tool --password mysecretvalue"), /mysecretvalue/);
  assert.doesNotMatch(redactConsoleText("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"), /dozjgNryP4/);
  const cleanUrl = sanitizeConsoleUrl("https://alice:hunter2@example.com/callback?code=abc123&token=xyz789&page=1");
  assert.equal(cleanUrl, "https://[redacted]@example.com/callback?code=[redacted]&token=[redacted]&page=1");
  assert.doesNotMatch(cleanUrl, /hunter2|abc123|xyz789/);
  assert.doesNotMatch(redactConsoleText("curl --oauth2-bearer my-secret-token https://example.com"), /my-secret-token/);

  const rawUntrusted = "\x1b[31mRED\x1b[0m\x1b]8;;https://evil.example\x07LINK\x1b]8;;\x07\u202eSPOOF\rOVERWRITE\n02:50:99 UTC  [admin] fake";
  const cleaned = sanitizeConsoleText(rawUntrusted, true);
  assert.equal(cleaned.includes("\x1b"), false);
  assert.equal(cleaned.includes("\u202e"), false);
  assert.equal(cleaned.includes("\r"), false);
  assert.match(cleaned, /REDLINK/);

  const { logger, text } = makeRecorder("detailed", false);
  // Even in Unrestricted mode, sensitive commands and outputs stay hidden in console logs.
  logger.activity({ type: "started", callId: "s1", tool: "start_process", mode: "unrestricted", args: { shell: "powershell", command: "curl -u admin:topsecret https://example.com" } }, "acct");
  logger.activity({ type: "completed", callId: "s1", tool: "start_process", mode: "unrestricted", elapsedMs: 100, responseBytes: 50, args: { shell: "powershell", command: "curl -u admin:topsecret https://example.com" }, text: JSON.stringify({ done: true, exit: 0, output: "topsecret-response" }) }, "acct");
  assert.doesNotMatch(text(), /topsecret/);
  assert.match(text(), /command hidden: possible sensitive value/);
  assert.match(text(), /output hidden: possible sensitive value/);

  // Sensitive interactive input is always hidden; sensitive browser fields are hidden; proof is omitted.
  logger.activity({ type: "started", callId: "i1", tool: "send_input", mode: "unrestricted", args: { session: "11111111-2222-3333-4444-555555555555", text: "my-private-passphrase\n" } }, "acct");
  logger.activity({ type: "completed", callId: "i1", tool: "send_input", mode: "unrestricted", elapsedMs: 20, responseBytes: 30, args: { session: "11111111-2222-3333-4444-555555555555", text: "my-private-passphrase\n" }, text: JSON.stringify({ done: false, session: "11111111-2222-3333-4444-555555555555", output: "Password: " }) }, "acct");
  logger.activity({ type: "started", callId: "b1", tool: "browser_action", mode: "unrestricted", args: { action: "fill", label: "Password", value: "NeverShowMe!", page_url: "https://example.com/login?token=secret99" } }, "acct");
  logger.activity({ type: "started", callId: "p1", tool: "get_tool_result", mode: "review", args: { id: "11111111-2222-3333-4444-555555555555", proof: "secret-proof-value" } }, "acct");
  assert.doesNotMatch(text(), /my-private-passphrase|NeverShowMe!|secret99|secret-proof-value/);
  assert.match(text(), /input: \[hidden/);
  assert.match(text(), /\[output hidden: sensitive prompt detected\]/);
  assert.match(text(), /fill "Password" = \[input hidden\]/);

  // Sensitive file read content stays hidden; get_tool_result hides recovered content and base64.
  logger.activity({ type: "completed", callId: "f1", tool: "read_file", mode: "unrestricted", elapsedMs: 5, responseBytes: 64, args: { path: "C:\\proj\\.env" }, text: JSON.stringify({ content: "MY_DB_VAL=should-not-print", bytes: 26, lineCount: 1 }) }, "acct");
  logger.activity({ type: "completed", callId: "g1", tool: "get_tool_result", mode: "review", elapsedMs: 4, responseBytes: 90, args: { id: "11111111-2222-3333-4444-555555555555" }, text: JSON.stringify({ tool: "read_file", status: "returned", resultAvailable: true, result: { content: "NEVER_LEAK_RECOVERED", base64: "U0VDUkVU" } }) }, "acct");
  assert.doesNotMatch(text(), /should-not-print|NEVER_LEAK_RECOVERED|U0VDUkVU/);
  assert.match(text(), /\[content hidden: possible sensitive file\]/);

  // Truncation bounds oversized output and neutralizes injected escape codes.
  const huge = Array.from({ length: 80 }, (_, i) => `line-${i} \x1b[32mgreen\x1b[0m`).join("\n");
  logger.activity({ type: "completed", callId: "t1", tool: "start_process", mode: "unrestricted", elapsedMs: 10, responseBytes: huge.length, args: { shell: "powershell", command: "Get-Lots" }, text: JSON.stringify({ done: true, exit: 0, output: huge }) }, "acct");
  assert.match(text(), /truncated:/);
  assert.equal(text().includes("\x1b"), false);

  // Restrained ANSI colors when enabled, none when NO_COLOR is set.
  assert.equal(shouldUseColor({ isTTY: true }, {}), true);
  assert.equal(shouldUseColor({ isTTY: true }, { NO_COLOR: "1" }), false);
  assert.equal(shouldUseColor({ isTTY: false }, {}), false);
  assert.equal(shouldUseColor({ isTTY: false }, { PRIVATE_PC_CONSOLE_COLOR: "1" }), true);
  const colored = makeRecorder("detailed", true);
  colored.logger.activity({ type: "completed", callId: "col1", tool: "get_config", mode: "review", elapsedMs: 12, responseBytes: 40, text: JSON.stringify({ mode: "review" }) }, "acct");
  assert.match(colored.text(), /\x1b\[/);
});

test("desktop() keeps audit metadata-only while emitting structured activity events", async t => {
  const auditEvents: string[] = [];
  const activityEvents: ToolActivityEvent[] = [];
  const instance = desktop(
    ev => auditEvents.push(ev),
    false, undefined, false, undefined, true, undefined,
    ev => activityEvents.push(ev)
  );
  t.after(async () => {
    await instance.close();
    closeGuardPool();
  });

  const server = instance.server();
  const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  const marker = "PD_CONSOLE_MARKER_987654";
  await server.connect(transport);
  try {
    const body = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "start_process", arguments: { shell: "powershell", command: `Write-Output '${marker}'` } } };
    const res = await transport.handleRequest(new Request("http://internal/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify(body)
    }), { parsedBody: body });
    const parsed = await res.json() as { result?: { content?: { text?: string }[] } };
    assert.match(parsed.result?.content?.[0]?.text ?? "", new RegExp(marker));
  } finally {
    await server.close().catch(() => {});
  }

  assert.equal(auditEvents.some(e => e.includes(marker)), false, "audit log must remain metadata-only");
  const { logger, text } = makeRecorder("detailed");
  for (const ev of activityEvents) logger.activity(ev, "acct@example.com");
  assert.match(text(), new RegExp(marker));
  assert.match(text(), /Completed successfully.*Exit 0/);
});

test("public console named pipe enforces auth token, sends initial status, and broadcasts commands", {
  skip: process.platform !== "win32"
}, async () => {
  const received: string[] = [];
  const pipe = publicConsolePipeName(join(tmpdir(), "pd-pipe-test-" + randomUUID()));
  const srv = await startPublicControlPipe(pipe, line => received.push(line), () => ({ mode: "review", logLevel: "standard", logSeq: 0 }));
  try {
    // Wrong token must be disconnected without receiving status.
    const badResult = await new Promise<string>(resolve => {
      let data = "";
      const sock = connect(pipe, () => sock.write(JSON.stringify({ auth: "wrong" }) + "\n"));
      sock.on("data", chunk => { data += chunk.toString("utf8"); });
      sock.on("close", () => resolve(data));
      sock.on("error", () => resolve(data));
    });
    assert.equal(badResult, "");

    // Valid token gets initial status, receives broadcasts, and delivers commands.
    const messages: string[] = [];
    await new Promise<void>((resolve, reject) => {
      const sock = connect(pipe, () => sock.write(JSON.stringify({ auth: srv.token }) + "\n"));
      sock.setEncoding("utf8");
      let buf = "";
      sock.on("data", chunk => {
        buf += chunk;
        let idx: number;
        while ((idx = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, idx);
          buf = buf.slice(idx + 1);
          messages.push(line);
          if (messages.length === 1) {
            sock.write("log:detailed:1\n");
            srv.broadcast({ mode: "review", logLevel: "detailed", logSeq: 1 });
          } else if (messages.length === 2) {
            sock.end();
            resolve();
          }
        }
      });
      sock.on("error", reject);
    });
    assert.deepEqual(JSON.parse(messages[0]!), { mode: "review", logLevel: "standard", logSeq: 0 });
    assert.deepEqual(JSON.parse(messages[1]!), { mode: "review", logLevel: "detailed", logSeq: 1 });
    assert.deepEqual(received, ["log:detailed:1"]);
  } finally {
    await srv.close();
  }
});
