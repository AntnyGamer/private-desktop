import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { connect } from "node:net";
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { createConsoleLogger, parseLogLevel, readLogLevelPreference, sanitizeConsoleText, shouldUseColor, type ToolActivityEvent } from "../src/presentation.ts";
import { isSensitiveCommand, isSensitivePath, redactConsoleText, sanitizeConsoleUrl } from "../src/redact.ts";
import { parsePublicLogAction } from "../src/public-tools.ts";
import { publicConsolePipeName, startPublicControlPipe } from "../src/public-control.ts";
import { startBridge, localHeader } from "../src/bridge.ts";
import { desktop } from "../src/desktop.ts";
import { closeGuardPool } from "../src/local.ts";

const fixedNow = () => new Date("2026-12-28T02:50:17.000Z");

function makeRecorder(level: "standard" | "detailed", color = false) {
  const lines: string[] = [];
  const logger = createConsoleLogger({ level, color, now: fixedNow, write: line => lines.push(line) });
  return { lines, logger, text: () => lines.join("\n") };
}

test("parsePublicLogAction and parseLogLevel enforce two-state model with legacy migration and detailed default", async () => {
  assert.deepEqual(parsePublicLogAction("log:off"), { level: "standard" });
  assert.deepEqual(parsePublicLogAction("log:compact"), { level: "standard" });
  assert.deepEqual(parsePublicLogAction("log:standard"), { level: "standard" });
  assert.deepEqual(parsePublicLogAction("log:detailed:12"), { level: "detailed", seq: 12 });
  for (const bad of ["log:verbose", "log:off:0", "log:off:-1", "log:detailed:1:2", ""]) {
    assert.equal(parsePublicLogAction(bad), null, bad);
  }
  assert.equal(parseLogLevel("off"), "standard");
  assert.equal(parseLogLevel("compact"), "standard");
  assert.equal(parseLogLevel("standard"), "standard");
  assert.equal(parseLogLevel("detailed"), "detailed");
  assert.equal(parseLogLevel("invalid"), null);

  const dir = await mkdtemp(join(tmpdir(), "pd-log-pref-"));
  try {
    assert.equal(readLogLevelPreference(join(dir, "missing.txt")), "detailed");
    const valid = join(dir, "level.txt");
    await writeFile(valid, "compact\n", "utf8");
    assert.equal(readLogLevelPreference(valid), "standard");
    await writeFile(valid, "off\n", "utf8");
    assert.equal(readLogLevelPreference(valid), "standard");
    await writeFile(valid, "detailed\n", "utf8");
    assert.equal(readLogLevelPreference(valid), "detailed");
    await writeFile(valid, "bogus", "utf8");
    assert.equal(readLogLevelPreference(valid), "detailed");
    await writeFile(valid, "x".repeat(33), "utf8");
    assert.equal(readLogLevelPreference(valid), "detailed");
    const link = join(dir, "link.txt");
    try {
      await symlink(valid, link);
      assert.equal(readLogLevelPreference(link, "standard"), "standard");
    } catch {
      // Symlink creation may require privilege on some Windows setups.
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("standard (concise) and detailed levels emit accurate verbosity and outcomes", () => {
  const sampleStart: ToolActivityEvent = {
    type: "started", callId: "c1", tool: "start_process", mode: "unrestricted",
    summary: "PowerShell command; pipe; wait for exit",
    args: { shell: "powershell", command: "Get-Date; hostname", wait_for: "exit" }
  };
  const sampleDone: ToolActivityEvent = {
    type: "completed", callId: "c1", tool: "start_process", mode: "unrestricted",
    elapsedMs: 694, responseBytes: 120, summary: "process exited 0; 44 characters",
    args: { shell: "powershell", command: "Get-Date; hostname", wait_for: "exit" },
    text: JSON.stringify({ done: true, exit: 0, output: "Monday, December 28, 2026 9:50:18 PM\nTEST_HOST\n" })
  };

  const std = makeRecorder("standard");
  std.logger.status("alice@example.com is online (all tools ready).");
  std.logger.activity({ type: "approval_waiting", callId: "p1", tool: "start_process", mode: "review", phase: "request", summary: "PowerShell command; pipe; wait for exit", args: { shell: "powershell", command: "Get-Secret" } }, "alice@example.com");
  std.logger.activity(sampleStart, "alice@example.com");
  std.logger.activity(sampleDone, "alice@example.com");
  std.logger.activity({ type: "failed", callId: "e1", tool: "read_file", mode: "routine", stage: "execution", failureCode: "ENOENT", operationMayHaveRun: true, elapsedMs: 12, errorMessage: "C:\\private\\file.txt not found." }, "alice@example.com");
  assert.equal(std.lines.length, 5, std.text());
  assert.match(std.lines[0]!, /alice@example\.com is online/);
  assert.match(std.lines[1]!, /Approval pending.*PowerShell.*Review/);
  assert.doesNotMatch(std.text(), /Get-Secret|Get-Date|TEST_HOST|C:\\private\\file\.txt|approval\.not_required/);
  assert.match(std.text(), /PowerShell.*Unrestricted/);
  assert.match(std.text(), /PowerShell completed.*694 ms.*Exit 0/);
  assert.match(std.lines[4]!, /Failed.*Read file.*12 ms.*file or directory not found.*may have already run/);

  // Concise mode accurately distinguishes running, terminated, and launch_failed processes.
  std.logger.activity({ type: "completed", callId: "run1", tool: "start_process", mode: "routine", elapsedMs: 100, responseBytes: 50, args: { shell: "powershell" }, text: JSON.stringify({ done: false, session: "11111111-2222-3333-4444-555555555555", output: "working" }) });
  std.logger.activity({ type: "completed", callId: "term1", tool: "start_process", mode: "routine", elapsedMs: 200, responseBytes: 50, text: JSON.stringify({ done: true, exit: null, state: "terminated", stopReason: "requested", output: "" }) });
  std.logger.activity({ type: "completed", callId: "lf1", tool: "start_process", mode: "routine", elapsedMs: 50, responseBytes: 50, text: JSON.stringify({ done: true, exit: null, state: "launch_failed", output: "" }) });
  assert.match(std.text(), /PowerShell returned \(still running\) \| 100 ms/);
  assert.match(std.text(), /Start process terminated \(requested\) \| 200 ms/);
  assert.match(std.text(), /Start process launch failed \| 50 ms/);
  assert.doesNotMatch(std.lines.slice(-3).join("\n"), /completed/i);

  const det = makeRecorder("detailed");
  det.logger.activity(sampleStart, "alice@example.com");
  det.logger.activity(sampleDone, "alice@example.com");
  assert.match(det.text(), /\[alice@example\.com\] PowerShell \| Unrestricted/);
  assert.match(det.text(), /> Get-Date; hostname/);
  assert.match(det.text(), /TEST_HOST/);
  assert.match(det.text(), /Completed successfully \| 694 ms \| Exit 0/);
  assert.doesNotMatch(det.text(), /approval\.not_required|tool\.start_process/);

  // Detailed mode also accurately reports terminated, launch_failed, and partial failures.
  det.logger.activity({ type: "completed", callId: "term2", tool: "start_process", mode: "routine", elapsedMs: 250, responseBytes: 50, args: { shell: "powershell", command: "Start-Sleep 99" }, text: JSON.stringify({ done: true, exit: null, state: "terminated", stopReason: "session_limit", output: "" }) });
  det.logger.activity({ type: "completed", callId: "lf2", tool: "start_process", mode: "routine", elapsedMs: 50, responseBytes: 50, args: { shell: "powershell", command: "bad" }, text: JSON.stringify({ done: true, exit: null, state: "launch_failed", output: "" }) });
  det.logger.activity({ type: "completed", callId: "pf1", tool: "read_files", mode: "routine", elapsedMs: 30, responseBytes: 90, args: { paths: ["a.txt", "b.txt"] }, text: JSON.stringify([{ path: "a.txt", content: "ok" }, { path: "b.txt", error: "ENOENT" }]) });
  det.logger.activity({ type: "completed", callId: "se1", tool: "start_search", mode: "routine", elapsedMs: 40, responseBytes: 90, args: { query: "foo", in_content: true }, text: JSON.stringify({ done: true, error: "ripgrep failed", results: [] }) });
  assert.match(det.text(), /Terminated \(session_limit\) \| 250 ms/);
  assert.match(det.text(), /Launch failed \| 50 ms/);
  assert.equal((det.text().match(/Completed with errors/g) ?? []).length, 2, det.text());
});

test("approval decisions, non-zero exit, failure, cancellation, concurrency, mid-flight toggle, and multiple accounts", () => {
  const { lines, logger, text } = makeRecorder("detailed");
  logger.activity({ type: "approval_waiting", callId: "r1", tool: "start_process", mode: "review", phase: "request", args: { shell: "powershell", command: "Write-Output ok" } }, "alice@example.com");
  logger.activity({ type: "approval_decided", callId: "r1", tool: "start_process", mode: "review", phase: "request", decision: "allow", source: "chatgpt" }, "alice@example.com");
  logger.activity({ type: "started", callId: "r1", tool: "start_process", mode: "review", args: { shell: "powershell", command: "Write-Output ok" } }, "alice@example.com");
  logger.activity({ type: "completed", callId: "r1", tool: "start_process", mode: "review", elapsedMs: 55, responseBytes: 40, args: { shell: "powershell", command: "Write-Output ok" }, text: JSON.stringify({ done: true, exit: 2, output: "problem\n" }) }, "alice@example.com");
  assert.match(text(), /Approval pending/);
  assert.match(text(), /Approved in ChatGPT/);
  assert.match(text(), /Exited with code 2 \| 55 ms \| Exit 2/);

  logger.activity({ type: "approval_waiting", callId: "o1", tool: "read_binary", mode: "routine", phase: "output", responseBytes: 2048 }, "alice@example.com");
  logger.activity({ type: "approval_decided", callId: "o1", tool: "read_binary", mode: "routine", phase: "output", decision: "allow", source: "chatgpt" }, "alice@example.com");
  logger.activity({ type: "completed", callId: "o1", tool: "read_binary", mode: "routine", elapsedMs: 300, responseBytes: 2048, text: JSON.stringify({ size: 4096, next: 1024, base64: "QUJDREVGR0hJSktMTU5PUA==" }) }, "alice@example.com");
  assert.match(text(), /Output approval pending/);
  assert.match(text(), /Output approved in ChatGPT/);
  assert.doesNotMatch(text(), /QUJDREVGR0hJSktMTU5PUA/);

  logger.activity({ type: "failed", callId: "d1", tool: "delete_file", mode: "review", stage: "declined", failureCode: "approval_declined", operationMayHaveRun: false, elapsedMs: 1200, errorMessage: "Declined in ChatGPT." }, "alice@example.com");
  logger.activity({ type: "failed", callId: "d2", tool: "start_process", mode: "review", stage: "declined", failureCode: "approval_declined", operationMayHaveRun: true, elapsedMs: 800, errorMessage: "Declined in ChatGPT." }, "alice@example.com");
  logger.activity({ type: "failed", callId: "x1", tool: "start_process", mode: "routine", stage: "execution", failureCode: "request_cancelled", operationMayHaveRun: true, elapsedMs: 400, errorMessage: "Cancelled." }, "bob@example.com");
  assert.match(text(), /Denied in ChatGPT \| Delete file \| 1\.20 s/);
  assert.match(text(), /Output sharing denied \| Start process \| 800 ms \| may have already run/);
  assert.match(text(), /\[bob@example\.com\] Cancelled \| Start process \| 400 ms \| may have already run/);

  // Concurrent requests across two linked accounts keep distinct tags and headers.
  logger.activity({ type: "started", callId: "cA", tool: "start_process", mode: "routine", args: { shell: "powershell", command: "Start-Sleep 1" } }, "alice@example.com");
  logger.activity({ type: "started", callId: "cB", tool: "read_file", mode: "routine", args: { path: "notes.txt" } }, "bob@example.com");
  logger.activity({ type: "completed", callId: "cA", tool: "start_process", mode: "routine", elapsedMs: 900, responseBytes: 40, args: { shell: "powershell", command: "Start-Sleep 1" }, text: JSON.stringify({ done: true, exit: 0, output: "doneA\n" }) }, "alice@example.com");
  logger.activity({ type: "completed", callId: "cB", tool: "read_file", mode: "routine", elapsedMs: 25, responseBytes: 120, args: { path: "notes.txt" }, text: JSON.stringify({ content: "hello", bytes: 5, lineCount: 1 }) }, "bob@example.com");
  const joined = lines.join("\n");
  assert.match(joined, /\[alice@example\.com\] PowerShell.*#\d+/);
  assert.match(joined, /\[bob@example\.com\] Read file.*#\d+/);
  assert.match(joined, /\[alice@example\.com\] Completed successfully \| 900 ms \| Exit 0  #\d+/);
  assert.match(joined, /\[bob@example\.com\] Completed successfully \| 25 ms  #\d+/);

  // Mid-flight toggle from standard to detailed still prints a clean header before result details.
  logger.setLevel("standard");
  logger.activity({ type: "started", callId: "m1", tool: "read_file", mode: "routine", args: { path: "readme.md" } });
  logger.setLevel("detailed");
  logger.activity({ type: "completed", callId: "m1", tool: "read_file", mode: "routine", elapsedMs: 11, responseBytes: 40, args: { path: "readme.md" }, text: JSON.stringify({ content: "midflight-body", bytes: 14, lineCount: 1 }) });
  assert.match(lines.slice(-5).join("\n"), /Read file  #\d+/);
  assert.match(lines.slice(-5).join("\n"), /midflight-body/);
});

test("sensitive redaction, nested device_call protection, diff/search masking, surrogate safety, and colors", () => {
  assert.equal(isSensitiveCommand("Get-Date; hostname"), false);
  assert.equal(isSensitiveCommand("Get-Content .env.example"), false);
  assert.equal(isSensitiveCommand("curl https://example.com/sign-up"), false);
  assert.equal(redactConsoleText("curl https://example.com/sign-up"), "curl https://example.com/sign-up");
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
  assert.doesNotMatch(redactConsoleText("curl -uadmin:inlinepass https://example.com"), /inlinepass/);
  assert.doesNotMatch(redactConsoleText("sshpass -pmysshpass ssh user@host"), /mysshpass/);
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
  logger.activity({ type: "started", callId: "s1", tool: "start_process", mode: "unrestricted", args: { shell: "powershell", command: "curl -u admin:topsecret https://example.com" } }, "acct");
  logger.activity({ type: "completed", callId: "s1", tool: "start_process", mode: "unrestricted", elapsedMs: 100, responseBytes: 50, args: { shell: "powershell", command: "curl -u admin:topsecret https://example.com" }, text: JSON.stringify({ done: true, exit: 0, output: "topsecret-response" }) }, "acct");
  assert.doesNotMatch(text(), /topsecret/);
  assert.match(text(), /command hidden: possible sensitive value/);
  assert.match(text(), /output hidden: possible sensitive value/);

  // Nested device_call sensitive command & sensitive path stay hidden.
  logger.activity({ type: "started", callId: "dc1", tool: "device_call", mode: "unrestricted", args: { device: "office", tool: "start_process", args: { shell: "powershell", command: "curl -u bob:peer-secret https://example.com" } } }, "acct");
  logger.activity({ type: "completed", callId: "dc1", tool: "device_call", mode: "unrestricted", elapsedMs: 80, responseBytes: 60, args: { device: "office", tool: "start_process", args: { shell: "powershell", command: "curl -u bob:peer-secret https://example.com" } }, text: JSON.stringify({ done: true, exit: 0, output: "peer-secret-output" }) }, "acct");
  logger.activity({ type: "completed", callId: "dc2", tool: "device_call", mode: "unrestricted", elapsedMs: 40, responseBytes: 60, args: { device: "office", tool: "read_file", args: { path: "C:\\app\\.env" } }, text: JSON.stringify({ content: "PEER_ENV_LEAK=12345" }) }, "acct");
  assert.doesNotMatch(text(), /peer-secret|PEER_ENV_LEAK/);

  // Non-process error payloads on start_process/device_call must not report "Running (session )".
  logger.activity({ type: "completed", callId: "dcErr", tool: "device_call", mode: "routine", elapsedMs: 15, responseBytes: 40, args: { device: "office", tool: "start_process", args: { shell: "powershell", command: "Get-Date" } }, text: JSON.stringify({ error: "Permission denied" }) }, "acct");
  assert.doesNotMatch(text(), /Running \(session/);

  // diff_files and start_search hide sensitive file diffs and snippets.
  logger.activity({ type: "completed", callId: "df1", tool: "diff_files", mode: "unrestricted", elapsedMs: 15, responseBytes: 80, args: { path: "C:\\app\\.env", other_path: "C:\\app\\.env.bak" }, text: JSON.stringify({ diff: "+HIDDEN_DIFF_VAL=999" }) }, "acct");
  logger.activity({ type: "completed", callId: "ss1", tool: "start_search", mode: "unrestricted", elapsedMs: 20, responseBytes: 80, args: { query: "foo", in_content: true }, text: JSON.stringify({ done: true, results: [{ path: "C:\\app\\.env", line: 1, text: "HIDDEN_SNIPPET_VAL=888" }] }) }, "acct");
  assert.doesNotMatch(text(), /HIDDEN_DIFF_VAL|HIDDEN_SNIPPET_VAL/);
  assert.match(text(), /\[diff hidden: possible sensitive file\]/);
  assert.match(text(), /\[snippet hidden: possible sensitive file\]/);

  // Sensitive interactive input, sensitive browser fill/select, filter, option_query, and proof stay hidden.
  logger.activity({ type: "started", callId: "i1", tool: "send_input", mode: "unrestricted", args: { session: "11111111-2222-3333-4444-555555555555", text: "my-private-passphrase\n" } }, "acct");
  logger.activity({ type: "completed", callId: "i1", tool: "send_input", mode: "unrestricted", elapsedMs: 20, responseBytes: 30, args: { session: "11111111-2222-3333-4444-555555555555", text: "my-private-passphrase\n" }, text: JSON.stringify({ done: false, session: "11111111-2222-3333-4444-555555555555", output: "Password: " }) }, "acct");
  logger.activity({ type: "started", callId: "b1", tool: "browser_action", mode: "unrestricted", args: { action: "fill", label: "Password", value: "NeverShowMe!", page_url: "https://example.com/login?token=secret99" } }, "acct");
  logger.activity({ type: "started", callId: "b2", tool: "browser_action", mode: "unrestricted", args: { action: "select", label: "API Key", option: "NeverSelectSecret" } }, "acct");
  logger.activity({ type: "started", callId: "p1", tool: "get_tool_result", mode: "review", args: { id: "11111111-2222-3333-4444-555555555555", proof: "secret-proof-value" } }, "acct");
  logger.activity({ type: "started", callId: "flt1", tool: "read_process_output", mode: "routine", args: { session: "11111111-2222-3333-4444-555555555555", filter: "password=superfiltersecret" } }, "acct");
  assert.doesNotMatch(text(), /my-private-passphrase|NeverShowMe!|NeverSelectSecret|secret99|secret-proof-value|superfiltersecret/);
  assert.match(text(), /input: \[hidden/);
  assert.match(text(), /\[output hidden: sensitive prompt detected\]/);
  assert.match(text(), /fill "Password" = \[input hidden\]/);
  assert.match(text(), /select "API Key" -> \[input hidden\]/);

  // Sensitive file read content stays hidden; get_tool_result hides recovered content/output/text/xml/diff/base64.
  logger.activity({ type: "completed", callId: "f1", tool: "read_file", mode: "unrestricted", elapsedMs: 5, responseBytes: 64, args: { path: "C:\\proj\\.env" }, text: JSON.stringify({ content: "MY_DB_VAL=should-not-print", bytes: 26, lineCount: 1 }) }, "acct");
  logger.activity({ type: "completed", callId: "g1", tool: "get_tool_result", mode: "review", elapsedMs: 4, responseBytes: 120, args: { id: "11111111-2222-3333-4444-555555555555" }, text: JSON.stringify({ tool: "read_url", status: "returned", resultAvailable: true, result: { content: "NEVER_LEAK_RECOVERED", base64: "U0VDUkVU", text: "NEVER_LEAK_TEXT", xml: "<secret/>", diff: "+secret" } }) }, "acct");
  assert.doesNotMatch(text(), /should-not-print|NEVER_LEAK_RECOVERED|NEVER_LEAK_TEXT|U0VDUkVU|<secret\/>/);
  assert.match(text(), /\[content hidden: possible sensitive file\]/);

  // Truncation bounds oversized output, neutralizes ANSI, and avoids splitting UTF-16 surrogate pairs.
  const huge = Array.from({ length: 80 }, (_, i) => `line-${i} \x1b[32mgreen\x1b[0m`).join("\n");
  logger.activity({ type: "completed", callId: "t1", tool: "start_process", mode: "unrestricted", elapsedMs: 10, responseBytes: huge.length, args: { shell: "powershell", command: "Get-Lots" }, text: JSON.stringify({ done: true, exit: 0, output: huge }) }, "acct");
  assert.match(text(), /truncated:/);
  assert.equal(text().includes("\x1b"), false);
  const emojis = "😀".repeat(1200);
  logger.activity({ type: "completed", callId: "em1", tool: "start_process", mode: "unrestricted", elapsedMs: 10, responseBytes: emojis.length, args: { shell: "powershell", command: "Get-Emoji" }, text: JSON.stringify({ done: true, exit: 0, output: emojis }) }, "acct");
  assert.equal(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(text()), false, "must not leave lone high surrogate");

  assert.equal(shouldUseColor({ isTTY: true }, {}), true);
  assert.equal(shouldUseColor({ isTTY: true }, { NO_COLOR: "1" }), false);
  assert.equal(shouldUseColor({ isTTY: false }, {}), false);
  assert.equal(shouldUseColor({ isTTY: false }, { PRIVATE_PC_CONSOLE_COLOR: "1" }), true);
  const colored = makeRecorder("detailed", true);
  colored.logger.activity({ type: "completed", callId: "col1", tool: "get_config", mode: "review", elapsedMs: 12, responseBytes: 40, text: JSON.stringify({ mode: "review" }) }, "acct");
  assert.match(colored.text(), /\x1b\[/);
});

test("desktop() and startBridge() share structured activity pipeline while keeping audit metadata-only", async t => {
  const auditEvents: string[] = [];
  const activityEvents: ToolActivityEvent[] = [];
  const instance = desktop(
    ev => auditEvents.push(ev),
    false, undefined, false, undefined, true,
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

  // Verify the Private Tunnel bridge path also flows through createConsoleLogger().
  const bridgeAudit: string[] = [];
  const bridgeLines: string[] = [];
  const bridgeLogger = createConsoleLogger({ level: "detailed", color: false, now: fixedNow, write: line => bridgeLines.push(line) });
  const bridge = await startBridge(ev => bridgeAudit.push(ev), "unrestricted", undefined, ev => bridgeLogger.activity(ev));
  const client = new Client({ name: "console-test", version: "1.0.0" });
  try {
    await client.connect(new StreamableHTTPClientTransport(bridge.url, { requestInit: { headers: { [localHeader]: bridge.secret } } }));
    const res = await client.callTool({ name: "start_process", arguments: { shell: "cmd", command: `echo TUNNEL_${marker}` } });
    assert.match(JSON.stringify(res), new RegExp(`TUNNEL_${marker}`));
    assert.equal(bridgeAudit.some(e => e.includes(marker)), false, "tunnel audit log must remain metadata-only");
    assert.match(bridgeLines.join("\n"), new RegExp(`TUNNEL_${marker}`));
    assert.match(bridgeLines.join("\n"), /Completed successfully.*Exit 0/);
  } finally {
    await client.close().catch(() => {});
    await bridge.stop();
  }
});

test("public console named pipe enforces auth token, sends initial status, and broadcasts commands", {
  skip: process.platform !== "win32"
}, async () => {
  const received: string[] = [];
  const pipe = publicConsolePipeName(join(tmpdir(), "pd-pipe-test-" + randomUUID()));
  const srv = await startPublicControlPipe(pipe, line => received.push(line), () => ({ mode: "review", logLevel: "detailed", logSeq: 0 }));
  try {
    const badResult = await new Promise<string>(resolve => {
      let data = "";
      const sock = connect(pipe, () => sock.write(JSON.stringify({ auth: "wrong" }) + "\n"));
      sock.on("data", chunk => { data += chunk.toString("utf8"); });
      sock.on("close", () => resolve(data));
      sock.on("error", () => resolve(data));
    });
    assert.equal(badResult, "");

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
            sock.write("log:standard:1\n");
            srv.broadcast({ mode: "review", logLevel: "standard", logSeq: 1 });
          } else if (messages.length === 2) {
            sock.end();
            resolve();
          }
        }
      });
      sock.on("error", reject);
    });
    assert.deepEqual(JSON.parse(messages[0]!), { mode: "review", logLevel: "detailed", logSeq: 0 });
    assert.deepEqual(JSON.parse(messages[1]!), { mode: "review", logLevel: "standard", logSeq: 1 });
    assert.deepEqual(received, ["log:standard:1"]);
  } finally {
    await srv.close();
  }
});
