// Runs either standalone with the ChatGPT console (--console, IPC over a DPAPI-authenticated
// named pipe) or managed with piped stdin/stdout. Bridges authorized ChatGPT relay calls
// directly to src/desktop.ts (all tools, local settings.json).
import { spawn } from "node:child_process";
import { lstat, mkdir, readdir, readFile, rmdir, unlink } from "node:fs/promises";
import { hostname } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
import { z } from "zod";
import pkg from "../package.json" with { type: "json" };
import { base, root, file, helper, closeGuardPool } from "./local.ts";
import { desktop } from "./desktop.ts";
import { protect, unprotect, atomicWriteText } from "./peer.ts";
import { createConsoleLogger, readBoundedPreference, readLogLevelPreference, shouldUseColor } from "./presentation.ts";
import { publicConsolePipeName, startPublicControlPipe, type PublicControlServer } from "./public-control.ts";
import { authorization, credential, maintainLink, msUntilUtcMidnight, parseRetryAfter, quotaExhaustedRe, userAgent } from "./public-link.ts";
import { login } from "./public-login.ts";
import { parsePublicLogAction, parsePublicModeAction, type PublicLogLevel, type PublicMode, type RelayRequest } from "./public-tools.ts";

const consoleMode = process.argv.includes("--console");
const legacyConsolePidFile = join(base, ".runtime", "public-console.json");
const consoleStateFile = join(base, ".runtime", "public-console.dpapi");

const config = z.object({
  ORIGIN: z.string().regex(/^https:\/\/[a-z0-9.-]+$/),
  ISSUER: z.string().regex(/^https:\/\/[a-z0-9.-]+\/$/),
  WINDOWS_CLIENT: z.string().regex(/^[a-zA-Z0-9_-]+$/)
});
const { ORIGIN, ISSUER, WINDOWS_CLIENT } = config.parse(
  JSON.parse(await readFile(join(base, "src", "public-release.json"), "utf8")));
const sharedFolderRe = /^ChatGPT-[a-zA-Z0-9-]{8,64}$/;
const record = credential.extend({
  email: z.email(), origin: z.string(), issuer: z.string(), workspace: z.string(), revoked: z.boolean(),
  folder: z.string().regex(sharedFolderRe).optional()
});
type Link = z.infer<typeof record>;
function sharedFolderName(link: Pick<Link, "id" | "folder">) {
  return link.folder ?? ("ChatGPT-" + link.id);
}
async function pruneEmptySharedFolders() {
  const keep = new Set(links.map(link => sharedFolderName(link).toLowerCase()));
  let entries;
  try { entries = await readdir(root, { withFileTypes: true }); } catch { return; }
  let pruned = 0;
  for (const entry of entries) {
    if (!sharedFolderRe.test(entry.name) || keep.has(entry.name.toLowerCase())) continue;
    const target = join(root, entry.name);
    try {
      const st = await lstat(target);
      if (st.isSymbolicLink() || !st.isDirectory()) continue;
      const contents = await readdir(target);
      if (contents.length === 0) {
        await rmdir(target);
        pruned++;
      }
    } catch {}
  }
  if (pruned > 0 && consoleMode) {
    consoleLogger.status(`Removed ${pruned} empty unused shared folder(s).`);
  }
}
const store = join(base, ".runtime", "chatgpt.dpapi");
const modeFile = join(base, ".runtime", "public-mode.txt");
const logFile = join(base, ".runtime", "public-log-level.txt");
let publicMode: PublicMode = readBoundedPreference(modeFile, raw => {
  const value = raw.trim();
  return value === "routine" || value === "review" || value === "unrestricted" ? value : null;
}, "review");
let lastModeSeq = 0;
let publicLogLevel: PublicLogLevel = readLogLevelPreference(logFile, "detailed");
let lastLogSeq = 0;

const consoleLogger = createConsoleLogger({
  level: publicLogLevel,
  write: line => process.stdout.write(line + "\n"),
  color: shouldUseColor(process.stdout)
});

let links: Link[] = [];
try {
  const encrypted = await readFile(store, "utf8");
  links = z.array(record).max(12).parse(JSON.parse(await unprotect(encrypted, AbortSignal.timeout(5000))));
} catch (e: any) {
  if (e?.code !== "ENOENT") throw e;
}

async function save(next: Link[]) {
  const encrypted = await protect(JSON.stringify(next), AbortSignal.timeout(5000));
  if (encrypted.length > 16384) throw new Error("Too many connections for the Windows credential store");
  await atomicWriteText(store, encrypted);
  links = next;
}

// One isolated desktop() instance per linked account so active sessions, caches,
// and review approvals never leak across ChatGPT identities.
const desktops = new Map<string, ReturnType<typeof desktop>>();
function getDesktop(link: Link) {
  let instance = desktops.get(link.id);
  if (!instance) {
    const audit = (event: string) => {
      if (consoleMode) consoleLogger.audit(event, link.email);
    };
    const onActivity = consoleMode
      ? (event: Parameters<typeof consoleLogger.activity>[0]) => consoleLogger.activity(event, link.email)
      : undefined;
    const disconnect = () => {
      active.get(link.id)?.abort();
      active.delete(link.id);
      online.delete(link.id);
      void closeDesktop(link.id);
      if (consoleMode) consoleLogger.status(`${link.email} disconnected via shutdown tool.`);
      status();
    };
    instance = desktop(audit, false, disconnect, publicMode === "routine", undefined, publicMode === "unrestricted", onActivity);
    desktops.set(link.id, instance);
  }
  return instance;
}

async function invokeDesktop(link: Link, req: RelayRequest, signal: AbortSignal): Promise<unknown> {
  const instance = getDesktop(link);
  const server = instance.server();
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined, enableJsonResponse: true
  });
  const body = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: req.call.tool, arguments: req.call.args } };
  const webReq = new Request("http://internal/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    signal
  });
  try {
    await server.connect(transport);
    const webRes = await transport.handleRequest(webReq, { parsedBody: body });
    const parsed = await webRes.json() as { result?: unknown; error?: { code?: number; message?: string } };
    if (parsed.error) {
      return { isError: true, content: [{ type: "text", text: parsed.error.message ?? "Operation failed." }] };
    }
    return parsed.result ?? { isError: true, content: [{ type: "text", text: "Empty result." }] };
  } finally {
    await server.close().catch(() => {});
  }
}

async function closeDesktop(id: string) {
  const instance = desktops.get(id);
  if (!instance) return;
  desktops.delete(id);
  await instance.close().catch(() => {});
}

const shuttingDown = new AbortController();
const active = new Map<string, AbortController>();
const online = new Set<string>();
let controlPipe: PublicControlServer | undefined;
const send = (value: object) => {
  if (consoleMode) controlPipe?.broadcast(value);
  else process.stdout.write(JSON.stringify(value) + "\n");
};
const netSignal = (ms: number) => AbortSignal.any([shuttingDown.signal, AbortSignal.timeout(ms)]);

function buildStatus() {
  const visible = links.filter(link => !link.revoked);
  return {
    ids: visible.map(link => link.id),
    labels: visible.map(link => link.email + (online.has(link.id) ? " (online)" : " (offline)")),
    folders: visible.map(sharedFolderName),
    pending: links.length - visible.length,
    workspace: root,
    mode: publicMode,
    modeSeq: lastModeSeq,
    logLevel: publicLogLevel,
    logSeq: lastLogSeq
  };
}

function status() {
  send(buildStatus());
}

function connect(link: Link) {
  if (link.revoked) return;
  // Never forward a saved device secret to a different deployment or workspace after an update.
  if (link.workspace !== root || link.origin !== ORIGIN || link.issuer !== ISSUER) {
    if (consoleMode) consoleLogger.warn(`${link.email} skipped: workspace or relay changed. Revoke and re-link on the ChatGPT tab.`);
    return;
  }
  active.get(link.id)?.abort();
  const control = new AbortController();
  active.set(link.id, control);
  if (consoleMode) consoleLogger.status(`Connecting ${link.email}...`);
  void maintainLink(ORIGIN, link, control.signal, async (req, signal) => {
    try { return await invokeDesktop(link, req, signal); } finally { closeGuardPool(); }
  }, connected => {
    if (active.get(link.id) !== control) return;
    const changed = connected ? !online.has(link.id) : online.has(link.id);
    if (!changed) return;
    if (connected) online.add(link.id); else online.delete(link.id);
    if (consoleMode) consoleLogger.status(`${link.email} ${connected ? "is online (all tools ready)." : "disconnected (retrying)."}`);
    status();
  });
}

let purgeTimer: NodeJS.Timeout | undefined;
let purgeDelay = 60000;
function schedulePurge(delayMs = purgeDelay, jitter = true) {
  clearTimeout(purgeTimer);
  purgeTimer = undefined;
  if (!links.some(link => link.revoked)) { purgeDelay = 60000; return; }
  const wait = jitter ? Math.round(delayMs * (0.75 + Math.random() * 0.5)) : Math.round(delayMs);
  purgeTimer = setTimeout(() => { purgeTimer = undefined; serialize(purge); }, wait);
}

async function purge() {
  let retryMs = purgeDelay;
  let exactWaitMs = 0;
  let progressed = false;
  for (const link of links) {
    if (shuttingDown.signal.aborted) break;
    if (!link.revoked || link.origin !== ORIGIN) continue;
    const response = await fetch(ORIGIN + "/revoke", {
      method: "POST", headers: { "User-Agent": userAgent, Authorization: authorization(link) }, redirect: "error",
      signal: netSignal(7000)
    }).catch(() => null);
    if (response?.ok || (response?.status === 403 && response.headers.get("X-Device-State") === "absent")) {
      void response.body?.cancel().catch(() => {});
      await save(links.filter(other => other !== link));
      if (consoleMode) consoleLogger.status(`Finished revocation for ${link.email}.`);
      progressed = true;
    } else if (response?.status === 429 || response?.status === 503 || response?.status === 500) {
      if (response.status !== 500) {
        retryMs = Math.max(retryMs, parseRetryAfter(response.headers.get("Retry-After")));
      }
      const len = Number(response.headers.get("Content-Length") ?? 0);
      if (!Number.isFinite(len) || len <= 65536) {
        const text = (await response.text().catch(() => "")).slice(0, 16384);
        if (quotaExhaustedRe.test(text)) exactWaitMs = Math.max(exactWaitMs, msUntilUtcMidnight());
      } else {
        void response.body?.cancel().catch(() => {});
      }
    } else {
      void response?.body?.cancel().catch(() => {});
    }
  }
  if (progressed) await pruneEmptySharedFolders();
  status();
  if (!links.some(link => link.revoked)) { purgeDelay = 60000; return; }
  purgeDelay = progressed ? 60000 : Math.min(Math.max(retryMs, purgeDelay * 2), 1800000);
  if (exactWaitMs > purgeDelay) schedulePurge(exactWaitMs, false);
  else schedulePurge(Math.max(retryMs, purgeDelay), true);
}

let waiting: Awaited<ReturnType<typeof login>> | undefined;
let signingIn = false;
function signIn() {
  if (signingIn) return;
  if (waiting) {
    send({ confirm: waiting.email });
    return;
  }
  signingIn = true;
  void login(ORIGIN, ISSUER, WINDOWS_CLIENT, url => send({ open: url })).then(user => {
    if (links.some(link => link.account === user.account && !link.revoked)) {
      send({ error: "This account is already linked." });
      return;
    }
    waiting = user;
    send({ confirm: user.email });
    setTimeout(() => { if (waiting === user) waiting = undefined; }, 90000).unref();
  }).catch(() => send({ error: "Sign-in failed. Verify your email and try again." }))
    .finally(() => { signingIn = false; });
}

async function persistPreference(
  targetFile: string,
  nextValue: string,
  currentValue: string,
  errorMsg: string,
  onSaved: () => Promise<void> | void
) {
  if (nextValue === currentValue) {
    status();
    return;
  }
  try {
    await atomicWriteText(targetFile, nextValue);
  } catch {
    send({ error: errorMsg });
    status();
    return;
  }
  await onSaved();
  status();
}

async function action(line: string) {
  if (line === "shutdown") {
    shutdown();
    return;
  }
  if (closing) return;

  const logCmd = parsePublicLogAction(line);
  if (logCmd) {
    if (logCmd.seq !== undefined) lastLogSeq = Math.max(lastLogSeq, logCmd.seq);
    await persistPreference(
      logFile,
      logCmd.level,
      publicLogLevel,
      "Could not save the ChatGPT console activity setting. The previous setting is still active.",
      () => {
        publicLogLevel = logCmd.level;
        consoleLogger.setLevel(publicLogLevel);
        if (consoleMode) consoleLogger.status(`Activity display: ${publicLogLevel === "detailed" ? "detailed" : "compact"}`);
      }
    );
    return;
  }

  const modeCmd = parsePublicModeAction(line);
  if (modeCmd) {
    if (modeCmd.seq !== undefined) lastModeSeq = Math.max(lastModeSeq, modeCmd.seq);
    await persistPreference(
      modeFile,
      modeCmd.mode,
      publicMode,
      "Could not save the ChatGPT approval mode. The previous mode is still active.",
      async () => {
        publicMode = modeCmd.mode;
        if (consoleMode) consoleLogger.status(`Approval mode: ${publicMode} (applies to all linked accounts)`);
        // Clear cached instances synchronously so no new call can mix the new mode with an old session.
        const stale = Array.from(desktops.values());
        desktops.clear();
        await Promise.all(stale.map(instance => instance.close().catch(() => {})));
      }
    );
    return;
  }
  if (line === "add") return signIn();
  if (line === "cancel") { waiting = undefined; return; }
  if (line === "approve") {
    const user = waiting;
    waiting = undefined;
    if (!user) {
      send({ error: "The sign-in confirmation expired. Click Link account to try again." });
      return;
    }
    if (links.length >= 12) {
      send({ error: "Maximum linked ChatGPT accounts reached (12). Revoke an account first." });
      return;
    }
    const computerName = hostname().replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 63) || "Windows-PC";
    const response = await fetch(ORIGIN + "/pair", {
      method: "POST", redirect: "error", signal: netSignal(12000),
      headers: { "User-Agent": userAgent, Authorization: user.Authorization, "X-Computer-Name": computerName }
    });
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      throw new Error();
    }
    const grant = credential.parse(await response.json());
    const folder = "ChatGPT-" + grant.account.slice(0, 12);
    const link = { ...grant, email: user.email, origin: ORIGIN, issuer: ISSUER, workspace: root, revoked: false, folder };
    try {
      if (grant.account !== user.account) throw new Error();
      const target = file(folder, true);
      try {
        await mkdir(target);
      } catch (e: any) {
        if (e?.code !== "EEXIST") throw e;
        const st = await lstat(target);
        if (st.isSymbolicLink() || !st.isDirectory()) throw e;
      }
      await save([...links, link]);
    } catch (e) {
      const cleanup = await fetch(ORIGIN + "/revoke", { method: "POST", redirect: "error",
        signal: netSignal(7000), headers: { "User-Agent": userAgent, Authorization: authorization(link) } }).catch(() => null);
      void cleanup?.body?.cancel().catch(() => {});
      throw e;
    }
    connect(link);
    status();
    return;
  }
  const link = links.find(item => item.id === line && !item.revoked);
  if (!link) return;
  active.get(link.id)?.abort();
  active.delete(link.id);
  online.delete(link.id);
  await closeDesktop(link.id);
  await save(links.map(item => item === link ? { ...item, revoked: true } : item));
  if (consoleMode) consoleLogger.status(`Revoked ${link.email}.`);
  status();
  purgeDelay = 60000;
  await purge();
}

let queue = Promise.resolve();
function serialize(task: () => Promise<void>) {
  queue = queue.then(task).catch(() => {
    const msg = "Could not save the connection change. Check the network and local installation before reopening.";
    if (consoleMode) consoleLogger.error(msg);
    if (!closing) send({ error: msg });
  });
}

let closing = false;
function shutdown() {
  if (closing) return;
  closing = true;
  shuttingDown.abort();
  clearTimeout(purgeTimer);
  for (const control of active.values()) control.abort();
  // Close the IPC pipe and remove the descriptor immediately so a restarting manager
  // cannot reattach to a console that is already shutting down.
  const pipeCleanup = consoleMode
    ? Promise.all([
        controlPipe?.close().catch(() => {}),
        unlink(consoleStateFile).catch(() => {}),
        unlink(legacyConsolePidFile).catch(() => {})
      ])
    : Promise.resolve();
  void Promise.all([queue, pipeCleanup]).finally(async () => {
    await Promise.all(Array.from(desktops.keys(), id => closeDesktop(id)));
    process.exit();
  });
}

if (consoleMode) {
  process.title = "Private Desktop: ChatGPT access";
  const pipeName = publicConsolePipeName(base);
  try {
    controlPipe = await startPublicControlPipe(pipeName, line => serialize(() => action(line)), buildStatus);
  } catch (e: any) {
    if (e?.code === "EADDRINUSE") {
      consoleLogger.status("ChatGPT access console is already running for this installation.");
      process.exit(0);
    }
    throw e;
  }
  const descriptor = await protect(JSON.stringify({ pid: process.pid, pipe: pipeName, token: controlPipe.token }), AbortSignal.timeout(5000));
  await atomicWriteText(consoleStateFile, descriptor);
  await unlink(legacyConsolePidFile).catch(() => {});
  process.stdout.write(`Private Desktop: ChatGPT access (v${pkg.version})\n`);
  process.stdout.write(`Relay: ${ORIGIN} | Mode: ${publicMode} | Activity display: ${publicLogLevel === "detailed" ? "detailed" : "compact"} | ChatGPT > Console activity | Workspace: ${root} | Press Ctrl+C or close this window to disconnect.\n`);
  if (process.stdin.isTTY) {
    process.stdout.write("Type ui and press Enter to open Private Desktop.\n");
    const tty = createInterface({ input: process.stdin });
    tty.on("line", input => {
      const cmd = input.trim().toLowerCase();
      if (cmd === "ui") {
        const child = spawn(helper, ["ui"], { windowsHide: true, stdio: "ignore", detached: true });
        child.on("error", () => consoleLogger.error("Could not open the Private Desktop window."));
        child.unref();
      } else if (cmd.length > 0) {
        process.stdout.write("Unknown command. Type ui and press Enter to open Private Desktop.\n");
      }
    });
    tty.on("close", shutdown);
  }
  process.stdout.write("\n");
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  process.on("SIGBREAK", shutdown);
  const visibleCount = links.filter(link => !link.revoked).length;
  const pendingCount = links.length - visibleCount;
  if (!visibleCount && !pendingCount) consoleLogger.status("No linked ChatGPT accounts. Open Private Desktop to link an account.");
  else if (pendingCount) consoleLogger.status(`Finishing ${pendingCount} pending revocation(s) when online.`);
} else {
  const manager = createInterface({ input: process.stdin });
  manager.on("close", shutdown);
  manager.on("line", line => serialize(() => action(line)));
}
await pruneEmptySharedFolders();
for (const link of links) connect(link);
status();
if (links.some(link => link.revoked)) serialize(purge);
