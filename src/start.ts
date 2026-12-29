import { openSync, writeSync, closeSync, mkdtempSync, lstatSync, readFileSync, watchFile, unwatchFile } from "node:fs";
import { readdir, lstat, realpath, rm, unlink } from "node:fs/promises";
import { execFile } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { supervise } from "./supervisor.ts";
import {consoleMessage} from "./presentation.ts";
import { once } from "node:events";
import { startBridge } from "./bridge.ts";
import { checkExecutable, clientOptions, doctor, probeReady, runClient, testId } from "./tunnel.ts";
import { REQUIRED_NODE_DIR, REQUIRED_RIPGREP_DIR, REQUIRED_TUNNEL_DIR } from "./runtime-config.ts";
import { buildDiagnosticsReport } from "./diagnostics-report.ts";

const execFileAsync = promisify(execFile);
const MAX_SESSION_LOGS = 30;
const SESSION_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const ACTIVE_GRACE_MS = 60 * 60 * 1000;
const TEMP_GRACE_MS = 2 * 60 * 60 * 1000;
const UNUSED_RUNTIME_GRACE_MS = 24 * 60 * 60 * 1000;
const MAX_SESSION_TOTAL_BYTES = 50 * 1024 * 1024;
const MAX_LOG_BYTES = 8 * 1024 * 1024;
const HOUSEKEEPING_INTERVAL_MS = 6 * 60 * 60 * 1000;

async function readCredentials() {
  // The Windows launcher supplies the non-secret ID and masked key through a pipe.
  if (process.stdin.isTTY) throw new Error("Use scripts/launchers/Start-Probe.cmd");
  let data = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    if (data.length + chunk.length > 4096) throw new Error("Invalid input");
    data += chunk;
  }
  const lines = data.trim().split(/\r?\n/);
  if (lines.length !== 2 || !lines[0] || !lines[1]) throw new Error("Missing input");
  return { id: lines[0].trim(), key: lines[1].trim() };
}

async function main() {
  if (process.argv[2] === "--report") {
    const appRoot = fileURLToPath(new URL("../", import.meta.url));
    const { reportPath } = buildDiagnosticsReport(appRoot);
    console.log("Saved local diagnostic report (no data uploaded):", reportPath);
    return;
  }
  const local = process.argv[2] === "--local";
  const pc = process.argv[2] === "--desktop";
  if (!local && !pc && process.argv[2] !== "--tunnel") throw new Error("Missing mode");
  const [, credentials, localMod] = await Promise.all([
    checkExecutable(),
    local ? Promise.resolve({ id: testId, key: "offline-placeholder" }) : readCredentials(),
    pc ? import("./local.ts") : Promise.resolve(undefined),
    pc ? import("./desktop.ts") : Promise.resolve(undefined)
  ]);
  let verifiedInitial = true;
  const verifyBeforeLaunch = async () => {
    if (verifiedInitial) { verifiedInitial = false; return; }
    await checkExecutable();
  };
  const appRoot = fileURLToPath(new URL("../", import.meta.url));
  const runtime = join(appRoot, ".runtime");
  const session = mkdtempSync(join(runtime, local ? "local-" : "session-"));
  const runningNodeDir = dirname(process.execPath).toLowerCase();
  let housekeepingActive = false;

  async function safeContained(parentReal: string, candidate: string) {
    try {
      const st = await lstat(candidate);
      if (st.isSymbolicLink()) return undefined;
      const real = await realpath(candidate);
      const prefix = parentReal.replace(/[\\/]+$/, "").toLowerCase() + "\\";
      if (!real.toLowerCase().startsWith(prefix)) return undefined;
      return st;
    } catch { return undefined; }
  }
  async function directorySizeBounded(dir: string, rootReal: string, limitBytes = 200 * 1024 * 1024): Promise<number> {
    let total = 0;
    const queue = [dir];
    let visited = 0;
    while (queue.length && visited < 4000 && total < limitBytes) {
      const current = queue.pop()!;
      visited++;
      const items = await readdir(current, { withFileTypes: true }).catch(() => []);
      for (const item of items) {
        if (item.isSymbolicLink()) continue;
        const full = join(current, item.name);
        const st = await safeContained(rootReal, full);
        if (!st) continue;
        if (st.isFile()) total += st.size;
        else if (st.isDirectory()) queue.push(full);
      }
    }
    return total;
  }
  async function runningProcessPaths(): Promise<string[]> {
    try {
      const { stdout } = await execFileAsync(
        join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
        ["-NoProfile", "-NonInteractive", "-Command", "Get-Process | ForEach-Object { try { if($_.Path){$_.Path} } catch {} }"],
        { windowsHide: true, timeout: 8000, maxBuffer: 2 * 1024 * 1024 }
      );
      return stdout.split(/\r?\n/).map(s => s.trim().toLowerCase()).filter(Boolean);
    } catch { return []; }
  }
  // Keep runtime logs, abandoned staging/temp files, backup temp dirs, and unused runtime versions
  // bounded off the startup critical path without ever touching active sessions, credentials,
  // workspaces, other installations, or junctions/symlinks.
  async function pruneOldSessions() {
    if (housekeepingActive) return;
    housekeepingActive = true;
    try {
      const now = Date.now();
      const runtimeReal = await realpath(runtime).catch(() => undefined);
      const appReal = await realpath(appRoot).catch(() => undefined);
      if (!runtimeReal || !appReal) return;

      const entries = await readdir(runtime, { withFileTypes: true });
      const sessions: { full: string; mtime: number; bytes: number }[] = [];
      const unusedRuntimeCandidates: { full: string; mtime: number }[] = [];
      let protectedStage = "";
      try {
        const manifestPath = join(runtime, "update-staged.json");
        const mSt = await safeContained(runtimeReal, manifestPath);
        if (mSt && mSt.isFile()) {
          const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as { stageDir?: string; stagedUtc?: string };
          const stagedMs = manifest.stagedUtc ? Date.parse(manifest.stagedUtc) : NaN;
          if (manifest.stageDir && Number.isFinite(stagedMs) && now - stagedMs < UNUSED_RUNTIME_GRACE_MS) {
            const candidateStage = resolve(manifest.stageDir).toLowerCase();
            if (candidateStage.startsWith(runtimeReal.replace(/[\\/]+$/, "").toLowerCase() + "\\")) {
              protectedStage = candidateStage;
            }
          }
        }
      } catch {}

      for (const d of entries) {
        if (d.isSymbolicLink()) continue;
        const full = join(runtime, d.name);
        if (full === session) continue;
        const st = await safeContained(runtimeReal, full);
        if (!st) continue;

        if (d.isDirectory() && /^(?:session|local)-/.test(d.name)) {
          let mtime = st.mtimeMs;
          let bytes = 0;
          // On NTFS, appending to events.log may not update its parent directory's mtime.
          try {
            const logSt = await safeContained(runtimeReal, join(full, "events.log"));
            if (logSt && logSt.isFile()) {
              mtime = Math.max(mtime, logSt.mtimeMs);
              bytes += logSt.size;
            }
          } catch {}
          if (now - mtime < ACTIVE_GRACE_MS) continue;
          bytes = Math.max(bytes, await directorySizeBounded(full, runtimeReal, 32 * 1024 * 1024));
          sessions.push({ full, mtime, bytes });
          continue;
        }

        if (d.isDirectory() && /^(?:node-stage-|node-broken-|tunnel-install-|tunnel-broken-|search-install-|search-broken-|update-stage-|archive-stage-[0-9a-f-]{36}$|legacy-xls-|manager-test-)/.test(d.name)) {
          if (protectedStage && resolve(full).toLowerCase() === protectedStage) continue;
          if (now - st.mtimeMs > TEMP_GRACE_MS) {
            await rm(full, { recursive: true, force: true }).catch(() => {});
          }
          continue;
        }

        if (d.isFile() && /^(?:settings-.+\.tmp|\.manager-.+\.tmp|\.update-.+\.tmp|\.update-sha-.+\.tmp|\.peer-start-.+\.err|helper-build-.+\.exe)$/.test(d.name)) {
          if (now - st.mtimeMs > TEMP_GRACE_MS) {
            await unlink(full).catch(() => {});
          }
          continue;
        }

        if (d.isDirectory() && (
          (/^node-v\d+\.\d+\.\d+$/.test(d.name) && d.name.toLowerCase() !== REQUIRED_NODE_DIR.toLowerCase() && resolve(full).toLowerCase() !== runningNodeDir) ||
          (/^tunnel-\d+\.\d+\.\d+$/.test(d.name) && d.name.toLowerCase() !== REQUIRED_TUNNEL_DIR.toLowerCase()) ||
          (/^ripgrep-\d+\.\d+\.\d+$/.test(d.name) && d.name.toLowerCase() !== REQUIRED_RIPGREP_DIR.toLowerCase())
        )) {
          if (now - st.mtimeMs > UNUSED_RUNTIME_GRACE_MS) {
            unusedRuntimeCandidates.push({ full, mtime: st.mtimeMs });
          }
        }
      }

      // Remove only abandoned staging/old folders inside update-backup; always keep 'previous'.
      const backupRoot = join(runtime, "update-backup");
      const backupSt = await safeContained(runtimeReal, backupRoot);
      if (backupSt && backupSt.isDirectory()) {
        const backupEntries = await readdir(backupRoot, { withFileTypes: true }).catch(() => []);
        for (const item of backupEntries) {
          if (item.isSymbolicLink() || item.name.toLowerCase() === "previous") continue;
          if (!/^(?:staging-|old-)/.test(item.name)) continue;
          const full = join(backupRoot, item.name);
          const st = await safeContained(runtimeReal, full);
          if (st && st.isDirectory() && now - st.mtimeMs > UNUSED_RUNTIME_GRACE_MS) {
            await rm(full, { recursive: true, force: true }).catch(() => {});
          }
        }
      }

      const rootEntries = await readdir(appRoot, { withFileTypes: true }).catch(() => []);
      for (const item of rootEntries) {
        if (!item.isFile() || item.isSymbolicLink()) continue;
        if (!/^\.manager-[0-9a-f]{32}\.(?:exe|tmp)$/i.test(item.name)) continue;
        const full = join(appRoot, item.name);
        const st = await safeContained(appReal, full);
        if (st && st.isFile() && now - st.mtimeMs > TEMP_GRACE_MS) {
          await unlink(full).catch(() => {});
        }
      }

      sessions.sort((a, b) => b.mtime - a.mtime);
      let totalBytes = 0;
      for (let i = 0; i < sessions.length; i++) {
        const item = sessions[i]!;
        const overCount = i >= MAX_SESSION_LOGS;
        const overAge = overCount && item.mtime < now - SESSION_MAX_AGE_MS;
        const overDisk = totalBytes + item.bytes > MAX_SESSION_TOTAL_BYTES;
        if (overAge || overDisk) {
          await rm(item.full, { recursive: true, force: true }).catch(() => {});
        } else {
          totalBytes += item.bytes;
        }
      }

      // Remove unused runtime versions only when no running process uses an executable inside them.
      if (unusedRuntimeCandidates.length > 0) {
        const activePaths = await runningProcessPaths();
        if (activePaths.length > 0) {
          for (const candidate of unusedRuntimeCandidates) {
            const prefix = resolve(candidate.full).toLowerCase() + "\\";
            if (activePaths.some(p => p.startsWith(prefix))) continue;
            await rm(candidate.full, { recursive: true, force: true }).catch(() => {});
          }
        }
      }
    } finally {
      housekeepingActive = false;
    }
  }
  // A display-only preference lives outside policy settings so older versions
  // can still read settings.json after a rollback. Reload only this preference.
  const activityPreference=join(runtime,"activity-display.txt");
  function readDetailedActivity(){
    try {
      const info=lstatSync(activityPreference);
      if(info.isFile()&&!info.isSymbolicLink()&&info.size<=8)return readFileSync(activityPreference,"utf8")!=="compact";
    } catch {}
    return true;
  }
  let detailedActivity=pc&&readDetailedActivity();
  const refreshActivity=()=>{
    const next=readDetailedActivity();
    if(next===detailedActivity)return;
    detailedActivity=next;
    console.log(new Date().toISOString().slice(11,19)+" UTC  Activity display: "+(next?"detailed":"compact"));
  };
  const auditFile = join(session, "events.log");
  const fd = openSync(auditFile, "wx", 0o600);
  let count = 0;
  let logBytes = 0;
  let logFailed = false;
  function audit(event: string) {
    // Metadata only: fixed labels, generated counters/IDs and safe operation summaries. No raw arguments or outputs.
    // Keep recording after the earlier 4096-event ceiling, within a bounded session log.
    count++;
    const labels:Record<string,string>={
      "bridge.started":"Local bridge listening (loopback only).",
      "resources/read":"Client requested a component resource.",
      "access.denied":"Unauthenticated request rejected (expected during startup doctor).",
      "doctor.passed":"Tunnel preflight checks passed.",
      "tunnel.waiting":"Waiting for the secure tunnel to connect or reconnect.",
      "tunnel.ready":"Tunnel client reports ready.",
      "initialize":"MCP client initialized.",
      "tools/list":"MCP client requested the tool list.",
      "bridge.stopped":"Local bridge stopped.",
      "tunnel.exited":"Tunnel client exited unexpectedly.",
      "request.failed":"HTTP/MCP request failed before a tool response.",
      "mode.routine":"ROUTINE mode: non-dangerous authorized tools run automatically; dangerous, destructive, authenticated-session, and arbitrary shell operations require review in ChatGPT.",
      "mode.review":"REVIEW mode: actions require approval in ChatGPT (system metadata and safe teardown controls run without prompts).",
      "mode.trusted":"One-session TRUST mode; sensitive operations still require review.",
      "mode.unrestricted":"One-session UNRESTRICTED mode: all approval, path, shell, redaction, and browser/URL restrictions are disabled.",
      "mode.probe":"Connection test only."
    };
    const stageLabels:Record<string,string>={
      "requested":"Request received from MCP.",
      "approval.waiting":"Queued for ChatGPT review. No decision yet.",
      "approval.granted":"Approval received from ChatGPT.",
      "approval.not_required":"Allowed by the current approval policy.",
      "execution.started":"Running the requested operation.",
      "execution.completed":"Local operation finished.",
      "returned":"Response prepared for ChatGPT.",
      "failed":"Request ended unsuccessfully. Check stage, reason, and whether the operation may have run."
    };
    const stage=/^tool\.[a-z0-9_]+\.([a-z_.]+) \|/.exec(event)?.[1];
    const description=labels[event]??(stage?stageLabels[stage]:undefined);
    const line = new Date().toISOString()+" "+event+(description?" | "+description:"");
    // A full or unavailable diagnostic disk must not turn an already committed action into a failed tool call.
    if (!logFailed && count <= 50000 && logBytes < MAX_LOG_BYTES) {
      const entryText = line + "\n";
      const entryBytes = Buffer.byteLength(entryText);
      if (logBytes + entryBytes <= MAX_LOG_BYTES) {
        try { writeSync(fd, entryText); logBytes += entryBytes; }
        catch { logFailed = true; console.warn("Diagnostic file unavailable; continuing with console output."); }
      } else {
        logBytes = MAX_LOG_BYTES;
        console.warn("Diagnostic file reached its size limit. Console summaries will continue.");
      }
    }
    if (count === 50000) console.warn("Diagnostic file reached its event limit. Console summaries will continue.");
    const message=consoleMessage(event,description,detailedActivity);
    if(message) console.log(line.slice(11,19)+" UTC  "+message);
  }
  console.log("Session log", auditFile);
  const mode = !pc ? "probe" : process.env.PRIVATE_PC_GRANT === "unrestricted" ? "unrestricted" : process.env.PRIVATE_PC_UNATTENDED !== "1" && process.env.PRIVATE_PC_GRANT === "trusted" ? "trusted" : process.env.PRIVATE_PC_GRANT === "routine" ? "routine" : "review";
  const controller = new AbortController();
  const bridge = await startBridge(audit,mode,()=>controller.abort(),preview=>{
    if(detailedActivity)console.log(new Date().toISOString().slice(11,19)+" UTC  Command: "+preview);
  });
  audit("mode." + mode);
  if(pc){
    console.log("Activity display: "+(detailedActivity?"detailed":"compact")+" | Private Tunnel > Console activity");
    watchFile(activityPreference,{persistent:false,interval:1500},refreshActivity);
  }
  const initialHousekeeping = !local ? setTimeout(() => { void pruneOldSessions().catch(() => {}); }, 2000) : undefined;
  initialHousekeeping?.unref();
  const periodicHousekeeping = !local ? setInterval(() => { void pruneOldSessions().catch(() => {}); }, HOUSEKEEPING_INTERVAL_MS) : undefined;
  periodicHousekeeping?.unref();
  if (pc && localMod) console.log("Default workspace",bridge.directory,"| Authorized folders", localMod.authorizedFolders().map(v=>v.path).join(", "),"| Press Ctrl+C to disconnect.");
  let client: ReturnType<typeof runClient> | undefined;
  let config: ReturnType<typeof clientOptions> | undefined;
  const stop = () => controller.abort();
  const kill = () => {
    if (client && client.exitCode === null && client.signalCode === null) client.kill();
  };
  process.once("exit", kill);
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  process.on("SIGBREAK", stop);
  const minutes = pc && localMod ? localMod.policy.sessionMinutes : 30;
  const unattended=pc && process.env.PRIVATE_PC_UNATTENDED==="1";
  const limit = unattended ? undefined : setTimeout(stop, minutes * 60_000);
  try {
    config = clientOptions(bridge, credentials.id, credentials.key);
    credentials.key = "";
    if (local) config.args.push("--control-plane.base-url", "http://127.0.0.1:1");
    console.log("Checking local bridge and tunnel settings. The unauthenticated doctor probe is intentionally denied.");
    try { await doctor(config,controller.signal); }
    catch(e) {
      if(controller.signal.aborted) return;
      audit("doctor.failed | Local preflight failed; check tunnel client and configuration.");
      throw e;
    }
    audit("doctor.passed");
    if (local) {
      console.log("Local preflight only. No Platform connection attempted.");
      return;
    }
    if (controller.signal.aborted) return;
    // Keep the restricted key only in the in-memory launch config until this
    // authorized session ends, to permit bounded tunnel-client restarts.
    const ok=await supervise({
      verify:verifyBeforeLaunch,
      launch:attempt=>client=runClient(config!,join(session,"health-"+attempt+".url"),audit),
      probeReady:(attempt,signal)=>probeReady(join(session,"health-"+attempt+".url"),signal),
      signal:controller.signal,audit,persistent:unattended
    });
    if(!ok)process.exitCode=1;
  } finally {
    if(pc)unwatchFile(activityPreference,refreshActivity);
    if(limit)clearTimeout(limit);
    if(initialHousekeeping)clearTimeout(initialHousekeeping);
    if(periodicHousekeeping)clearInterval(periodicHousekeeping);
    if (config) delete config.env.CONTROL_PLANE_API_KEY;
    const closing = bridge.stop();
    if (client?.pid && client.exitCode === null && client.signalCode === null) {
      const exited = once(client, "exit", { signal: AbortSignal.timeout(5000) });
      kill();
      await exited.catch(() => {});
    }
    await closing;
    process.off("exit", kill);
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
    process.off("SIGBREAK", stop);
    try{closeSync(fd);}catch{console.warn("Could not close the diagnostic log.");}
  }
}

main().catch(() => {
  console.error("Private Desktop stopped before normal completion. Check the last diagnostic event, local settings, tunnel association and restricted runtime key. Keep secrets out of chat.");
  process.exitCode = 1;
});
