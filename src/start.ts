import { openSync, writeSync, closeSync, mkdtempSync, readdirSync, lstatSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { supervise } from "./supervisor.ts";
import {consoleMessage} from "./presentation.ts";
import { once } from "node:events";
import { startBridge } from "./bridge.ts";
import { checkExecutable, clientOptions, doctor, ready, runClient, testId } from "./tunnel.ts";

async function readCredentials() {
  // The Windows launcher supplies the non-secret ID and masked key through a pipe.
  if (process.stdin.isTTY) throw new Error("Use Start-Probe.cmd");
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
  const local = process.argv[2] === "--local";
  const pc = process.argv[2] === "--desktop";
  if (!local && !pc && process.argv[2] !== "--tunnel") throw new Error("Missing mode");
  await checkExecutable();
  const credentials = local ? { id: testId, key: "offline-placeholder" } : await readCredentials();
  const runtime = fileURLToPath(new URL("../.runtime/", import.meta.url));
  const session = mkdtempSync(join(runtime, local ? "local-" : "session-"));
  // Keep runtime logs bounded without touching the active session or reparse points.
  try {
    const cutoff = Date.now() - 7 * 24 * 60 * 60 * 1000;
    const old = readdirSync(runtime, { withFileTypes: true })
      .filter(d => d.isDirectory() && /^(?:session|local)-/.test(d.name))
      .map(d => {
        const full = join(runtime, d.name);
        if (full === session) return undefined;
        try {
          const st = lstatSync(full);
          if (st.isSymbolicLink()) return undefined;
          let mtime = st.mtimeMs;
          // On NTFS, appending to events.log may not update its parent directory's mtime.
          try {
            const logSt = lstatSync(join(full, "events.log"));
            if (!logSt.isSymbolicLink()) mtime = Math.max(mtime, logSt.mtimeMs);
          } catch {}
          return { full, mtime };
        } catch { return undefined; }
      })
      .filter((x): x is { full: string; mtime: number } => x !== undefined)
      .sort((a, b) => b.mtime - a.mtime);
    for (const item of old.slice(30)) {
      if (item.mtime < cutoff) {
        try { rmSync(item.full, { recursive: true, force: true }); } catch {}
      }
    }
  } catch {}
  const auditFile = join(session, "events.log");
  const fd = openSync(auditFile, "wx", 0o600);
  let count = 0;
  let logFailed=false;
  function audit(event: string) {
    // Metadata only: fixed event names and generated counters/IDs. No arguments or outputs.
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
      "mode.routine":"ROUTINE mode: ordinary authorized file and diagnostic tools approved; sensitive operations require review in ChatGPT.",
      "mode.review":"REVIEW mode: actions require approval in ChatGPT.",
      "mode.trusted":"One-session TRUST mode; sensitive operations still require review.",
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
    if(!logFailed && count<=50000){
      try{writeSync(fd,line+"\n");}catch{logFailed=true;console.warn("Diagnostic file unavailable; continuing with console output.");}
    }
    if(count===50000)console.warn("Diagnostic file reached its event limit. Console summaries will continue.");
    const message=consoleMessage(event,description);
    if(message) console.log(line.slice(11,19)+" UTC  "+message);
  }
  console.log("Session log", auditFile);
  const mode = !pc ? "probe" : process.env.PRIVATE_PC_UNATTENDED !== "1" && process.env.PRIVATE_PC_GRANT === "trusted" ? "trusted" : process.env.PRIVATE_PC_GRANT === "routine" ? "routine" : "review";
  const controller = new AbortController();
  const bridge = await startBridge(audit,mode,()=>controller.abort());
  audit("mode." + mode);
  if (pc) console.log("Default workspace",bridge.directory,"| Authorized folders", (await import("./local.ts")).authorizedFolders().map(v=>v.path).join(", "),"| Press Ctrl+C to disconnect.");
  let client: ReturnType<typeof runClient> | undefined;
  let config: ReturnType<typeof clientOptions> | undefined;
  const stop = () => controller.abort();
  const kill = () => {
    if (client && client.exitCode === null && client.signalCode === null) client.kill();
  };
  process.once("exit", kill);
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  const minutes = pc ? (await import("./local.ts")).policy.sessionMinutes : 30;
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
      verify:checkExecutable,
      launch:attempt=>client=runClient(config!,join(session,"health-"+attempt+".url"),audit),
      ready:(attempt,signal)=>ready(join(session,"health-"+attempt+".url"),signal),
      signal:controller.signal,audit
    });
    if(!ok)process.exitCode=1;
  } finally {
    if(limit)clearTimeout(limit);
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
    try{closeSync(fd);}catch{console.warn("Could not close the diagnostic log.");}
  }
}

main().catch(() => {
  console.error("Private Desktop stopped before normal completion. Check the last diagnostic event, local settings, tunnel association and restricted runtime key. Keep secrets out of chat.");
  process.exitCode = 1;
});
