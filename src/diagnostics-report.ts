// Local-only redacted diagnostic ZIP bundle generator (no cloud upload).
import { closeSync, existsSync, fstatSync, lstatSync, openSync, readdirSync, readFileSync, readSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { arch, freemem, homedir, platform, release, totalmem, uptime } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import pkg from "../package.json" with { type: "json" };
import { REQUIRED_NODE_DIR, formatsPythonPath, helperExePath, resolveRuntimeNodeRelative, ripgrepExePath, tunnelExePath } from "./runtime-config.ts";
import { redactText } from "./redact.ts";

function readLogTail(filePath: string): string {
  const original = lstatSync(filePath);
  if (!original.isFile() || original.isSymbolicLink()) return "";
  const fd = openSync(filePath, "r");
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.dev !== original.dev || opened.ino !== original.ino) return "";
    const size = opened.size;
    const length = Math.min(size, 256 * 1024);
    const buffer = Buffer.allocUnsafe(length);
    let read = 0;
    while (read < length) {
      const count = readSync(fd, buffer, read, length - read, size - length + read);
      if (count === 0) break;
      read += count;
    }
    let text = buffer.toString("utf8", 0, read);
    if (size > length) {
      const newline = text.indexOf("\n");
      // Never emit a partial line: its secret label may be before the read window,
      // leaving a credential value that the redactor can no longer recognize.
      if (newline < 0 || newline === text.length - 1) return "[oversized log line omitted]";
      text = text.slice(newline + 1);
    }
    return text.split(/\r?\n/).slice(-300).join("\n");
  } finally {
    closeSync(fd);
  }
}

function sha256File(filePath: string): string | null {
  let fd: number | undefined;
  try {
    const st = lstatSync(filePath);
    if (!st.isFile() || st.isSymbolicLink() || st.size > 128 * 1024 * 1024) return null;
    fd = openSync(filePath, "r");
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.dev !== st.dev || opened.ino !== st.ino || opened.size > 128 * 1024 * 1024) return null;
    const hash = createHash("sha256");
    const buffer = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    while (offset < opened.size) {
      const count = readSync(fd, buffer, 0, Math.min(buffer.length, opened.size - offset), offset);
      if (count === 0) return null;
      hash.update(buffer.subarray(0, count));
      offset += count;
    }
    return hash.digest("hex");
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch {}
    }
  }
}

export function buildDiagnosticsReport(appRoot: string): { reportPath: string; summary: Record<string, unknown> } {
  const runtimeDir = join(appRoot, ".runtime");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const reportPath = join(homedir(), `private-desktop-report-${stamp}-${randomUUID()}.zip`);

  let settingsSummary: Record<string, unknown> = { available: false };
  try {
    const raw = JSON.parse(readFileSync(join(appRoot, "settings.json"), "utf8").replace(/^\uFEFF/, ""));
    settingsSummary = {
      available: true,
      writable: Boolean(raw.writable),
      shells: Array.isArray(raw.shells) ? raw.shells : [],
      ordinaryDrivesCount: Array.isArray(raw.ordinaryDrives) ? raw.ordinaryDrives.length : 0,
      additionalRootsCount: raw.additionalRoots && typeof raw.additionalRoots === "object" ? Object.keys(raw.additionalRoots).length : 0,
      workspaceCommandsCount: Array.isArray(raw.workspaceCommands) ? raw.workspaceCommands.length : 0,
      sessionMinutes: raw.sessionMinutes,
      processMinutes: raw.processMinutes,
      browserIdleMinutes: raw.browserIdleMinutes,
      browserMaxMinutes: raw.browserMaxMinutes,
      maxSessions: raw.maxSessions,
      outputKiB: raw.outputKiB,
      editMiB: raw.editMiB,
      reviewOutput: raw.reviewOutput,
      autoDeleteVerifiedFiles: raw.autoDeleteVerifiedFiles,
      autoPreviewAuthorizedFiles: raw.autoPreviewAuthorizedFiles,
      autoBrowserActions: raw.autoBrowserActions,
      autoGitHubWrites: raw.autoGitHubWrites,
    };
  } catch {}

  const logs: { name: string; content: string }[] = [];
  try {
    const sessions = readdirSync(runtimeDir, { withFileTypes: true })
      .filter(d => d.isDirectory() && /^(?:session|local)-/.test(d.name))
      .map(d => {
        const logFile = join(runtimeDir, d.name, "events.log");
        let mtime = 0;
        try {
          const st = lstatSync(logFile);
          if (st.isFile() && !st.isSymbolicLink()) mtime = st.mtimeMs;
        } catch {}
        return { name: d.name, logFile, mtime };
      })
      .filter(x => x.mtime > 0)
      .sort((a, b) => b.mtime - a.mtime)
      .slice(0, 5);
    for (const s of sessions) {
      try {
        logs.push({ name: `${s.name}.log`, content: redactText(readLogTail(s.logFile)) });
      } catch {}
    }
  } catch {}

  const tunnelExe = tunnelExePath(appRoot);
  const rgExe = ripgrepExePath(appRoot);
  const helperExe = helperExePath(appRoot);
  const pyExe = formatsPythonPath(appRoot);

  const summary: Record<string, unknown> = {
    generatedAt: new Date().toISOString(),
    version: pkg.version,
    nodeVersion: process.version,
    platform: platform(),
    arch: arch(),
    osRelease: release(),
    memoryBytes: totalmem(),
    freeMemoryBytes: freemem(),
    uptimeSeconds: Math.round(uptime()),
    runtimes: {
      expectedNodeDir: REQUIRED_NODE_DIR,
      resolvedNode: resolveRuntimeNodeRelative(appRoot),
      tunnelClientSha256: sha256File(tunnelExe),
      ripgrepSha256: sha256File(rgExe),
      helperSha256: sha256File(helperExe),
      pythonPresent: existsSync(pyExe),
      savedProfilePresent: existsSync(join(runtimeDir, "connection-profile.dpapi")),
      tunnelIdConfigured: existsSync(join(runtimeDir, "tunnel.id")),
    },
    settings: settingsSummary,
    includedLogs: logs.map(l => l.name),
  };

  const reportTxt = [
    `Private Desktop Diagnostic Report (local only; nothing uploaded)`,
    `Generated: ${summary.generatedAt}`,
    `Version: ${pkg.version} | Node: ${process.version} | OS: ${platform()} ${release()} (${arch()})`,
    `Settings: ${JSON.stringify(settingsSummary, null, 2)}`,
    `Runtimes: ${JSON.stringify(summary.runtimes, null, 2)}`,
    `Included session logs: ${logs.map(l => l.name).join(", ") || "(none)"}`,
  ].join("\n\n") + "\n";

  const pyScript = [
    "import json, sys, zipfile",
    "payload = json.load(sys.stdin)",
    "with zipfile.ZipFile(payload['out'], 'w', compression=zipfile.ZIP_DEFLATED) as z:",
    "    z.writestr('report.json', json.dumps(payload['summary'], indent=2))",
    "    z.writestr('report.txt', payload['txt'])",
    "    for item in payload['logs']:",
    "        z.writestr('logs/' + item['name'], item['content'])",
  ].join("\n");

  const pythonBin = existsSync(pyExe) ? pyExe : "python";
  const res = spawnSync(pythonBin, ["-I", "-c", pyScript], {
    input: JSON.stringify({ out: reportPath, summary, txt: reportTxt, logs }),
    encoding: "utf8",
    windowsHide: true,
    timeout: 15_000,
  });
  if (res.status !== 0 || !existsSync(reportPath)) {
    throw new Error("Could not generate diagnostic report archive.");
  }
  return { reportPath, summary };
}
