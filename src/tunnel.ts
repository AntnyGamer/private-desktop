import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { localHeader, type startBridge } from "./bridge.ts";
import { runWithAbortableTimeout } from "../vendor/desktop-commander/timeout.ts";

type Bridge = Awaited<ReturnType<typeof startBridge>>;
const exe = fileURLToPath(new URL("../.runtime/tunnel-0.0.23/tunnel-client.exe", import.meta.url));
const digest = "c1a06b0ee0f6f5c50eef66069d97a1936188420717f20f9461e39d5f127932a4";
const idPattern = /^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$/;
export const testId = "tunnel_0123456789abcdef0123456789abcdef";

export async function checkExecutable() {
  if (createHash("sha256").update(await readFile(exe)).digest("hex") !== digest) {
    throw new Error("Unexpected tunnel client");
  }
}

export function clientOptions(app: Bridge, id: string, key: string) {
  if (!idPattern.test(id) || !key || /\s/.test(key) || key.startsWith("sk-admin-")) {
    throw new Error("Invalid tunnel settings");
  }
  // Do not inherit alternate control planes, proxy settings, tracing, debug
  // flags or command bindings from an existing shell profile.
  const env: NodeJS.ProcessEnv = {
    SystemRoot: process.env.SystemRoot,
    WINDIR: process.env.WINDIR,
    TEMP: process.env.TEMP,
    TMP: process.env.TMP,
    USERPROFILE: process.env.USERPROFILE,
    LOCALAPPDATA: process.env.LOCALAPPDATA,
    CONTROL_PLANE_API_KEY: key,
    PRIVATE_PC_TOKEN: app.secret
  };
  const args = [
    "--control-plane.tunnel-id", id,
    "--control-plane.api-key", "env:CONTROL_PLANE_API_KEY",
    "--mcp.server-url", app.url.href,
    "--mcp.extra-headers", localHeader + ": env:PRIVATE_PC_TOKEN",
    "--mcp.oauth-discovery", "disabled",
    "--health.listen-addr", "127.0.0.1:0",
    "--log.format", "json", "--log.level", "warn"
  ];
  return { exe, env, args };
}

type Options = ReturnType<typeof clientOptions>;

export function doctor(config: Options, stop?: AbortSignal) {
  return runWithAbortableTimeout(deadline => new Promise<void>((resolve, reject) => {
    const signal = stop ? AbortSignal.any([stop, deadline]) : deadline;
    signal.throwIfAborted();
    const child = spawn(config.exe, ["doctor", ...config.args, "--explain"], {
      env: config.env, stdio: "ignore", windowsHide: true, signal
    });
    child.once("error", reject);
    child.once("exit", code => code === 0 ? resolve() : reject(new Error("Tunnel doctor failed")));
  }), 20_000, "Tunnel doctor");
}

// Emit only fixed event names and HTTP status codes from tunnel-client JSON logs.
// Never log raw messages, URLs, headers, tunnel IDs, keys, or response bodies.
export function createTunnelLogParser(emit: (event: string) => void) {
  const maxLineBytes = 8192;
  const lastByKey = new Map<string, number>();
  let windowStart = Date.now();
  let windowCount = 0;
  function emitSafe(key: string, event: string) {
    const now = Date.now();
    if (now - windowStart >= 60_000) { windowStart = now; windowCount = 0; }
    if (windowCount >= 30) return;
    const prev = lastByKey.get(key) ?? 0;
    if (now - prev < 15_000) return;
    lastByKey.set(key, now);
    if (lastByKey.size > 64) {
      const oldest = lastByKey.keys().next().value;
      if (oldest !== undefined) lastByKey.delete(oldest);
    }
    windowCount++;
    try { emit(event); } catch {}
  }
  function inspect(line: string) {
    if (!line || line[0] !== "{") return;
    let obj: Record<string, unknown>;
    try {
      const parsed = JSON.parse(line);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
      obj = parsed as Record<string, unknown>;
    } catch { return; }
    const level = typeof obj.level === "string" ? obj.level.toLowerCase() : "";
    if (!["warn", "warning", "error", "fatal", "dpanic", "panic"].includes(level)) return;
    const rawStatus = obj.status_code ?? obj.statusCode ?? obj.http_status ?? obj.status;
    let status = typeof rawStatus === "number" && Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus <= 599
      ? rawStatus
      : typeof rawStatus === "string" && /^[45][0-9]{2}$/.test(rawStatus) ? Number(rawStatus) : undefined;
    const text = [obj.msg, obj.message, obj.error, obj.err, obj.component].filter(v => typeof v === "string").join(" ").slice(0, 1024);
    if (status === undefined) {
      const match = /\b(?:status(?:[_\s-]*code)?[\s:=]+|code[\s:=]+|HTTP\/?[0-9.]*\s+|returned\s+|failed with\s+)([45][0-9]{2})\b/i.exec(text);
      if (match) status = Number(match[1]);
    }
    if (status !== undefined) {
      const category = status === 429 ? "rate_limited" : status === 401 || status === 403 ? "auth_failed" : status >= 500 ? "upstream_error" : "http_error";
      const area = /\bpoll\b/i.test(text) ? "poll" : /\bresponse\b/i.test(text) ? "response" : /\b(?:mcp|sse|initialize|tools\/list)\b/i.test(text) ? "mcp" : /\bhealth\b/i.test(text) ? "health" : /\b(?:connect|dial|timeout|disconnect|eof|reset)\b/i.test(text) ? "connect" : "other";
      emitSafe("status:" + status + ":" + area, "tunnel.upstream_status | status=" + status + " | category=" + category + " | area=" + area);
      return;
    }
    if (/\bpoll\b/i.test(text)) emitSafe("poll", "tunnel.poll_error | level=" + (level === "warning" ? "warn" : level));
    else if (/\b(?:mcp|sse|initialize|tools\/list)\b/i.test(text)) emitSafe("mcp", "tunnel.mcp_error | level=" + (level === "warning" ? "warn" : level));
    else if (/\b(?:connect|dial|timeout|disconnect|eof|reset)\b/i.test(text)) emitSafe("connect", "tunnel.connect_error | level=" + (level === "warning" ? "warn" : level));
  }
  return function attach(stream: NodeJS.ReadableStream | null) {
    if (!stream) return;
    let buf = "";
    let dropping = false;
    stream.setEncoding("utf8");
    stream.on("data", (chunk: string) => {
      let start = 0;
      while (start < chunk.length) {
        const nl = chunk.indexOf("\n", start);
        if (nl < 0) {
          if (!dropping) {
            if (buf.length + (chunk.length - start) > maxLineBytes) { buf = ""; dropping = true; }
            else buf += chunk.slice(start);
          }
          break;
        }
        const piece = chunk.slice(start, nl);
        start = nl + 1;
        if (dropping) { dropping = false; continue; }
        if (buf.length + piece.length <= maxLineBytes) inspect((buf + piece).trim());
        buf = "";
      }
    });
    stream.on("error", () => {});
  };
}

export function runClient(config: Options, healthFile: string, onDiagnostic?: (event: string) => void) {
  const child = spawn(config.exe, ["run", ...config.args, "--health.url-file", healthFile], {
    env: config.env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true
  });
  const attach = createTunnelLogParser(onDiagnostic ?? (() => {}));
  attach(child.stdout);
  attach(child.stderr);
  return child;
}

export async function ready(healthFile: string, stop?: AbortSignal) {
  return runWithAbortableTimeout(async deadline => {
    const signal = stop ? AbortSignal.any([stop, deadline]) : deadline;
    signal.throwIfAborted();
    const url = (await readFile(healthFile, {encoding: "utf8", signal})).trim();
    const port = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(url)?.[1];
    if (!port || Number(port) > 65535) return false;
    const r = await fetch(url + "/readyz", { signal, redirect: "error" });
    await r.body?.cancel();
    return r.ok;
  }, 2000, "Local readiness");
}
