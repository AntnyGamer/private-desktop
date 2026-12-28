import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { localHeader, type startBridge } from "./bridge.ts";
import { sha256Hex, tunnelExePath } from "./runtime-config.ts";
import { runWithAbortableTimeout } from "./vendor/desktop-commander/timeout.ts";

type Bridge = Awaited<ReturnType<typeof startBridge>>;
const exe = tunnelExePath(fileURLToPath(new URL("../", import.meta.url)));
const digest = "c1a06b0ee0f6f5c50eef66069d97a1936188420717f20f9461e39d5f127932a4";
const idPattern = /^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$/;
export const testId = "tunnel_0123456789abcdef0123456789abcdef";

export async function checkExecutable() {
  if (sha256Hex(await readFile(exe)) !== digest) {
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

// Emit only fixed event names, HTTP status codes, and allowlisted diagnostic tokens from tunnel-client JSON logs.
// Never log raw messages, URLs, headers, tunnel IDs, keys, request IDs, or response bodies.
const allowedRpcMethods = new Set([
  "server/discover", "initialize", "tools/list", "tools/call",
  "resources/list", "resources/read", "ping", "notifications/initialized"
]);
const allowedFailureSources = new Set([
  "target_http", "target_transport", "tunnel_client", "control_plane"
]);
const allowedErrorKinds = new Set([
  "closed_pipe", "connection_aborted", "connection_closed", "connection_refused",
  "connection_reset", "dial", "dns", "eof", "host_unreachable", "http_status",
  "invalid_mcp_error", "invalid_protocol_response", "malformed_json",
  "network_unreachable", "non_protocol_response", "response_body_missing",
  "response_body_too_large", "response_body_unreadable", "timeout", "tls",
  "unexpected_eof", "unknown"
]);
const allowedControlPlaneCodes = [
  "invalid_channel_format", "invalid_json_payload", "invalid_tunnel_client_response",
  "invalid_tunnel_id_format", "pending_request_not_found", "request_body_too_large",
  "rate_limit_exceeded", "tunnel_runtime_key_scope_required", "tunnel_use_forbidden",
  "tunnel_active_organization_required", "tunnel_missing_principals", "tunnel_request_mismatch"
] as const;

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
    const rawLevel = typeof obj.level === "string" ? obj.level.toLowerCase() : "";
    if (!["warn", "warning", "error", "fatal", "dpanic", "panic"].includes(rawLevel)) return;
    const level = rawLevel === "warning" ? "warn" : rawLevel === "dpanic" || rawLevel === "panic" ? "fatal" : rawLevel;
    const msg = typeof obj.msg === "string" ? obj.msg.slice(0, 512) : typeof obj.message === "string" ? obj.message.slice(0, 512) : "";
    const errText = [obj.error, obj.err].filter(v => typeof v === "string").join(" ").slice(0, 512);
    const component = typeof obj.component === "string" ? obj.component.slice(0, 64) : "";
    const text = [msg, errText, component].filter(Boolean).join(" ").slice(0, 1024);

    let status: number | undefined;
    for (const candidate of [obj.upstream_status, obj.status_code, obj.statusCode, obj.http_status, obj.status]) {
      if (typeof candidate === "number" && Number.isInteger(candidate) && candidate >= 400 && candidate <= 599) {
        status = candidate;
        break;
      }
      if (typeof candidate === "string" && /^[45][0-9]{2}$/.test(candidate)) {
        status = Number(candidate);
        break;
      }
    }
    if (status === undefined) {
      const match = /\b(?:status(?:[_\s-]*code)?[\s:=]+|code[\s:=]+|HTTP\/?[0-9.]*\s+|returned\s+|failed with\s+)([45][0-9]{2})\b/i.exec(text);
      if (match) status = Number(match[1]);
    }

    const rawFailureSource = typeof obj.failure_source === "string" ? obj.failure_source.toLowerCase() : "";
    const failureSource = allowedFailureSources.has(rawFailureSource) ? rawFailureSource : undefined;
    const rawErrorKind = typeof obj.transport_error_kind === "string" ? obj.transport_error_kind.toLowerCase() : "";
    const errorKind = allowedErrorKinds.has(rawErrorKind) ? rawErrorKind : undefined;
    const rawMethod = typeof obj.rpc_method === "string" ? obj.rpc_method : "";
    const rpcMethod = rawMethod ? (allowedRpcMethods.has(rawMethod) ? rawMethod : "other") : undefined;

    const isLocalBridge = failureSource === "target_http" || failureSource === "target_transport" ||
      /\bdispatcher received MCP (?:upstream|session termination upstream) error\b/i.test(msg);
    const isControlPlane = !isLocalBridge && (
      /\bcontrolplane (?:responder|client):/i.test(errText) ||
      /\bfailed to (?:post|acknowledge|fetch|poll)\b/i.test(msg) ||
      /\bpoll (?:timed out|failed|error)\b/i.test(msg)
    );
    const errorCode = isControlPlane ? allowedControlPlaneCodes.find(code => errText.toLowerCase().includes(code)) : undefined;

    const area = /\bsession termination\b/i.test(text) ? "session_termination"
      : /\boauth discovery\b/i.test(text) ? "oauth_discovery"
      : /\bpoll\b/i.test(text) ? "poll"
      : /\bresponse\b/i.test(text) ? "response"
      : /\b(?:mcp|sse|initialize|tools\/list|server\/discover)\b/i.test(text) ? "mcp"
      : /\bhealth\b/i.test(text) ? "health"
      : /\b(?:connect|dial|timeout|disconnect|eof|reset)\b/i.test(text) ? "connect"
      : "other";

    if (status !== undefined) {
      if (isLocalBridge) {
        const parts = [
          "tunnel.local_bridge_status",
          "status=" + status,
          "level=" + level,
          "area=" + area,
          ...(rpcMethod ? ["method=" + rpcMethod] : []),
          ...(failureSource ? ["failure_source=" + failureSource] : []),
          ...(errorKind ? ["error_kind=" + errorKind] : [])
        ];
        emitSafe(["local", status, area, rpcMethod ?? "", errorKind ?? ""].join(":"), parts.join(" | "));
        return;
      }
      const category = status === 429 ? "rate_limited" : status === 401 || status === 403 ? "auth_failed" : status >= 500 ? "upstream_error" : "http_error";
      const parts = [
        "tunnel.upstream_status",
        "status=" + status,
        "category=" + category,
        "area=" + area,
        ...(level !== "warn" ? ["level=" + level] : []),
        ...(errorCode ? ["error_code=" + errorCode] : []),
        ...(rpcMethod ? ["method=" + rpcMethod] : [])
      ];
      emitSafe(["upstream", status, area, errorCode ?? "", rpcMethod ?? ""].join(":"), parts.join(" | "));
      return;
    }
    if (/\bpoll\b/i.test(text)) emitSafe("poll:" + level, "tunnel.poll_error | level=" + level);
    else if (/\b(?:mcp|sse|initialize|tools\/list|server\/discover)\b/i.test(text)) emitSafe("mcp:" + level, "tunnel.mcp_error | level=" + level);
    else if (/\b(?:connect|dial|timeout|disconnect|eof|reset)\b/i.test(text)) emitSafe("connect:" + level, "tunnel.connect_error | level=" + level);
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
    stream.on("end", () => {
      if (!dropping && buf.length > 0 && buf.length <= maxLineBytes) inspect(buf.trim());
      buf = "";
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

export type ReadinessResult = {
  ok: boolean;
  reason?: "health_file_error" | "invalid_health_url" | "timeout" | "network_error" | "http_503" | "http_5xx" | "http_4xx" | "http_other";
};

export async function probeReady(healthFile: string, stop?: AbortSignal): Promise<ReadinessResult> {
  return runWithAbortableTimeout(async deadline => {
    const signal = stop ? AbortSignal.any([stop, deadline]) : deadline;
    signal.throwIfAborted();
    let raw: string;
    try {
      raw = (await readFile(healthFile, { encoding: "utf8", signal })).trim();
    } catch (error) {
      if (stop?.aborted) throw error;
      return { ok: false, reason: "health_file_error" };
    }
    const port = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(raw)?.[1];
    if (!port || Number(port) > 65535) return { ok: false, reason: "invalid_health_url" };
    try {
      const r = await fetch(raw + "/readyz", { signal, redirect: "error" });
      await r.body?.cancel();
      if (r.ok) return { ok: true };
      const reason = r.status === 503 ? "http_503" : r.status >= 500 ? "http_5xx" : r.status >= 400 ? "http_4xx" : "http_other";
      return { ok: false, reason };
    } catch (error) {
      if (stop?.aborted) throw error;
      return { ok: false, reason: "network_error" };
    }
  }, 2000, "Local readiness");
}

export async function ready(healthFile: string, stop?: AbortSignal) {
  return (await probeReady(healthFile, stop)).ok;
}
