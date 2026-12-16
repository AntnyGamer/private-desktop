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

export function runClient(config: Options, healthFile: string) {
  return spawn(config.exe, ["run", ...config.args, "--health.url-file", healthFile], {
    env: config.env, stdio: "ignore", windowsHide: true
  });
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
