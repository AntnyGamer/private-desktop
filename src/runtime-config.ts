import { createHash, timingSafeEqual } from "node:crypto";
import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";

export const REQUIRED_NODE_DIR = "node-v26.15.1";
export const REQUIRED_TUNNEL_DIR = "tunnel-0.0.23";
export const REQUIRED_RIPGREP_DIR = "ripgrep-16.0.0";
export const REQUIRED_HELPER_EXE = "PrivatePC-v2.exe";

export const helperExePath = (baseDir: string) => join(baseDir, ".runtime", REQUIRED_HELPER_EXE);
export const formatsPythonPath = (baseDir: string) => join(baseDir, ".runtime", "formats-env", "Scripts", "python.exe");
export const tunnelExePath = (baseDir: string) => join(baseDir, ".runtime", REQUIRED_TUNNEL_DIR, "tunnel-client.exe");
export const ripgrepDirPath = (baseDir: string) => join(baseDir, ".runtime", REQUIRED_RIPGREP_DIR, REQUIRED_RIPGREP_DIR + "-x86_64-pc-windows-msvc");
export const ripgrepExePath = (baseDir: string) => join(ripgrepDirPath(baseDir), "rg.exe");
export const sha256Hex = (data: Buffer | string) => createHash("sha256").update(data).digest("hex");
export const sha256Base64Url = (data: Buffer | string) => createHash("sha256").update(data).digest("base64url");
export function safeEqual(a: Buffer | string, b: Buffer | string): boolean {
  const ba = Buffer.isBuffer(a) ? a : Buffer.from(a);
  const bb = Buffer.isBuffer(b) ? b : Buffer.from(b);
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

function compareNodeDirNames(a: string, b: string): number {
  const pa = a.slice(6).split(".").map(Number);
  const pb = b.slice(6).split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    const diff = (pb[i] ?? 0) - (pa[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

export function resolveRuntimeNodeRelative(baseDir: string): string | null {
  const preferred = join(baseDir, ".runtime", REQUIRED_NODE_DIR, "node.exe");
  if (existsSync(preferred)) return ".runtime/" + REQUIRED_NODE_DIR + "/node.exe";
  const runtimeDir = join(baseDir, ".runtime");
  try {
    const candidates = readdirSync(runtimeDir, { withFileTypes: true })
      .filter(d => d.isDirectory() && /^node-v\d+\.\d+\.\d+$/.test(d.name))
      .map(d => d.name)
      .sort(compareNodeDirNames);
    for (const name of candidates) {
      if (existsSync(join(runtimeDir, name, "node.exe"))) {
        return ".runtime/" + name + "/node.exe";
      }
    }
  } catch {}
  return null;
}
