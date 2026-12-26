import { spawn } from "node:child_process";
import { base, env } from "./local.ts";

export class PipeError extends Error {
  readonly exitCode: number | null;
  readonly stderr: string;
  readonly spawnCode?: string;
  constructor(message: string, exitCode: number | null, stderr: string, spawnCode?: string) {
    super(message);
    this.exitCode = exitCode;
    this.stderr = stderr;
    this.spawnCode = spawnCode;
  }
}

export function runPipe(
  program: string,
  args: string[],
  input: string,
  signal: AbortSignal,
  max = 1024 * 1024
): Promise<string> {
  return new Promise((resolve, fail) => {
    const child = spawn(program, args, { cwd: base, env, windowsHide: true, signal });
    let size = 0;
    let errSize = 0;
    const chunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let overflow = false;
    child.stdout.on("data", (b: Buffer) => {
      size += b.length;
      if (size > max) { overflow = true; child.kill(); fail(new PipeError("Response too large", null, "")); }
      else chunks.push(b);
    });
    child.stderr.on("data", (b: Buffer) => {
      if (errSize < 4096) {
        const take = b.subarray(0, 4096 - errSize);
        errChunks.push(take);
        errSize += take.length;
      }
    });
    child.stdin.on("error", () => {});
    child.on("error", (err: NodeJS.ErrnoException) => {
      fail(new PipeError(err.message || "Process unavailable", null, "", err.code));
    });
    child.on("close", code => {
      if (overflow) return;
      const out = Buffer.concat(chunks).toString("utf8");
      const stderr = Buffer.concat(errChunks).toString("utf8");
      if (code === 0) resolve(out);
      else fail(new PipeError(out.trim().startsWith("{") ? out : "Peer or local helper unavailable", code, stderr));
    });
    child.stdin.end(input);
  });
}
