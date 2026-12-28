import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { AsyncLocalStorage } from "node:async_hooks";
import { readFileSync } from "node:fs";
import { lstat, rename } from "node:fs/promises";
import { resolve, join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
import { backupCorruptSettings, blocked, validateSettings } from "./settings-policy.ts";
import { buildRestrictedPath, buildTerminalEnv, getBaseSystemEnv } from "./env.ts";
import { helperExePath, ripgrepDirPath } from "./runtime-config.ts";

const unrestrictedContext = new AsyncLocalStorage<boolean>();
export function isUnrestricted(): boolean {
  return unrestrictedContext.getStore() === true;
}
export function runWithUnrestricted<T>(enabled: boolean, fn: () => T): T {
  return enabled ? unrestrictedContext.run(true, fn) : fn();
}

export const base = fileURLToPath(new URL("../", import.meta.url));
export const helper = helperExePath(base);
export const bundledRipgrepDir = ripgrepDirPath(base);
const settingsFilePath = join(base, "settings.json");
let parsedSettings: unknown;
try {
  parsedSettings = JSON.parse(readFileSync(settingsFilePath, "utf8").replace(/^\uFEFF/, ""));
} catch (error) {
  const backup = backupCorruptSettings(settingsFilePath);
  const note = backup ? ` Corrupt settings backed up to ${backup}.` : "";
  throw new Error(`Could not parse settings.json.${note} ${error instanceof Error ? error.message : ""}`.trim());
}
const {policy,root,roots}=validateSettings(base,parsedSettings);
export {policy,root};
const app=resolve(base).toLowerCase();
const baseEnv = getBaseSystemEnv();
// Keep the bridge and internal helpers on a minimal, hardened environment.
export const env = {
  ...baseEnv,
  PATH: buildRestrictedPath(baseEnv)
};
// Local terminal sessions refresh Windows Machine/User PATH and PATHEXT from
// the registry (with a short cache TTL) so installed dev tools and WinGet
// aliases work without hardcoding paths or restarting after installs.
export function getTerminalEnv(refresh = false) {
  return buildTerminalEnv({
    extraPath: policy.terminalPath,
    bundledRipgrepDir,
    refresh
  });
}
export function reject(message: string): never { throw new Refusal(message); }
export class Refusal extends Error {}
export class DirectoryUnavailable extends Refusal {
  constructor(){super("Directory unavailable, linked, or could not be locked.");}
}
export class ApprovalFailure extends Refusal {
  readonly reason:"expired"|"declined"|"cancelled";
  constructor(reason:ApprovalFailure["reason"],message:string){super(message);this.reason=reason;}
}
const nonSecretCodeTokens = new Set([
  "string", "number", "boolean", "null", "undefined", "unknown", "any", "void", "never", "object",
  "true", "false", "this", "self", "none", "optional", "required", "readonly", "const", "let", "var",
  "await", "async", "new", "return", "typeof", "yield",
  "redacted", "[redacted]"
]);
const redactTrigger = /[:=]|sk-|gh[pousr]_|github_pat_|AKIA|ASIA|xox[baprs]-|AIza|Bearer\s|Basic\s|BEGIN /i;
export function redact(value: string) {
  if (isUnrestricted() || !redactTrigger.test(value)) return value;
  return value.replace(/-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)/gi,"[private key removed]")
    .replace(/\b(?:sk-|gh[pousr]_|github_pat_|AKIA|ASIA|xox[baprs]-|AIza)[A-Za-z0-9_-]{10,}/g,"[redacted]")
    .replace(/(\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}/gi,"$1[redacted]")
    .replace(/(\b(?:set-)?cookie["']?\s*:\s*)[^\r\n]+/gi,"$1[redacted]")
    .replace(/((?:authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|token|password|passwd|secret)["']?\s*[:=]\s*)(?!(?:Bearer|Basic)\s+\[redacted\])(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s,;}"'()[\]{}]+))/gi,
      (full, prefix: string, dq: string | undefined, sq: string | undefined, bare: string | undefined, offset: number, source: string) => {
        const raw = dq ?? sq ?? bare ?? "";
        if (!raw) return full;
        // Preserve ordinary source-code type annotations, keywords, member lookups, and calls.
        if (bare !== undefined) {
          const lower = bare.toLowerCase();
          if (nonSecretCodeTokens.has(lower)) return full;
          if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(bare) && source[offset + full.length] === "(") return full;
          if (/^(?:[A-Za-z_$][A-Za-z0-9_$]*\.)+[A-Za-z_$][A-Za-z0-9_$]*$/.test(bare) && !/^[A-Za-z0-9_-]{20,}$/.test(bare)) return full;
          if (/^(?:process\.env|import\.meta|z\.|this\.|args\.|req\.|ctx\.|env\.|options\.|config\.|policy\.)/i.test(bare)) return full;
          if (lower === "password" || lower === "token" || lower === "secret") return full;
          if (bare.length < 6 && !/password|passwd/i.test(prefix)) return full;
          if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(bare) && bare.length < 16 && !/\d/.test(bare) && prefix.includes(":") && !/password|passwd/i.test(prefix)) return full;
        }
        if ((dq !== undefined || sq !== undefined) && raw.length < 6 && !/password|passwd/i.test(prefix)) return full;
        return prefix + "[redacted]";
      });
}
const windowsTransientRenameErrors = new Set(["EPERM", "EACCES", "EBUSY"]);
/** Rename with bounded backoff for transient Windows AV/indexer locks; never retries dirs or read-only files. */
export async function renameWithRetry(from: string, to: string, budgetMs = 4000): Promise<void> {
  const deadline = Date.now() + budgetMs;
  for (let attempt = 1; ; attempt++) {
    try {
      await rename(from, to);
      return;
    } catch (error: any) {
      const code = error?.code ?? "";
      if (process.platform !== "win32" || !windowsTransientRenameErrors.has(code) || Date.now() >= deadline) throw error;
      const blockedTarget = await lstat(to).then(st => st.isDirectory() || (st.mode & 0o200) === 0, () => false);
      if (blockedTarget) throw error;
      await new Promise(resolve => setTimeout(resolve, Math.min(15 * attempt, 100)));
    }
  }
}
const options = { windowsHide: true, env, cwd: resolve(base) };
type GuardWorker = {
  child: ChildProcessWithoutNullStreams;
  lines: AsyncIterator<string>;
  dead: boolean;
  timer?: ReturnType<typeof setTimeout>;
};
const idleGuards: GuardWorker[] = [];
const maxIdleGuards = 4;
const guardIdleMs = 120_000;
let guardPoolGen = 0;
export function setChildRef(child: ChildProcessWithoutNullStreams, active: boolean) {
  const fn = active ? "ref" : "unref";
  child[fn]();
  for (const stream of [child.stdin, child.stdout, child.stderr]) {
    (stream as { ref?: () => void; unref?: () => void })[fn]?.();
  }
}
function destroyGuard(worker: GuardWorker) {
  worker.dead = true;
  if (worker.timer) { clearTimeout(worker.timer); worker.timer = undefined; }
  try { worker.child.stdin.end(); } catch {}
  try { if (worker.child.exitCode === null && worker.child.signalCode === null) worker.child.kill(); } catch {}
}
function acquireGuard(): GuardWorker {
  while (idleGuards.length) {
    const worker = idleGuards.pop()!;
    if (worker.timer) { clearTimeout(worker.timer); worker.timer = undefined; }
    if (!worker.dead && worker.child.exitCode === null && worker.child.signalCode === null && worker.child.stdin.writable) {
      setChildRef(worker.child, true);
      return worker;
    }
    destroyGuard(worker);
  }
  const child = spawn(helper, ["guard-stream"], options);
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity })[Symbol.asyncIterator]();
  const worker: GuardWorker = { child, lines, dead: false };
  child.stderr.resume();
  child.stdin.on("error", () => { worker.dead = true; });
  child.on("error", () => { worker.dead = true; });
  child.once("exit", () => { worker.dead = true; });
  return worker;
}
async function sendGuard(worker: GuardWorker, line: string, signal?: AbortSignal, timeoutMs = 5000): Promise<string> {
  signal?.throwIfAborted();
  if (worker.dead || worker.child.exitCode !== null || worker.child.signalCode !== null || !worker.child.stdin.writable) {
    worker.dead = true;
    throw new Refusal("Directory helper stopped. Check the installation and retry.");
  }
  let timedOut = false;
  const cancel = () => destroyGuard(worker);
  const timer = setTimeout(() => { timedOut = true; cancel(); }, timeoutMs);
  signal?.addEventListener("abort", cancel, { once: true });
  try {
    try { worker.child.stdin.write(line + "\n"); }
    catch { destroyGuard(worker); throw new Refusal("Directory helper stopped. Check the installation and retry."); }
    const reply = await worker.lines.next();
    signal?.throwIfAborted();
    if (reply.done) {
      worker.dead = true;
      throw new Refusal(timedOut ? "Directory helper timed out. Check the path and retry." : "Directory helper stopped. Check the installation and retry.");
    }
    return reply.value;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", cancel);
  }
}
async function releaseGuard(worker: GuardWorker) {
  const gen = guardPoolGen;
  if (worker.dead || idleGuards.length >= maxIdleGuards || worker.child.exitCode !== null || worker.child.signalCode !== null || !worker.child.stdin.writable) {
    destroyGuard(worker);
    return;
  }
  try {
    const reply = await sendGuard(worker, "", undefined, 1500);
    if (reply !== "released" || worker.dead || guardPoolGen !== gen || idleGuards.length >= maxIdleGuards) {
      destroyGuard(worker);
      return;
    }
  } catch {
    destroyGuard(worker);
    return;
  }
  worker.timer = setTimeout(() => {
    const idx = idleGuards.indexOf(worker);
    if (idx >= 0) idleGuards.splice(idx, 1);
    destroyGuard(worker);
  }, guardIdleMs);
  worker.timer.unref();
  setChildRef(worker.child, false);
  idleGuards.push(worker);
}
export function closeGuardPool() {
  guardPoolGen++;
  for (const worker of idleGuards.splice(0)) destroyGuard(worker);
}
// Reuse pooled guard helpers across directory steps without retaining a tree of
// open handles or passing raw filesystem paths to ripgrep.
export function directoryReader(signal: AbortSignal) {
  signal.throwIfAborted();
  if (isUnrestricted()) {
    return {
      async use<T>(_dir: string, operation: () => Promise<T>) {
        signal.throwIfAborted();
        return operation();
      },
      close() {}
    };
  }
  let worker: GuardWorker | undefined;
  let closed = false;
  return {
    async use<T>(dir: string, operation: () => Promise<T>) {
      signal.throwIfAborted();
      if (closed || !dir || /[\r\n\0|]/.test(dir)) reject("Directory helper stopped. Restart the search.");
      if (!worker) worker = acquireGuard();
      const current = worker;
      const reply = await sendGuard(current, dir, signal).catch(error => {
        destroyGuard(current);
        if (worker === current) worker = undefined;
        throw error;
      });
      if (reply !== "ready") throw new DirectoryUnavailable();
      return operation();
    },
    close() {
      if (closed) return;
      closed = true;
      const current = worker;
      worker = undefined;
      if (!current) return;
      if (signal.aborted || current.dead) destroyGuard(current);
      else void releaseGuard(current);
    }
  };
}
export async function guard<T>(paths: string[], operation: () => Promise<T>, signal?: AbortSignal) {
  if (isUnrestricted()) {
    signal?.throwIfAborted();
    return operation();
  }
  const seen = new Set<string>();
  const unique: string[] = [];
  for (const p of paths) {
    if (!p || /[\r\n\0|]/.test(p)) throw new DirectoryUnavailable();
    const key = p.toLowerCase();
    if (!seen.has(key)) { seen.add(key); unique.push(p); }
  }
  if (!unique.length) throw new DirectoryUnavailable();
  signal?.throwIfAborted();
  const worker = acquireGuard();
  let locked = false;
  try {
    const reply = await sendGuard(worker, unique.join("|"), signal);
    if (reply !== "ready") throw new DirectoryUnavailable();
    locked = true;
    return await operation();
  } finally {
    if (!locked || worker.dead || signal?.aborted) destroyGuard(worker);
    else await releaseGuard(worker);
  }
}

const driveSet=new Set(policy.ordinaryDrives);
const rootEntries=Array.from(roots.entries(),([alias,basePath])=>[alias,basePath,basePath.toLowerCase()] as const);
const rootValuesLower=rootEntries.map(([,,lower])=>lower);
const profile=process.env.USERPROFILE?resolve(process.env.USERPROFILE).toLowerCase():"";
const systemDrive=resolve(process.env.SystemRoot??"C:\\Windows").slice(0,2).toLowerCase();
const systemNames=/^(?:pagefile\.sys|hiberfil\.sys|swapfile\.sys|bootmgr|bootnxt|dumpstack\.log(?:\.tmp)?|program files(?: \(x86\))?|programdata|windows|windows\.old|boot|efi|system volume information|\$recycle\.bin|\$windows\.~bt|perflogs|recovery|documents and settings)$/i;
export function authorizedFolders(){
  if(isUnrestricted())return [{alias:"unrestricted",path:"all local paths"}];
  return [...Array.from(roots.keys(),alias=>({alias,path:alias==="workspace"?".":"@"+alias})),
    ...Array.from(driveSet,drive=>({alias:"ordinary-"+drive.toLowerCase(),path:drive+":\\"}))];
}
// Ordinary project configuration files and repository metadata folders.
const ordinaryDotFiles=new Set([
  ".babelrc",".babelrc.cjs",".babelrc.js",".babelrc.json",".babelrc.mjs",".bazelrc",".bazelversion",".biome.json",".browserslistrc",".buckconfig",".cfignore",".clang-format",".clang-tidy",".clippy.toml",
  ".commitlintrc.cjs",".commitlintrc.json",".commitlintrc.mjs",".commitlintrc.yml",
  ".coveragerc",".cspell.json",".cursorignore",".dockerfile",".dockerignore",".editorconfig",".env.dist",".env.example",".env.sample",".env.template",".eslintcache",
  ".eslintignore",".eslintrc",".eslintrc.cjs",".eslintrc.js",".eslintrc.json",".eslintrc.mjs",".eslintrc.yaml",".eslintrc.yml",".flake8",".flowconfig",".gcloudignore",
  ".gem-version",".git-blame-ignore-revs",".gitattributes",".gitignore",".gitkeep",".gitlab-ci.yml",".gitmessage",
  ".gitmodules",".go-version",".golangci.yaml",".golangci.yml",".helmignore",".ignore",".java-version",".keep",".ktlint",".lintstagedrc",".lintstagedrc.cjs",".lintstagedrc.json",".lintstagedrc.mjs",".lintstagedrc.yml",".luacheckrc",
  ".mailmap",".markdownlint-cli2.jsonc",".markdownlint.json",".markdownlint.jsonc",".markdownlint.yaml",".markdownlint.yml",".markdownlintignore",
  ".mocharc.json",".mocharc.yaml",".mocharc.yml",".node-version",".npm-packlist",".npmignore",".nvmrc",".nycrc",
  ".nycrc.json",".oxlintrc.json",".postcssrc",".postcssrc.cjs",".postcssrc.js",".postcssrc.json",".postcssrc.mjs",
  ".pre-commit-config.yaml",".prettierignore",".prettierrc",".prettierrc.cjs",".prettierrc.js",
  ".prettierrc.json",".prettierrc.mjs",".prettierrc.toml",".prettierrc.yaml",".prettierrc.yml",".pylintrc",".python-version",
  ".rgignore",".rspec",".rubocop.yml",".rubocop_todo.yml",".ruby-version",".ruffignore",".rust-toolchain",".rust-toolchain.toml",".rustfmt.toml",".scalafix.conf",".scalafmt.conf",".shellcheckrc",".stylelintignore",".stylelintrc",
  ".stylelintrc.cjs",".stylelintrc.json",".stylelintrc.mjs",".stylelintrc.yaml",".stylelintrc.yml",".stylua.toml",".swcrc",".swiftlint.yml",".taplo.toml",".terraform-version",".tflint.hcl",".tool-versions",".vercelignore",".watchmanconfig",".yamllint",".yamllint.yaml",".yamllint.yml",".yarnclean",".yarnignore"
]);
const ordinaryProjectDirectories=new Set([
  ".astro",".azuredevops",".buildkite",".changeset",".circleci",".devcontainer",".forgejo",".gitea",".github",".gitlab",
  ".gradle",".husky",".idea",".mvn",".mypy_cache",".next",".nuxt",
  ".parcel-cache",".pytest_cache",".ruff_cache",".settings",".storybook",".svelte-kit",".turbo",
  ".vite",".vscode",".well-known",".woodpecker",".zed"
]);
export const ordinaryDotFile=(name:string)=>ordinaryDotFiles.has(name.toLowerCase());
export const ordinaryHiddenDirectory=(name:string)=>ordinaryProjectDirectories.has(name.toLowerCase());
function validComponent(part:string){
  return !!part && (!blocked.test(part)||ordinaryDotFiles.has(part.toLowerCase())||ordinaryHiddenDirectory(part)) && !/[<>:"|?*~\x00-\x1f]|[ .]$/.test(part) &&
    !/^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(\.|$)/i.test(part);
}
function ordinaryAbsolute(name:string,directory:boolean){
  const drive=name[0]!.toUpperCase();
  if(!driveSet.has(drive))reject("Drive not authorized in local settings.");
  const tail=directory?name.slice(3).replace(/[\\/]+$/,""):name.slice(3);
  if(!tail){if(directory)return drive+":\\";reject("Drive roots cannot be modified.");}
  const parts=tail.split(/[\\/]/);
  const full=resolve(drive+":\\",...parts);
  const lower=full.toLowerCase();
  // No access to this installation's code, runtime, settings or credentials.
  // The pre-existing dedicated workspace is the only exception.
  const inDefault=lower===root.toLowerCase()||lower.startsWith(root.toLowerCase()+"\\");
  if(!inDefault && (lower===app||lower.startsWith(app+"\\")))reject("Plugin installation is protected.");
  const profilePath=parts[0]?.toLowerCase()==="users";
  for(const [i,part] of parts.entries()){
    if(i===0 && profilePath && full.slice(0,2).toLowerCase()===systemDrive)continue;
    if(!validComponent(part)||systemNames.test(part)||(part.startsWith(".")&&!ordinaryHiddenDirectory(part)&&i<parts.length-1))reject("Invalid or protected path.");
  }
  if(profilePath){
    if(full.slice(0,2).toLowerCase()!==systemDrive)reject("Other profile locations are protected.");
    if(parts.length===1 && directory)return full;
    const shared=systemDrive+"\\users\\public";
    if(!(profile&&(lower===profile||lower.startsWith(profile+"\\")))&&!(lower===shared||lower.startsWith(shared+"\\")))reject("Other user profiles are protected.");
    if((lower===profile||lower===shared)&&!directory)reject("User profile root cannot be modified.");
  }
  if(!directory && (lower===app||app.startsWith(lower+"\\")||rootValuesLower.some(r=>r===lower||r.startsWith(lower+"\\"))))
    reject("Authorized roots and installation ancestors cannot be modified.");
  return full;
}
export function workspacePath(p:string){
  const lower=p.toLowerCase();
  for(const [alias,basePath,r] of rootEntries){
    if(lower===r||lower.startsWith(r+"\\")){
      const rest=p.slice(basePath.length+1);
      return alias==="workspace"?(rest.startsWith("@")?"@workspace/"+rest:rest||"."):"@"+alias+(rest?"/"+rest:"");
    }
  }
  if(isUnrestricted())return p;
  return ordinaryAbsolute(p,true);
}
export function file(name: string, directory = false) {
  if(name.length>8192)reject("Path exceeds 8192 characters. Use a shorter folder alias.");
  if(isUnrestricted()){
    if(!name||/[\x00-\x1f<>\"|?*]/.test(name))reject("Invalid path.");
    let target=name;
    const driveAlias=/^@ordinary-([a-z])(?:[\\/]|$)/i.exec(target);
    if(driveAlias)target=driveAlias[1]!.toUpperCase()+":\\"+target.slice(driveAlias[0].length);
    if(target==="~"||/^~[\\/]/.test(target)){
      if(!process.env.USERPROFILE)reject("Windows home folder unavailable.");
      target=process.env.USERPROFILE+(target.length>1?"\\"+target.slice(2):"");
    }
    const alias=/^@([a-z][a-z0-9_-]{0,31})(?:[\\/]|$)/.exec(target);
    if(alias){
      const basePath=roots.get(alias[1]!)??reject("Unknown authorized folder alias.");
      target=join(basePath,target.slice(alias[0].length)||".");
    }
    if(/^[a-z]:$/i.test(target))target+="\\";
    const resolved=/^[a-z]:[\\/]/i.test(target)?resolve(target.replaceAll("/","\\")):resolve(root,target.replaceAll("/","\\"));
    if(!directory&&/^[a-z]:\\$/i.test(resolved))reject("Expected a file path.");
    return resolved;
  }
  // Accept common Windows path spellings without accepting UNC/device paths,
  // drive-relative paths or parent traversal. Validate every remaining segment.
  if(/^[\\/]/.test(name))reject("Use an authorized drive, workspace or folder alias.");
  const driveAlias=/^@ordinary-([a-z])(?:[\\/]|$)/i.exec(name);
  if(driveAlias){
    const drive=driveAlias[1]!.toUpperCase();
    if(!driveSet.has(drive))reject("Drive not authorized in local settings.");
    name=drive+":\\"+name.slice(driveAlias[0].length);
  }
  const prefix=/^[a-z]:[\\/]/i.exec(name)?.[0];
  const body=prefix?name.slice(prefix.length):name;
  const pieces=body.split(/[\\/]+/);
  if(pieces.includes(".."))reject("Parent traversal is not supported.");
  const trailing=/[\\/]$/.test(name);
  name=(prefix?prefix.slice(0,2)+"\\":"")+pieces.filter(p=>p&&p!==".").join("\\");
  if(!name)name=".";
  if(trailing&&!directory&&!name.endsWith("\\"))reject("Expected a file path without a trailing separator.");
  if(name==="~"||/^~[\\/]/.test(name)){
    if(!process.env.USERPROFILE)reject("Windows home folder unavailable.");
    name=process.env.USERPROFILE+(name.length>1?"\\"+name.slice(2):"");
  }
  if(directory && !/^[a-z]:[\\/]$/i.test(name))name=name.replace(/[\\/]+$/,"");
  if(/^[a-z]:[\\/]/i.test(name)){
    // Explicitly configured roots also accept their absolute paths, even when
    // the containing drive is not authorized wholesale.
    const normalized=name.replaceAll("/","\\");
    const lower=normalized.toLowerCase();
    for(const [alias,basePath,r] of rootEntries){
      if(lower===r||lower.startsWith(r+"\\")){
        const rest=normalized.slice(basePath.length+1);
        return file("@"+alias+(rest?"/"+rest:""),directory);
      }
    }
    return ordinaryAbsolute(name,directory);
  }
  let selected=root;
  const alias=/^@([a-z][a-z0-9_-]{0,31})(?:[\\/]|$)/.exec(name);
  if(alias){selected=roots.get(alias[1]!)??reject("Unknown authorized folder alias.");name=name.slice(alias[0].length)||".";}
  if (directory && name === ".") return selected;
  const parts = name.split(/[\\/]/);
  for (const [i,part] of parts.entries()) if(!validComponent(part)||systemNames.test(part)||(part.startsWith(".")&&!ordinaryHiddenDirectory(part)&&i<parts.length-1))reject("Invalid or protected path.");
  const full = resolve(selected, ...parts);
  if (!full.startsWith(selected + "\\") || dirname(full) === full) reject("Outside workspace.");
  return full;
}
