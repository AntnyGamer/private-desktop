import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve, join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
import { blocked, validateSettings } from "./settings-policy.ts";

export const base = fileURLToPath(new URL("../", import.meta.url));
export const helper = join(base, ".runtime", "PrivatePC-v2.exe");
const {policy,root,roots}=validateSettings(base,JSON.parse(readFileSync(join(base,"settings.json"),"utf8")));
export {policy,root};
const app=resolve(base).toLowerCase();
export const env = { SystemRoot: process.env.SystemRoot, WINDIR: process.env.WINDIR,
  USERPROFILE: process.env.USERPROFILE, TEMP: process.env.TEMP, TMP: process.env.TMP,
  LOCALAPPDATA: process.env.LOCALAPPDATA, APPDATA: join(process.env.USERPROFILE!, "AppData", "Roaming"),
  ProgramFiles: "C:\\Program Files", ProgramData: "C:\\ProgramData",
  ComSpec: "C:\\Windows\\System32\\cmd.exe", PATHEXT: ".COM;.EXE;.BAT;.CMD",
  PATH: "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\OpenSSH;C:\\Program Files\\PowerShell\\7;C:\\Program Files\\Git\\cmd;C:\\Program Files\\nodejs"
};
// Extra executable directories are chosen locally; never inherit the host's
// complete environment or apply additional PATH entries to the bridge/helpers.
export const terminalEnv={...env,PATH:[env.PATH,...policy.terminalPath].join(";")};
export function reject(message: string): never { throw new Refusal(message); }
export class Refusal extends Error {}
export class DirectoryUnavailable extends Refusal {
  constructor(){super("Directory unavailable, linked, or could not be locked.");}
}
export class ApprovalFailure extends Refusal {
  readonly reason:"expired"|"declined"|"cancelled";
  constructor(reason:ApprovalFailure["reason"],message:string){super(message);this.reason=reason;}
}
export function redact(value: string) {
  return value.replace(/-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)/gi,"[private key removed]")
    .replace(/\b(?:sk-|gh[pousr]_|github_pat_|AKIA)[A-Za-z0-9_-]{10,}/g,"[redacted]")
    .replace(/(\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}/gi,"$1[redacted]")
    .replace(/(\b(?:set-)?cookie["']?\s*:\s*)[^\r\n]+/gi,"$1[redacted]")
    .replace(/((?:authorization|api[_-]?key|token|password|passwd|secret|cookie)["']?\s*[:=]\s*)(?!(?:Bearer|Basic)\s+\[redacted\])(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}"']+)/gi,"$1[redacted]");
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
const guardIdleMs = 60_000;
let guardPoolGen = 0;
function setGuardRef(worker: GuardWorker, active: boolean) {
  const fn = active ? "ref" : "unref";
  worker.child[fn]();
  for (const stream of [worker.child.stdin, worker.child.stdout, worker.child.stderr]) {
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
      setGuardRef(worker, true);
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
    worker.child.stdin.write(line + "\n");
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
  setGuardRef(worker, false);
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
const profile=process.env.USERPROFILE?resolve(process.env.USERPROFILE).toLowerCase():"";
const systemDrive=resolve(process.env.SystemRoot??"C:\\Windows").slice(0,2).toLowerCase();
const systemNames=/^(?:pagefile\.sys|hiberfil\.sys|swapfile\.sys|bootmgr|bootnxt|dumpstack\.log(?:\.tmp)?|program files(?: \(x86\))?|programdata|windows|windows\.old|boot|efi|system volume information|\$recycle\.bin|\$windows\.~bt|perflogs|recovery|documents and settings)$/i;
export function authorizedFolders(){
  return [...Array.from(roots.keys(),alias=>({alias,path:alias==="workspace"?".":"@"+alias})),
    ...Array.from(driveSet,drive=>({alias:"ordinary-"+drive.toLowerCase(),path:drive+":\\"}))];
}
// Ordinary project configuration files and repository metadata folders.
const ordinaryDotFiles=new Set([
  ".babelrc",".babelrc.cjs",".babelrc.js",".babelrc.json",".babelrc.mjs",".biome.json",".browserslistrc",".clang-format",".clang-tidy",
  ".commitlintrc.cjs",".commitlintrc.json",".commitlintrc.mjs",".commitlintrc.yml",
  ".coveragerc",".cspell.json",".dockerfile",".dockerignore",".editorconfig",".eslintcache",
  ".eslintignore",".eslintrc",".eslintrc.cjs",".eslintrc.js",".eslintrc.json",".eslintrc.mjs",".eslintrc.yaml",".eslintrc.yml",".flake8",
  ".gem-version",".git-blame-ignore-revs",".gitattributes",".gitignore",".gitkeep",".gitlab-ci.yml",
  ".gitmodules",".ignore",".java-version",".keep",".lintstagedrc",".lintstagedrc.cjs",".lintstagedrc.json",".lintstagedrc.mjs",".lintstagedrc.yml",
  ".mailmap",".markdownlint-cli2.jsonc",".markdownlint.json",".markdownlint.yaml",".markdownlint.yml",".markdownlintignore",
  ".mocharc.json",".node-version",".npm-packlist",".npmignore",".nvmrc",".nycrc",
  ".nycrc.json",".oxlintrc.json",".postcssrc",".postcssrc.cjs",".postcssrc.js",".postcssrc.json",".postcssrc.mjs",
  ".pre-commit-config.yaml",".prettierignore",".prettierrc",".prettierrc.cjs",".prettierrc.js",
  ".prettierrc.json",".prettierrc.mjs",".prettierrc.toml",".prettierrc.yaml",".prettierrc.yml",".pylintrc",".python-version",
  ".rgignore",".ruby-version",".ruffignore",".rustfmt.toml",".stylelintignore",".stylelintrc",
  ".stylelintrc.cjs",".stylelintrc.json",".stylelintrc.mjs",".swcrc",".tool-versions",".yamllint",".yarnclean",".yarnignore"
]);
const ordinaryProjectDirectories=new Set([
  ".azuredevops",".changeset",".circleci",".devcontainer",".github",".gitlab",
  ".husky",".idea",".mvn",".mypy_cache",".next",".nuxt",
  ".parcel-cache",".pytest_cache",".ruff_cache",".storybook",".svelte-kit",".turbo",
  ".vite",".vscode",".well-known"
]);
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
  if(!directory && (lower===app||app.startsWith(lower+"\\")||Array.from(roots.values()).some(v=>{const r=v.toLowerCase();return r===lower||r.startsWith(lower+"\\");})))
    reject("Authorized roots and installation ancestors cannot be modified.");
  return full;
}
export function workspacePath(p:string){
  const lower=p.toLowerCase();
  for(const [alias,basePath] of roots){
    const r=basePath.toLowerCase();
    if(lower===r||lower.startsWith(r+"\\")){
      const rest=p.slice(basePath.length+1);
      return alias==="workspace"?(rest.startsWith("@")?"@workspace/"+rest:rest||"."):"@"+alias+(rest?"/"+rest:"");
    }
  }
  return ordinaryAbsolute(p,true);
}
export function file(name: string, directory = false) {
  if(name.length>8192)reject("Path exceeds 8192 characters. Use a shorter folder alias.");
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
    for(const [alias,basePath] of roots){
      const r=basePath.toLowerCase();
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
