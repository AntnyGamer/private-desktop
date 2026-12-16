import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { readFileSync, realpathSync, statSync } from "node:fs";
import { resolve, join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { once } from "node:events";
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
  readonly reason:"busy"|"expired"|"declined"|"unavailable"|"cancelled"|"payload_too_large";
  constructor(reason:ApprovalFailure["reason"],message:string){super(message);this.reason=reason;}
}
export function redact(value: string) {
  return value.replace(/-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)/gi,"[private key removed]")
    .replace(/\b(?:sk-|gh[pousr]_|github_pat_|AKIA)[A-Za-z0-9_-]{10,}/g,"[redacted]")
    .replace(/((?:authorization|api[_-]?key|token|password|secret|cookie|bearer)["']?\s*[:=\s]\s*).*/gi,"$1[redacted]");
}
const options = { windowsHide: true, env, cwd: resolve(base) };
// One dialog at a time. A queued request has its own cancellation and never
// inherits another request's answer or consumes its decision window.
let reviewing = false;
const pendingReviews = new Set<()=>void>();
async function takeReviewSlot(signal:AbortSignal) {
  signal.throwIfAborted();
  if(!reviewing){reviewing=true;return;}
  if(pendingReviews.size>=8)throw new ApprovalFailure("busy","Approval queue full. Wait for the current requests to finish.");
  await new Promise<void>((resolve,reject)=>{
    const cleanup=()=>{
      pendingReviews.delete(grant);
      signal.removeEventListener("abort",cancel);
      clearTimeout(timer);
    };
    const grant=()=>{cleanup();resolve();};
    const cancel=()=>{cleanup();reject(new ApprovalFailure("cancelled","Cancelled while waiting for local approval."));};
    const timer=setTimeout(()=>{
      cleanup();
      reject(new ApprovalFailure("busy","Another approval is still open. Check the pending window on the PC."));
    },10000);
    signal.addEventListener("abort",cancel,{once:true});
    pendingReviews.add(grant);
  });
}
function releaseReviewSlot(){
  const next=pendingReviews.values().next().value;
  if(next)next();else reviewing=false;
}
export async function approve(action: string, data: unknown, signal: AbortSignal, image?:string, onShown?:()=>void) {
  signal.throwIfAborted();
  const text = JSON.stringify(data, null, 2).replace(/[\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g,
    c => "\\u" + c.charCodeAt(0).toString(16).padStart(4,"0"));
  const payload=action+"\r\n\r\n"+(image?"PREVIEW:"+image+"\r\n":"")+text.replace(/\n/g,"\r\n");
  if(payload.length>250000)throw new ApprovalFailure("payload_too_large","Approval details exceed the local preview limit. Use a smaller operation or page.");
  await takeReviewSlot(signal);
  try {
    signal.throwIfAborted();
    const dialog = spawn(join(base,".runtime","PrivatePC-review.exe"), ["review"],
      { ...options, windowsHide:false, signal });
    const decision=waitForApprovalDialog(dialog,signal,onShown);
    dialog.stdin.end(payload);
    await decision;
  } finally { releaseReviewSlot(); }
}
// The startup watchdog and decision watchdog are independent. The helper
// itself enforces the 60-second decision limit; the outer watchdog only
// handles a helper that fails to start or finish.
export async function waitForApprovalDialog(dialog:ChildProcessWithoutNullStreams,signal:AbortSignal,onShown?:()=>void,startupMs=10000,decisionMs=65000){
  let shown=false,failed=false,watchdogExpired=false;
  let notice="";
  const expire=()=>{watchdogExpired=true;dialog.kill();};
  let timer=setTimeout(expire,startupMs);
  dialog.stdout.setEncoding("utf8");
  dialog.stdout.on("data",chunk=>{
    notice=(notice+chunk).slice(-256);
    if(!shown&&!watchdogExpired&&notice.includes("review.shown\n")){
      shown=true;
      clearTimeout(timer);
      timer=setTimeout(expire,decisionMs);
      try{onShown?.();}catch{/* Diagnostics must not affect consent. */}
    }
  });
  dialog.stderr.resume();
  dialog.stdin.on("error",()=>{});
  try{
    const code=await new Promise<number|null>(resolve=>{
      dialog.on("error",()=>{failed=true;});
      dialog.once("close",resolve);
    });
    if(signal.aborted)throw new ApprovalFailure("cancelled","Approval cancelled or request deadline reached.");
    if(watchdogExpired)throw new ApprovalFailure(shown?"expired":"unavailable",shown?"Local approval did not finish before its deadline.":"Local approval window did not start.");
    if(failed)throw new ApprovalFailure("unavailable","Could not launch or communicate with the local approval interface.");
    if(code===3&&shown)throw new ApprovalFailure("expired","Local approval window expired without approval.");
    if(code===1&&shown)throw new ApprovalFailure("declined","Local approval declined or closed.");
    if(code!==0||!shown)throw new ApprovalFailure("unavailable","Local approval interface did not complete. Check the interactive Windows session and restart Private Desktop.");
    signal.throwIfAborted();
  }finally{clearTimeout(timer);}
}
// Each traversal owns a helper. Avoid a new process per directory without
// passing raw filesystem paths to ripgrep or retaining a directory tree of locks.
export function directoryReader(signal:AbortSignal) {
  signal.throwIfAborted();
  const child=spawn(helper,["guard-stream"],options);
  const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  child.stderr.resume();
  child.stdin.on("error",()=>{});
  child.on("error",()=>{});
  return {
    async use<T>(dir:string, operation:()=>Promise<T>){
      signal.throwIfAborted();
      if(/[\r\n\0]/.test(dir)||!child.stdin.writable)reject("Directory helper stopped. Restart the search.");
      const cancel=()=>child.kill();
      const timer=setTimeout(cancel,5000);
      signal.addEventListener("abort",cancel,{once:true});
      try{
        child.stdin.write(dir+"\n");
        const reply=await lines.next();
        signal.throwIfAborted();
        if(reply.done)reject("Directory helper stopped. Check the installation and retry.");
        if(reply.value!=="ready")throw new DirectoryUnavailable();
      }finally{
        clearTimeout(timer);
        signal.removeEventListener("abort",cancel);
      }
      return operation();
    },
    close(){child.stdin.end();}
  };
}
export async function guard<T>(paths: string[], operation: () => Promise<T>) {
  const lock = spawn(helper, ["guard"], { ...options });
  lock.stdin.on("error", () => {});
  const ready = new Promise<void>((ok, fail) => {
    lock.once("error", fail);
    lock.once("exit", () => fail(new Refusal("Directory unavailable, linked, or could not be locked.")));
    let notice="";
    lock.stdout.on("data",chunk=>{
      notice+=chunk.toString();
      if(notice.includes("\n")){
        if(notice.trim()==="ready")ok();
        else fail(new Refusal("Directory guard returned an invalid response."));
      }
      if(notice.length>64){lock.kill();fail(new Refusal("Directory guard returned an oversized response."));}
    });
    lock.stderr.resume();
  });
  const timer = setTimeout(() => lock.kill(), 5000);
  try {
    lock.stdin.write([...new Set(paths)].join("\n") + "\n\n");
    await ready;
    clearTimeout(timer);
    return await operation();
  } finally {
    clearTimeout(timer);
    lock.stdin.end();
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
  ".babelrc",".babelrc.json",".browserslistrc",".clang-format",".clang-tidy",".commitlintrc.json",
  ".coveragerc",".cspell.json",".dockerfile",".dockerignore",".editorconfig",".eslintcache",
  ".eslintignore",".eslintrc",".eslintrc.json",".eslintrc.yaml",".eslintrc.yml",".flake8",
  ".gem-version",".git-blame-ignore-revs",".gitattributes",".gitignore",".gitkeep",".gitlab-ci.yml",
  ".gitmodules",".ignore",".java-version",".keep",".lintstagedrc",".lintstagedrc.json",
  ".mailmap",".markdownlint-cli2.jsonc",".markdownlint.json",".markdownlint.yaml",".markdownlint.yml",".markdownlintignore",
  ".mocharc.json",".node-version",".npm-packlist",".npmignore",".nvmrc",".nycrc",
  ".nycrc.json",".postcssrc",".postcssrc.json",".pre-commit-config.yaml",".prettierignore",".prettierrc",
  ".prettierrc.json",".prettierrc.toml",".prettierrc.yaml",".prettierrc.yml",".pylintrc",".python-version",
  ".rgignore",".ruby-version",".ruffignore",".rustfmt.toml",".stylelintignore",".stylelintrc",
  ".stylelintrc.json",".tool-versions",".yamllint",".yarnclean",".yarnignore"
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
