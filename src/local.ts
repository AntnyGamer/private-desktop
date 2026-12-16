import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { readFileSync, realpathSync, statSync } from "node:fs";
import { resolve, join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { once } from "node:events";
import { z } from "zod";

export const base = fileURLToPath(new URL("../", import.meta.url));
export const helper = join(base, ".runtime", "PrivatePC-v2.exe");
export const policy = z.strictObject({
  root: z.string().min(1), ordinaryDrives:z.array(z.string().regex(/^[A-Z]$/)).max(26).default([]), additionalRoots:z.record(z.string().regex(/^[a-z][a-z0-9_-]{0,31}$/),z.string().min(1)).default({}), writable: z.boolean(),
  shells: z.array(z.enum(["powershell","cmd","ssh"])),
  blockedTerms: z.array(z.string().min(1)), sshHosts: z.array(z.string()),
  terminalPath: z.array(z.string().max(1024).regex(/^[A-Za-z]:\\[^;\r\n\0]*$/)).max(32).default([]),
  sessionMinutes: z.int().min(1).max(30000), maxSessions: z.int().min(1).max(64),
  outputKiB: z.int().min(16).max(65536), editMiB: z.int().min(1).max(64),
  reviewOutput: z.boolean()
}).parse(JSON.parse(readFileSync(join(base, "settings.json"), "utf8")));
export const root = resolve(base, policy.root);
const app = resolve(base).toLowerCase();
if (!/^[a-z]:\\/i.test(root) || root.length < 4 || /[\r\n]/.test(root)
  || !statSync(root).isDirectory() || realpathSync.native(root).toLowerCase() !== root.toLowerCase()
  || (app + "\\").startsWith(root.toLowerCase() + "\\")
  || (root.toLowerCase().startsWith(app + "\\") && root.toLowerCase() !== join(app, "workspace"))) {
  throw new Error("Choose a dedicated local folder outside the installation or use Workspace.");
}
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
let busy = false;
export async function approve(action: string, data: unknown, signal: AbortSignal, image?:string, onShown?:()=>void) {
  if (busy) throw new ApprovalFailure("busy","Another local approval is pending. Wait for it to finish before retrying.");
  signal.throwIfAborted();
  const text = JSON.stringify(data, null, 2).replace(/[\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g,
    c => "\\u" + c.charCodeAt(0).toString(16).padStart(4,"0"));
  const payload=action+"\r\n\r\n"+(image?"PREVIEW:"+image+"\r\n":"")+text.replace(/\n/g,"\r\n");
  if(payload.length>250000)throw new ApprovalFailure("payload_too_large","Approval details exceed the local preview limit. Use a smaller operation or page.");
  busy = true;
  try {
    const dialog = spawn(join(base,".runtime","PrivatePC-review.exe"), ["review"],
      { ...options, windowsHide:false, signal });
    const decision=waitForApprovalDialog(dialog,signal,onShown);
    dialog.stdin.end(payload);
    await decision;
  } finally { busy = false; }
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

const blocked = /^(?:\.|.*(?:credentials?|passwords?|secrets?|private[_-]?key)|id_(?:rsa|dsa|ed25519|ecdsa)|oracle_a1|appdata$|windows$|programdata$|system volume information$|recovery$|users$|ntuser|authorized_keys|known_hosts)|\.(?:pem|key|ppk|p12|pfx|kdbx|jks|ovpn|rdp|lnk|url|cer|crt|dpapi)$/i;
// Extra roots are configured locally in settings.json, never by a remote tool.
const roots=new Map<string,string>([["workspace",root]]);
for(const [alias,configured] of Object.entries(policy.additionalRoots)){
  if(alias==="workspace"||roots.size>=9)throw new Error("Invalid or excessive additional roots.");
  if(!/^[a-z]:\\/i.test(configured))throw new Error("Additional root must be an absolute local path.");
  const value=resolve(configured),lower=value.toLowerCase();
  if(value.length<4||/[\r\n]/.test(value)||!statSync(value).isDirectory()||realpathSync.native(value).toLowerCase()!==lower||
     lower===app||app.startsWith(lower+"\\")||lower.startsWith(app+"\\")||
     lower===process.env.USERPROFILE?.toLowerCase()||process.env.USERPROFILE?.toLowerCase().startsWith(lower+"\\")||
     value.slice(3).split("\\").some(v=>blocked.test(v)&&v.toLowerCase()!=="users")||
     Array.from(roots.values()).some(v=>{const a=v.toLowerCase();return a===lower||a.startsWith(lower+"\\")||lower.startsWith(a+"\\");}))
    throw new Error("Additional root must be a distinct dedicated local directory outside protected or installation paths.");
  roots.set(alias,value);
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
const ordinaryDotFiles=new Set([".gitignore",".gitattributes",".gitkeep",".editorconfig",".npmignore",".prettierignore",".eslintignore",".dockerignore",".ruffignore",".markdownlintignore",".keep",".prettierrc",".prettierrc.json",".eslintrc",".eslintrc.json",".stylelintrc",".stylelintrc.json",".browserslistrc",".flake8",".pylintrc",".coveragerc",".yamllint",".prettierrc.yaml",".prettierrc.yml",".prettierrc.toml",".eslintrc.yaml",".eslintrc.yml",".markdownlint.json",".markdownlint.yaml",".markdownlint.yml",".nvmrc",".node-version",".python-version",".tool-versions",".git-blame-ignore-revs",".mailmap",".yarnignore"]);
// Recognized project metadata, not arbitrary hidden directories or credential stores.
const ordinaryProjectDirectories=new Set([".github",".vscode",".well-known",".devcontainer",".changeset",".storybook",".husky"]);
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
