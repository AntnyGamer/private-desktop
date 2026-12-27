import { copyFileSync, existsSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, resolve, join } from "node:path";
import { z } from "zod";

export const policySchema = z.strictObject({
  root: z.string().min(1), ordinaryDrives:z.array(z.string().regex(/^[A-Z]$/)).max(26).default([]), additionalRoots:z.record(z.string().regex(/^[a-z][a-z0-9_-]{0,31}$/),z.string().min(1)).default({}), writable: z.boolean(),
  shells: z.array(z.enum(["powershell","cmd","ssh"])),
  blockedTerms: z.array(z.string().min(1)), sshHosts: z.array(z.string()),
  terminalPath: z.array(z.string().max(1024).regex(/^[A-Za-z]:\\[^;\r\n\0]*$/)).max(32).default([]),
  sessionMinutes: z.int().min(1).max(30000), maxSessions: z.int().min(1).max(64),
  outputKiB: z.int().min(16).max(65536), editMiB: z.int().min(1).max(64),
  // Owner-only overrides. Omitting processMinutes preserves the host's existing policy.
  processMinutes:z.int().min(1).max(30000).optional(),
  browserIdleMinutes:z.int().min(1).max(120).default(20),
  browserMaxMinutes:z.int().min(1).max(1440).default(240),
  // Exact workspace commands entered by the owner in the Windows app.
  // No pattern matching, shell-independent substitutions or remote setter.
  workspaceCommands:z.array(z.string().max(1024).regex(/^(?:cmd|powershell) \S.*$/)
    .refine(v=>v===v.trim()&&!/[\x00-\x1f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/.test(v))).max(32).default([]),
  autoDeleteVerifiedFiles:z.boolean().default(false),
  autoPreviewAuthorizedFiles:z.boolean().default(true),
  autoBrowserActions:z.boolean().default(false),
  autoGitHubWrites:z.boolean().default(false),
  reviewOutput: z.boolean()
});
// Match genuine credential files/stores and OS system roots while allowing ordinary
// source files such as password-reset.ts, secret-scan.test.ts, or credentials-guide.md.
const protectedName = /^(?:(?:credentials|secrets|passwords)\.(?:json|ya?ml|toml|ini|xml|txt|cfg|conf|env)|client_secret[^\\/]*\.json|id_(?:rsa|dsa|ed25519|ecdsa)(?:_sk)?(?:\.pub)?|oracle_a1(?:\.pub)?|authorized_keys|known_hosts|ntuser|netrc|appdata$|windows$|programdata$|system volume information$|recovery$|users$)|\.(?:pem|key|ppk|p12|pfx|kdbx|jks|ovpn|rdp|lnk|url|cer|crt|dpapi)$/i;

export const blocked = new RegExp("^(?:\\.)|" + protectedName.source, protectedName.flags);

/** Back up an unreadable/corrupt settings.json without widening security defaults. */
export function backupCorruptSettings(settingsPath: string): string | null {
  try {
    if (!existsSync(settingsPath)) return null;
    const backup = join(dirname(settingsPath), `${basename(settingsPath)}.corrupt.${Date.now()}.${process.pid}.bak`);
    copyFileSync(settingsPath, backup);
    return backup;
  } catch {
    return null;
  }
}

// Shared by the local server and the desktop settings interface. No writes or launches.
export function validateSettings(base:string, input:unknown) {
  const policy=policySchema.parse(input);
  const root = resolve(base, policy.root);
  const app = resolve(base).toLowerCase();
  if (!/^[a-z]:\\/i.test(root) || root.length < 4 || /[\r\n]/.test(root)
    || !statSync(root).isDirectory() || realpathSync.native(root).toLowerCase() !== root.toLowerCase()
    || (app + "\\").startsWith(root.toLowerCase() + "\\")
    || (root.toLowerCase().startsWith(app + "\\") && root.toLowerCase() !== join(app, "workspace"))) {
    throw new Error("Choose a dedicated local folder outside the installation or use Workspace.");
  }
  // Extra roots are configured locally in settings.json, never by a remote tool.
  const roots=new Map<string,string>([["workspace",root]]);
  for(const [alias,configured] of Object.entries(policy.additionalRoots)){
    if(alias==="workspace"||roots.size>=33)throw new Error("Invalid or excessive additional roots.");
    if(!/^[a-z]:\\/i.test(configured))throw new Error("Additional root must be an absolute local path.");
    const value=resolve(configured),lower=value.toLowerCase();
    // Explicit local authorization permits hidden project ancestors, not protected names.
    if(value.length<4||/[\r\n]/.test(value)||!statSync(value).isDirectory()||realpathSync.native(value).toLowerCase()!==lower||
       lower===app||app.startsWith(lower+"\\")||lower.startsWith(app+"\\")||
       lower===process.env.USERPROFILE?.toLowerCase()||process.env.USERPROFILE?.toLowerCase().startsWith(lower+"\\")||
       value.slice(3).split("\\").some(v=>protectedName.test(v.replace(/^\.+/,""))&&v.toLowerCase()!=="users")||
       Array.from(roots.values()).some(v=>{const a=v.toLowerCase();return a===lower||a.startsWith(lower+"\\")||lower.startsWith(a+"\\");}))
      throw new Error("Additional root must be a distinct dedicated local directory outside protected or installation paths.");
    roots.set(alias,value);
  }
  return {policy,root,roots};
}
