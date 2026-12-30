import { execFile, spawnSync } from "node:child_process";
import { existsSync, lstatSync, statSync } from "node:fs";
import { dirname, extname, isAbsolute, join, parse } from "node:path";

export const STANDARD_PATHEXT = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";

// Only non-secret Windows system, user identity, and dev-tool location variables
// are copied or refreshed into local terminal sessions. Never copy tokens,
// secrets, proxy overrides, NODE_OPTIONS, PYTHON* hooks, or ComSpec overrides.
const BASE_ENV_KEYS = [
  "SystemRoot", "WINDIR", "SystemDrive",
  "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
  "LOCALAPPDATA", "APPDATA", "TEMP", "TMP",
  "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData",
  "USERNAME", "USERDOMAIN", "USERDOMAIN_ROAMINGPROFILE", "COMPUTERNAME",
  "OS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "NUMBER_OF_PROCESSORS"
] as const;

const SAFE_REGISTRY_TOOL_VARS = new Set([
  "JAVA_HOME", "GOPATH", "GOROOT", "CARGO_HOME", "RUSTUP_HOME",
  "DOTNET_ROOT", "NVM_HOME", "NVM_SYMLINK", "VOLTA_HOME", "FNM_DIR",
  "SCOOP", "ChocolateyInstall", "NPM_CONFIG_PREFIX", "PNPM_HOME", "BUN_INSTALL"
]);

const REG_TOOL_VAR_LOOKUP = new Map(
  [...SAFE_REGISTRY_TOOL_VARS].map(k => [k.toLowerCase(), k])
);

const DEFAULT_CACHE_TTL_MS = 60_000;

export function repairPathExt(value?: string): string {
  const raw = value?.trim();
  if (!raw) return STANDARD_PATHEXT;
  const exts = raw.split(";").map(e => e.trim().toUpperCase()).filter(Boolean);
  if (!exts.includes(".EXE")) {
    return [...new Set([...STANDARD_PATHEXT.split(";"), ...exts])].join(";");
  }
  return [...new Set(exts)].join(";");
}

function normalizedDriveRoot(systemRoot: string, source: NodeJS.ProcessEnv): string {
  const fromEnv = readEnvCI(source, "SystemDrive")?.trim();
  if (fromEnv && /^[A-Za-z]:$/.test(fromEnv)) return fromEnv;
  const parsed = parse(systemRoot).root;
  if (/^[A-Za-z]:[\\/]?$/.test(parsed)) return parsed.slice(0, 2);
  return "C:";
}

function readEnvCI(source: NodeJS.ProcessEnv, key: string, lowerCache?: Map<string, string | undefined>): string | undefined {
  const direct = source[key];
  if (direct !== undefined) return direct;
  if (lowerCache) return lowerCache.get(key.toLowerCase());
  const lower = key.toLowerCase();
  for (const [k, v] of Object.entries(source)) {
    if (k.toLowerCase() === lower) return v;
  }
  return undefined;
}
function buildEnvLookup(source: NodeJS.ProcessEnv): Map<string, string | undefined> {
  const map = new Map<string, string | undefined>();
  for (const [k, v] of Object.entries(source)) map.set(k.toLowerCase(), v);
  return map;
}

export type BaseSystemEnv = Record<string, string | undefined> & {
  SystemRoot: string;
  WINDIR: string;
  SystemDrive: string;
  ProgramFiles: string;
  "ProgramFiles(x86)": string;
  ProgramW6432: string;
  ProgramData: string;
  ComSpec: string;
  PATHEXT: string;
};

export function getBaseSystemEnv(source: NodeJS.ProcessEnv = process.env): BaseSystemEnv {
  const lookup = buildEnvLookup(source);
  const systemRoot = readEnvCI(source, "SystemRoot", lookup) || readEnvCI(source, "WINDIR", lookup) || "C:\\Windows";
  const systemDrive = normalizedDriveRoot(systemRoot, source);
  const userProfile = readEnvCI(source, "USERPROFILE", lookup);
  const localAppData = readEnvCI(source, "LOCALAPPDATA", lookup) || (userProfile ? join(userProfile, "AppData", "Local") : undefined);
  const appData = readEnvCI(source, "APPDATA", lookup) || (userProfile ? join(userProfile, "AppData", "Roaming") : undefined);
  const programFiles = readEnvCI(source, "ProgramFiles", lookup) || readEnvCI(source, "ProgramW6432", lookup) || join(systemDrive + "\\", "Program Files");
  const programFilesX86 = readEnvCI(source, "ProgramFiles(x86)", lookup) || join(systemDrive + "\\", "Program Files (x86)");
  const programW6432 = readEnvCI(source, "ProgramW6432", lookup) || programFiles;
  const programData = readEnvCI(source, "ProgramData", lookup) || join(systemDrive + "\\", "ProgramData");
  const defaultHomeDrive = userProfile && /^[A-Za-z]:/.test(userProfile) ? userProfile.slice(0, 2) : systemDrive;
  const defaultHomePath = userProfile && /^[A-Za-z]:[\\/]/.test(userProfile) ? userProfile.slice(2) : undefined;
  const temp = readEnvCI(source, "TEMP", lookup) || (localAppData ? join(localAppData, "Temp") : undefined);
  const tmp = readEnvCI(source, "TMP", lookup) || temp;

  const out: Record<string, string | undefined> = {};
  for (const key of BASE_ENV_KEYS) {
    const val = readEnvCI(source, key, lookup);
    if (val) out[key] = val;
  }
  out.SystemRoot = systemRoot;
  out.WINDIR = readEnvCI(source, "WINDIR", lookup) || systemRoot;
  out.SystemDrive = systemDrive;
  out.ProgramFiles = programFiles;
  out["ProgramFiles(x86)"] = programFilesX86;
  out.ProgramW6432 = programW6432;
  out.ProgramData = programData;
  if (userProfile) out.USERPROFILE = userProfile;
  if (!out.HOMEDRIVE && userProfile) out.HOMEDRIVE = defaultHomeDrive;
  if (!out.HOMEPATH && defaultHomePath) out.HOMEPATH = defaultHomePath;
  if (localAppData) out.LOCALAPPDATA = localAppData;
  if (appData) out.APPDATA = appData;
  if (temp) out.TEMP = temp;
  if (tmp) out.TMP = tmp;
  out.ComSpec = resolveCmd(out);
  out.PATHEXT = repairPathExt(readEnvCI(source, "PATHEXT", lookup));
  return out as BaseSystemEnv;
}

// Windows App Execution Aliases (IO_REPARSE_TAG_APPEXECLINK under WindowsApps)
// return EACCES from fs.statSync() even though they are valid runnable aliases.
export function isExecutableCandidate(filePath: string): boolean {
  try {
    return statSync(filePath).isFile();
  } catch (e: unknown) {
    const code = (e as NodeJS.ErrnoException | null)?.code;
    if (code !== "EACCES" && code !== "EPERM") return false;
    try {
      const lst = lstatSync(filePath);
      if (lst.isDirectory()) return false;
      const lower = filePath.toLowerCase();
      return lst.isSymbolicLink() &&
        lower.includes("\\microsoft\\windowsapps\\") &&
        extname(lower) === ".exe";
    } catch {
      return false;
    }
  }
}

export function resolveExecutable(
  name: string,
  options: { path?: string; pathExt?: string; fallbacks?: readonly string[] } = {}
): string | null {
  const trimmed = name.trim();
  if (!trimmed) return null;
  if (isAbsolute(trimmed) || trimmed.includes("/") || trimmed.includes("\\")) {
    return isExecutableCandidate(trimmed) ? trimmed : null;
  }
  // Never search the current working directory for bare executable names.
  const hasExt = extname(trimmed) !== "";
  const extensions = hasExt ? [""] : repairPathExt(options.pathExt).split(";");
  const dirs = (options.path ?? "")
    .split(";")
    .map(d => d.trim().replace(/^"(.*)"$/, "$1"))
    .filter(d => d.length > 0 && /^[A-Za-z]:[\\/]/.test(d));
  for (const dir of dirs) {
    for (const ext of extensions) {
      const candidate = join(dir, trimmed + ext);
      if (isExecutableCandidate(candidate)) return candidate;
    }
  }
  for (const fallback of options.fallbacks ?? []) {
    if (fallback && isExecutableCandidate(fallback)) return fallback;
  }
  return null;
}

export function resolveCmd(source: NodeJS.ProcessEnv = process.env): string {
  const systemRoot = readEnvCI(source, "SystemRoot") || readEnvCI(source, "WINDIR") || "C:\\Windows";
  const systemCmd = join(systemRoot, "System32", "cmd.exe");
  const candidate = readEnvCI(source, "ComSpec")?.trim();
  if (candidate && /^[A-Za-z]:\\/.test(candidate) && candidate.toLowerCase().endsWith("\\cmd.exe") && isExecutableCandidate(candidate)) {
    return candidate;
  }
  return systemCmd;
}

let cachedCorePaths: { key: string; systemRoot: string; programFiles: string; pwsh: string; ssh: string } | undefined;

function getCorePaths(source: NodeJS.ProcessEnv = process.env) {
  const systemRoot = readEnvCI(source, "SystemRoot") || readEnvCI(source, "WINDIR") || "C:\\Windows";
  const systemDrive = normalizedDriveRoot(systemRoot, source);
  const programFiles = readEnvCI(source, "ProgramFiles") || readEnvCI(source, "ProgramW6432") || join(systemDrive + "\\", "Program Files");
  const programFilesX86 = readEnvCI(source, "ProgramFiles(x86)") || join(systemDrive + "\\", "Program Files (x86)");
  const searchPath = readEnvCI(source, "PATH") ?? readEnvCI(process.env, "PATH");
  const cacheKey = `${systemRoot}|${programFiles}|${programFilesX86}|${searchPath ?? ""}`.toLowerCase();
  if (cachedCorePaths && cachedCorePaths.key === cacheKey) {
    return cachedCorePaths;
  }
  const preferredPwsh = join(programFiles, "PowerShell", "7", "pwsh.exe");
  const pwsh = isExecutableCandidate(preferredPwsh)
    ? preferredPwsh
    : resolveExecutable("pwsh.exe", {
        path: searchPath,
        fallbacks: [join(programFilesX86, "PowerShell", "7", "pwsh.exe")]
      }) ?? preferredPwsh;
  const preferredSsh = join(systemRoot, "System32", "OpenSSH", "ssh.exe");
  const ssh = isExecutableCandidate(preferredSsh)
    ? preferredSsh
    : resolveExecutable("ssh.exe", {
        path: searchPath,
        fallbacks: [join(programFiles, "OpenSSH", "ssh.exe")]
      }) ?? preferredSsh;
  cachedCorePaths = { key: cacheKey, systemRoot, programFiles, pwsh, ssh };
  return cachedCorePaths;
}

export function resolvePowerShell(source: NodeJS.ProcessEnv = process.env): string {
  return getCorePaths(source).pwsh;
}

export function resolveOpenSsh(source: NodeJS.ProcessEnv = process.env): string {
  return getCorePaths(source).ssh;
}

export function buildRestrictedPath(source: NodeJS.ProcessEnv = process.env): string {
  const base = getBaseSystemEnv(source);
  const systemRoot = base.SystemRoot!;
  const programFiles = base.ProgramFiles!;
  const pwshDir = dirname(resolvePowerShell(base));
  const sshDir = dirname(resolveOpenSsh(base));
  return mergePathEntries([[
    join(systemRoot, "System32"),
    systemRoot,
    sshDir,
    pwshDir,
    join(programFiles, "Git", "cmd"),
    join(programFiles, "nodejs")
  ]], base);
}

export function expandWindowsEnv(value: string, vars: Record<string, string | undefined>): string {
  const lookup = new Map<string, string>();
  for (const [k, v] of Object.entries(vars)) {
    if (v !== undefined) lookup.set(k.toLowerCase(), v);
  }
  return value.replace(/%([^%\r\n]+)%/g, (match, name: string) => {
    const replacement = lookup.get(name.toLowerCase());
    return replacement !== undefined ? replacement : match;
  });
}

export function mergePathEntries(
  groups: readonly (readonly string[])[],
  vars: Record<string, string | undefined>
): string {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const group of groups) {
    for (const raw of group) {
      const cleaned = raw.trim().replace(/^"(.*)"$/, "$1");
      if (!cleaned) continue;
      const expanded = expandWindowsEnv(cleaned, vars).trim().replace(/^"(.*)"$/, "$1").replaceAll("/", "\\");
      if (!expanded || expanded.includes("%") || !/^[A-Za-z]:\\/.test(expanded)) continue;
      const key = expanded.replace(/\\+$/, "").toLowerCase();
      if (!key || seen.has(key)) continue;
      seen.add(key);
      result.push(expanded);
    }
  }
  return result.join(";");
}

type RegistryEnvSnapshot = {
  machinePath: string[];
  userPath: string[];
  machinePathExt?: string;
  userPathExt?: string;
  vars: Record<string, string>;
  fallbacks?: string[];
  fallbacksKey?: string;
  merged?: { key: string; path: string; pathExt: string };
  capturedAt: number;
};

let cachedRegistry: RegistryEnvSnapshot | undefined;
let refreshingRegistry = false;
let registryGeneration = 0;

function parseRegOutput(stdout: string): Map<string, string> {
  const values = new Map<string, string>();
  for (const line of stdout.split(/\r?\n/)) {
    const match = /^\s{4}(.+?)\s{4}REG_(?:EXPAND_)?SZ\s{4}(.*)$/.exec(line);
    if (!match) continue;
    values.set(match[1]!.toLowerCase(), match[2]!);
  }
  return values;
}

const REG_KEYS = [
  "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
  "HKCU\\Environment"
] as const;
const REG_QUERY_OPTIONS = {
  encoding: "utf8" as const,
  windowsHide: true,
  timeout: 3000,
  maxBuffer: 256 * 1024
};

function resolveRegExe(systemRoot: string): string | undefined {
  const regExe = join(systemRoot, "System32", "reg.exe");
  return isExecutableCandidate(regExe) ? regExe : undefined;
}

function queryRegKey(regExe: string, keyPath: string): Map<string, string> {
  try {
    const result = spawnSync(regExe, ["query", keyPath], REG_QUERY_OPTIONS);
    if (result.status !== 0 || !result.stdout) return new Map();
    return parseRegOutput(result.stdout);
  } catch {
    return new Map();
  }
}

function queryRegKeyAsync(regExe: string, keyPath: string): Promise<Map<string, string>> {
  return new Promise(resolve => {
    const child = execFile(regExe, ["query", keyPath], REG_QUERY_OPTIONS, (error, stdout) => {
      if (error || !stdout) resolve(new Map());
      else resolve(parseRegOutput(stdout));
    });
    child.unref();
    for (const s of [child.stdout, child.stderr]) (s as { unref?: () => void } | null)?.unref?.();
  });
}

function buildRegistrySnapshot(hklm: Map<string, string>, hkcu: Map<string, string>): RegistryEnvSnapshot {
  const split = (v?: string) => (v ? v.split(";") : []);
  const vars: Record<string, string> = {};
  for (const source of [hklm, hkcu]) {
    for (const [lower, val] of source) {
      const canonical = REG_TOOL_VAR_LOOKUP.get(lower);
      if (canonical && val.trim()) vars[canonical] = val.trim();
    }
  }
  return {
    machinePath: split(hklm.get("path")),
    userPath: split(hkcu.get("path")),
    machinePathExt: hklm.get("pathext"),
    userPathExt: hkcu.get("pathext"),
    vars,
    capturedAt: Date.now()
  };
}

export function readWindowsRegistryEnv(systemRoot: string): RegistryEnvSnapshot {
  const regExe = resolveRegExe(systemRoot);
  if (!regExe) {
    return { machinePath: [], userPath: [], vars: {}, capturedAt: Date.now() };
  }
  return buildRegistrySnapshot(queryRegKey(regExe, REG_KEYS[0]), queryRegKey(regExe, REG_KEYS[1]));
}

function refreshRegistryInBackground(systemRoot: string) {
  if (refreshingRegistry) return;
  const regExe = resolveRegExe(systemRoot);
  if (!regExe) return;
  refreshingRegistry = true;
  const gen = registryGeneration;
  void Promise.all([
    queryRegKeyAsync(regExe, REG_KEYS[0]),
    queryRegKeyAsync(regExe, REG_KEYS[1])
  ]).then(([hklm, hkcu]) => {
    if (gen !== registryGeneration) return;
    const next = buildRegistrySnapshot(hklm, hkcu);
    if (next.machinePath.length || next.userPath.length || !cachedRegistry) {
      cachedRegistry = next;
    } else {
      cachedRegistry.capturedAt = Date.now();
    }
  }).catch(() => {}).finally(() => {
    refreshingRegistry = false;
  });
}

function getRegistrySnapshot(systemRoot: string, refresh = false, ttlMs = DEFAULT_CACHE_TTL_MS): RegistryEnvSnapshot {
  if (refresh || !cachedRegistry) {
    registryGeneration++;
    cachedRegistry = readWindowsRegistryEnv(systemRoot);
    return cachedRegistry;
  }
  if (Date.now() - cachedRegistry.capturedAt >= ttlMs) {
    refreshRegistryInBackground(systemRoot);
  }
  return cachedRegistry;
}

function getExistingToolFallbacks(vars: Record<string, string | undefined>): string[] {
  const candidates: string[] = [];
  const add = (dir?: string) => {
    if (dir && /^[A-Za-z]:\\/.test(dir)) {
      try { if (existsSync(dir)) candidates.push(dir); } catch {}
    }
  };
  const systemRoot = vars.SystemRoot;
  const programFiles = vars.ProgramFiles;
  const programFilesX86 = vars["ProgramFiles(x86)"];
  const localAppData = vars.LOCALAPPDATA;
  const appData = vars.APPDATA;
  const userProfile = vars.USERPROFILE;

  if (systemRoot) {
    add(join(systemRoot, "System32"));
    add(systemRoot);
    add(join(systemRoot, "System32", "OpenSSH"));
  }
  if (programFiles) {
    add(join(programFiles, "PowerShell", "7"));
    add(join(programFiles, "Git", "cmd"));
    add(join(programFiles, "Git", "bin"));
    add(join(programFiles, "GitHub CLI"));
    add(join(programFiles, "nodejs"));
    add(join(programFiles, "dotnet"));
    add(join(programFiles, "Go", "bin"));
    add(join(programFiles, "ripgrep"));
  }
  if (programFilesX86) {
    add(join(programFilesX86, "GitHub CLI"));
    add(join(programFilesX86, "ripgrep"));
  }
  if (localAppData) {
    add(join(localAppData, "Microsoft", "WinGet", "Links"));
    add(join(localAppData, "Microsoft", "WindowsApps"));
    add(join(localAppData, "Python", "bin"));
    add(join(localAppData, "Programs", "Git", "cmd"));
    add(join(localAppData, "Programs", "Microsoft VS Code", "bin"));
    add(join(localAppData, "Programs", "go", "bin"));
  }
  if (appData) add(join(appData, "npm"));
  if (userProfile) {
    add(join(userProfile, ".cargo", "bin"));
    add(join(userProfile, ".dotnet", "tools"));
    add(join(userProfile, "scoop", "shims"));
    add(join(userProfile, "go", "bin"));
  }
  return candidates;
}

export function buildTerminalEnv(options: {
  extraPath?: readonly string[];
  bundledRipgrepDir?: string;
  refresh?: boolean;
  ttlMs?: number;
  source?: NodeJS.ProcessEnv;
} = {}): Record<string, string | undefined> {
  const source = options.source ?? process.env;
  const base = getBaseSystemEnv(source);
  const reg = getRegistrySnapshot(base.SystemRoot!, options.refresh, options.ttlMs);

  const env: Record<string, string | undefined> = { ...base };
  for (const [k, v] of Object.entries(reg.vars)) {
    const expanded = expandWindowsEnv(v, { ...base, ...reg.vars });
    if (expanded && !expanded.includes("%")) env[k] = expanded;
  }

  // Merge Machine Path -> User Path -> inherited process PATH extras ->
  // existing standard tool directories -> owner-configured terminalPath.
  const processPathRaw = readEnvCI(source, "PATH") ?? "";
  const pathExt = repairPathExt(reg.userPathExt || reg.machinePathExt || base.PATHEXT);
  env.PATHEXT = pathExt;

  const extraPath = options.extraPath ?? [];
  const mergeKey = [
    processPathRaw,
    pathExt,
    extraPath.join(";"),
    options.bundledRipgrepDir ?? "",
    base.SystemRoot ?? "",
    base.ProgramFiles ?? "",
    base["ProgramFiles(x86)"] ?? "",
    base.LOCALAPPDATA ?? "",
    base.APPDATA ?? "",
    base.USERPROFILE ?? ""
  ].join("\0");

  if (reg.merged?.key === mergeKey) {
    env.PATH = reg.merged.path;
    env.PATHEXT = reg.merged.pathExt;
    return env;
  }

  const fallbackKey = [
    base.SystemRoot ?? "",
    base.ProgramFiles ?? "",
    base["ProgramFiles(x86)"] ?? "",
    base.LOCALAPPDATA ?? "",
    base.APPDATA ?? "",
    base.USERPROFILE ?? ""
  ].join("\0");
  if (!reg.fallbacks || reg.fallbacksKey !== fallbackKey) {
    reg.fallbacks = getExistingToolFallbacks(env);
    reg.fallbacksKey = fallbackKey;
  }

  const processPath = processPathRaw.split(";");
  let mergedPath = mergePathEntries([
    reg.machinePath,
    reg.userPath,
    processPath,
    reg.fallbacks,
    extraPath
  ], env);

  // Append Private Desktop's bundled ripgrep directory only if no system/user rg
  // is already resolvable, so bundled search tooling works cleanly in terminals.
  if (
    options.bundledRipgrepDir &&
    !resolveExecutable("rg", { path: mergedPath, pathExt }) &&
    isExecutableCandidate(join(options.bundledRipgrepDir, "rg.exe"))
  ) {
    mergedPath = mergePathEntries([[mergedPath], [options.bundledRipgrepDir]], env);
  }

  reg.merged = { key: mergeKey, path: mergedPath, pathExt };
  env.PATH = mergedPath;
  return env;
}

// Applied to automatic diagnostics and locally opted-in GitHub writes: prevents CMD from
// resolving bare names out of cwd, disables Git repo fsmonitor/pager execution,
// and keeps gh/git non-interactive.
export function hardenedReadOnlyEnv(baseEnv: Record<string, string | undefined>): Record<string, string | undefined> {
  return {
    ...baseEnv,
    NoDefaultCurrentDirectoryInExePath: "1",
    GH_PROMPT_DISABLED: "1",
    GH_NO_UPDATE_NOTIFIER: "1",
    GIT_PAGER: "cat",
    GIT_TERMINAL_PROMPT: "0",
    GIT_NO_LAZY_FETCH: "1",
    GIT_CONFIG_COUNT: "2",
    GIT_CONFIG_KEY_0: "core.fsmonitor",
    GIT_CONFIG_VALUE_0: "false",
    GIT_CONFIG_KEY_1: "core.pager",
    GIT_CONFIG_VALUE_1: "cat"
  };
}
