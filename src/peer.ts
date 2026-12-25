import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { lstat, mkdir, open, readFile, stat, unlink } from "node:fs/promises";
import type { BigIntStats } from "node:fs";
import { join } from "node:path";
import { isDirectPeer, parsePeers, parseSshTarget, type Peer, type SshPeer } from "./peer-policy.ts";
import { classifyDirectError, exchangeDirectPeer } from "./peer-direct.ts";
import { base, env, helper, reject, redact, renameWithRetry } from "./local.ts";
import { resolveOpenSsh } from "./env.ts";
import { ImageResult } from "./extras.ts";
import { REQUIRED_NODE_DIR } from "./runtime-config.ts";

export const peersPath = join(base, "peers.json");
export const peerAuthDir = join(base, ".runtime", "peer-auth");
export const descriptor = join(base, ".runtime", "peer-endpoint.dpapi");
export const controlDescriptor = join(base, ".runtime", "peer-control.dpapi");
export const identityDescriptor = join(base, ".runtime", "peer-identity.dpapi");
export const controllersPath = join(base, ".runtime", "peer-controllers.json");
export const serverConfigPath = join(base, ".runtime", "peer-server.json");

const REMOTE_DETECT_SCRIPT = `
$ErrorActionPreference='SilentlyContinue'
function CheckInstall($p){
  if(-not $p -or -not ($p -match '^[A-Za-z]:\\\\') -or -not [IO.Directory]::Exists($p)){return $null}
  $p=$p.TrimEnd('\\')
  if(-not [IO.File]::Exists([IO.Path]::Combine($p,'src\\peer-proxy.ts'))){return $null}
  if(-not [IO.File]::Exists([IO.Path]::Combine($p,'package.json'))){return $null}
  $pkg=([IO.File]::ReadAllText([IO.Path]::Combine($p,'package.json'))|ConvertFrom-Json)
  if($pkg.name -ne 'private-desktop'){return $null}
  $node=[IO.Path]::Combine($p,'.runtime\\${REQUIRED_NODE_DIR}\\node.exe')
  if(-not [IO.File]::Exists($node)){
    $rt=[IO.Path]::Combine($p,'.runtime')
    if([IO.Directory]::Exists($rt)){
      $found=Get-ChildItem -LiteralPath $rt -Directory -Filter 'node-*'|ForEach-Object{[IO.Path]::Combine($_.FullName,'node.exe')}|Where-Object{[IO.File]::Exists($_)}|Select-Object -First 1
      if($found){$node=$found}else{return $null}
    }else{return $null}
  }
  return @{install=($p -replace '\\\\','/');node=($node -replace '\\\\','/');hostname=$env:COMPUTERNAME;version=[string]$pkg.version}
}
$found=$null
foreach($tn in @('Private PC - reviewed peer','Private PC - reviewed connection')){
  $t=Get-ScheduledTask -TaskName $tn -TaskPath '\\'
  if($t -and $t.Actions.Count -eq 1){
    $a=[string]$t.Actions[0].Arguments
    if($a -match '-File "(.+\\\\Start-(?:Private-PC-Peer|Probe)\\.ps1)"'){$found=CheckInstall ([IO.Path]::GetDirectoryName($Matches[1]));if($found){break}}
  }
}
if(-not $found){
  $ws=New-Object -ComObject WScript.Shell
  foreach($d in @([Environment]::GetFolderPath('DesktopDirectory'),[Environment]::GetFolderPath('Programs'))){
    $lnk=Join-Path $d 'Private Desktop.lnk'
    if([IO.File]::Exists($lnk)){
      $tp=[string]$ws.CreateShortcut($lnk).TargetPath
      if($tp){$found=CheckInstall ([IO.Path]::GetDirectoryName($tp));if($found){break}}
    }
  }
}
if(-not $found){
  $cands=@(
    (Join-Path $env:USERPROFILE 'PrivatePC'),
    (Join-Path $env:USERPROFILE 'PrivateDesktop'),
    (Join-Path $env:USERPROFILE 'private-desktop'),
    (Join-Path $env:USERPROFILE 'Documents\\PrivatePC'),
    (Join-Path $env:USERPROFILE 'Documents\\Private Desktop'),
    (Join-Path $env:USERPROFILE 'Documents\\private-desktop'),
    (Join-Path $env:USERPROFILE 'Desktop\\PrivatePC'),
    (Join-Path $env:USERPROFILE 'Desktop\\Private Desktop'),
    (Join-Path $env:LOCALAPPDATA 'PrivateDesktop'),
    (Join-Path $env:LOCALAPPDATA 'Programs\\PrivateDesktop'),
    'C:\\PrivatePC','C:\\PrivateDesktop','D:\\PrivatePC','D:\\PrivateDesktop'
  )
  foreach($c in $cands){$found=CheckInstall $c;if($found){break}}
}
if($found){[Console]::Out.Write(($found|ConvertTo-Json -Compress))}else{[Console]::Out.Write((@{notFound=$true;hostname=$env:COMPUTERNAME}|ConvertTo-Json -Compress))}
`;

const encodedDetectCommand = Buffer.from(REMOTE_DETECT_SCRIPT, "utf16le").toString("base64");

let peersCache: { stamp: string; list: Peer[] } | undefined;
const remoteInstallCache = new Map<string, { install: string; node: string; hostname?: string; at: number }>();
const REMOTE_CACHE_TTL_MS = 10 * 60 * 1000;

export async function peers(): Promise<Peer[]> {
  let info: BigIntStats;
  try { info = await stat(peersPath, { bigint: true }); }
  catch (e: any) { if (e.code === "ENOENT") { peersCache = undefined; return []; } throw e; }
  const stamp = [info.dev, info.ino, info.size, info.mtimeNs, info.ctimeNs].join(":");
  if (peersCache?.stamp === stamp) return peersCache.list;
  let raw: string;
  try { raw = await readFile(peersPath, "utf8"); }
  catch (e: any) { if (e.code === "ENOENT") { peersCache = undefined; return []; } throw e; }
  try {
    const list = parsePeers(JSON.parse(raw.replace(/^\uFEFF/, "")));
    peersCache = { stamp, list };
    return list;
  } catch {
    reject("Invalid device list. Check unique IDs and device entries on the Devices tab.");
  }
}

export async function atomicWriteText(targetPath: string, content: string): Promise<void> {
  const dir = join(targetPath, "..");
  const temp = join(dir, ".pd-" + randomUUID() + ".tmp");
  try {
    const handle = await open(temp, "wx");
    try {
      await handle.writeFile(content, "utf8");
      await handle.sync();
    } finally {
      await handle.close();
    }
    try {
      const st = await lstat(targetPath);
      if (st.isSymbolicLink()) throw new Error("Refusing to overwrite linked file.");
    } catch (e: any) {
      if (e?.code !== "ENOENT") throw e;
    }
    await renameWithRetry(temp, targetPath);
    return;
  } finally {
    await unlink(temp).catch(() => {});
  }
}

export async function savePeers(list: Peer[]): Promise<Peer[]> {
  const validated = parsePeers(list);
  await atomicWriteText(peersPath, JSON.stringify(validated) + "\n");
  peersCache = undefined;
  return validated;
}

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

export function protect(text: string, signal: AbortSignal) { return runPipe(helper, ["protect"], text, signal, 32768); }
export function unprotect(text: string, signal: AbortSignal) { return runPipe(helper, ["unprotect"], text, signal, 32768); }

function peerAuthPath(id: string): string {
  if (!/^[A-Za-z0-9_-]{1,40}$/.test(id) || id.toLowerCase() === "local") {
    throw new Error("Invalid device ID.");
  }
  return join(peerAuthDir, id + ".dpapi");
}

export async function savePeerToken(id: string, data: { controllerId: string; token: string; pairedAt: string }, signal: AbortSignal): Promise<void> {
  await mkdir(peerAuthDir, { recursive: true });
  const cipher = await protect(JSON.stringify(data), signal);
  await atomicWriteText(peerAuthPath(id), cipher);
}

export async function loadPeerToken(id: string, signal: AbortSignal): Promise<{ controllerId: string; token: string; pairedAt?: string }> {
  const path = peerAuthPath(id);
  let cipher: string;
  try {
    const st = await lstat(path);
    if (!st.isFile() || st.isSymbolicLink() || st.size > 32768) throw new Error("Invalid credential file.");
    cipher = await readFile(path, "utf8");
  } catch (e: any) {
    if (e?.code === "ENOENT") {
      throw new Error("Pairing credentials are missing for this device. Pair it again on the Devices tab.");
    }
    throw e;
  }
  const parsed = JSON.parse(await unprotect(cipher.trim(), signal));
  if (typeof parsed?.token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(parsed.token)) {
    throw new Error("Stored pairing credentials could not be read. Pair this device again on the Devices tab.");
  }
  return parsed;
}

export async function deletePeerToken(id: string): Promise<void> {
  try {
    await unlink(peerAuthPath(id));
  } catch (e: any) {
    if (e?.code !== "ENOENT") throw e;
  }
}

export function isUnknownHostKeyError(stderr: string): boolean {
  const lower = stderr.toLowerCase();
  if (lower.includes("remote host identification has changed") || lower.includes("offending")) return false;
  return lower.includes("host key verification failed") ||
    lower.includes("no ed25519 host key is known") ||
    lower.includes("no ecdsa host key is known") ||
    lower.includes("no rsa host key is known") ||
    lower.includes("authenticity of host");
}

export function classifySshError(
  host: string,
  port: number | undefined,
  err: unknown,
  timedOut: boolean
): string {
  if (timedOut) {
    return "Connection to " + host + (port ? ":" + port : "") + " timed out. Check that the PC is awake, on the same network or VPN, and OpenSSH Server (sshd) is running.";
  }
  if (!(err instanceof PipeError)) {
    return "Could not connect to " + host + ". Check the Devices tab settings and try again.";
  }
  if (err.message === "Response too large") return "Device response exceeded the size limit.";
  if (err.spawnCode === "ENOENT") {
    return "OpenSSH client (ssh.exe) was not found. Enable OpenSSH Client in Windows Optional Features, or use Direct Pairing instead.";
  }
  const stderr = redact(err.stderr ?? "").trim();
  const lower = stderr.toLowerCase();

  // Check structured JSON error returned by remote peer-proxy.ts on stdout.
  if (err.message.trim().startsWith("{")) {
    try {
      const parsed = JSON.parse(err.message);
      const code = typeof parsed?.code === "string" ? parsed.code : "";
      if (code === "peer_not_running") {
        return "Connected over SSH to " + host + ", but the Private Desktop peer isn't running there. Open Devices -> Start sharing (or run Start-Private-PC-Peer.cmd) on " + host + ".";
      }
      if (code === "peer_auth_failed") {
        return "Connected over SSH to " + host + ", but the local peer rejected authentication. Restart the peer launcher on " + host + ".";
      }
      if (code === "peer_timeout") {
        return "Connected over SSH to " + host + ", but the peer timed out responding.";
      }
      if (code === "response_too_large") return "Device response exceeded the size limit.";
    } catch {}
  }

  if (lower.includes("remote host identification has changed") || lower.includes("offending")) {
    return "SSH host key for " + host + " has changed! Verify the PC's identity before updating known_hosts.";
  }
  if (isUnknownHostKeyError(stderr)) {
    const cmd = "ssh " + (port ? "-p " + port + " " : "") + host + " exit";
    return "SSH host key for " + host + " is not trusted yet. Run `" + cmd + "` in PowerShell to verify and trust it (or re-test in the Devices tab), then retry.";
  }
  if (lower.includes("permission denied")) {
    return "SSH sign-in to " + host + " was denied. Verify the username and passwordless SSH key setup (BatchMode requires key auth).";
  }
  if (lower.includes("connection refused")) {
    const p = port ?? 22;
    return "Connection refused by " + host + " on port " + p + ". Make sure OpenSSH Server (sshd) is running and allowed through Windows Firewall on that PC.";
  }
  if (lower.includes("could not resolve hostname") || lower.includes("name or service not known") || lower.includes("no such host")) {
    return "Could not resolve hostname '" + host + "'. Check the spelling or use its IP address.";
  }
  if (lower.includes("network is unreachable") || lower.includes("no route to host") || lower.includes("connection timed out") || lower.includes("operation timed out")) {
    const p = port ?? 22;
    return "Could not reach " + host + " (port " + p + "). Check that both PCs are on the same network or VPN and port " + p + " is open.";
  }
  if (lower.includes("cannot find the path") || lower.includes("is not recognized") || lower.includes("cannot find module") || lower.includes("err_module_not_found") || lower.includes("the system cannot find")) {
    return "Private Desktop was not found at the configured folder on " + host + ". Leave the install folder blank to auto-detect it, or check the path.";
  }
  if (stderr) {
    const firstLine = stderr.split(/\r?\n/)[0]!.slice(0, 180);
    return "SSH error reaching " + host + ": " + firstLine;
  }
  return "Device unavailable (" + host + "). Check that OpenSSH Server and the Private Desktop peer are running on that PC.";
}

function buildSshArgs(hostSpec: string, remoteCmd: string, trustNewHostKey = false): { args: string[]; target: string; port?: number } {
  const parsed = parseSshTarget(hostSpec);
  const args = [
    "-T",
    "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=" + (trustNewHostKey ? "accept-new" : "yes"),
    "-o", "UpdateHostKeys=no",
    "-o", "ClearAllForwardings=yes",
    "-o", "ForwardAgent=no",
    "-o", "ConnectTimeout=8",
    "-o", "ServerAliveInterval=10",
    "-o", "ServerAliveCountMax=2",
    "-o", "PermitLocalCommand=no",
    "-o", "LogLevel=ERROR"
  ];
  if (parsed.port) args.push("-p", String(parsed.port));
  args.push(parsed.target, remoteCmd);
  return { args, target: parsed.target, port: parsed.port };
}

export async function detectRemoteInstall(
  hostSpec: string,
  signal: AbortSignal,
  options: { bypassCache?: boolean; trustNewHostKey?: boolean } = {}
): Promise<{ install: string; node: string; hostname?: string; version?: string }> {
  const parsed = parseSshTarget(hostSpec);
  const cacheKey = parsed.displayHost.toLowerCase();
  if (!options.bypassCache) {
    const hit = remoteInstallCache.get(cacheKey);
    if (hit && Date.now() - hit.at < REMOTE_CACHE_TTL_MS) {
      return { install: hit.install, node: hit.node, hostname: hit.hostname };
    }
  }
  const timeout = AbortSignal.timeout(15_000);
  const remoteCmd = "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand " + encodedDetectCommand;
  const ssh = buildSshArgs(hostSpec, remoteCmd, options.trustNewHostKey);
  const out = await runPipe(
    resolveOpenSsh(env),
    ssh.args,
    "",
    AbortSignal.any([signal, timeout]),
    65_536
  ).catch((err: unknown) => {
    signal.throwIfAborted();
    if (err instanceof PipeError && isUnknownHostKeyError(err.stderr)) {
      const e = new Error(classifySshError(parsed.displayHost, ssh.port, err, false)) as Error & { needsHostTrust?: boolean };
      e.needsHostTrust = true;
      throw e;
    }
    reject(classifySshError(parsed.displayHost, ssh.port, err, timeout.aborted));
  });

  let info: any;
  try {
    const lines = out.trim().split(/\r?\n/);
    info = JSON.parse(lines[lines.length - 1] ?? "");
  } catch {
    reject("Connected to " + parsed.displayHost + ", but could not inspect its Private Desktop folder.");
  }
  if (!info || info.notFound || typeof info.install !== "string" || typeof info.node !== "string") {
    reject("Connected over SSH to " + parsed.displayHost + ", but Private Desktop wasn't found in common locations. Enter its installation folder manually or run Setup on that PC.");
  }
  const safePath = /^[A-Za-z]:\/[A-Za-z0-9._ ()+@,\u00C0-\u024F/-]+$/;
  if (!safePath.test(info.install) || !safePath.test(info.node) || info.install.includes("..") || info.node.includes("..")) {
    reject("Detected remote Private Desktop path on " + parsed.displayHost + " contains unsupported characters. Enter the folder manually.");
  }
  const result = {
    install: info.install as string,
    node: info.node as string,
    hostname: typeof info.hostname === "string" && info.hostname.trim() ? info.hostname.trim() : undefined,
    version: typeof info.version === "string" ? info.version : undefined
  };
  remoteInstallCache.set(cacheKey, { install: result.install, node: result.node, hostname: result.hostname, at: Date.now() });
  return result;
}

export async function probeSshPeer(
  hostSpec: string,
  installOverride: string | undefined,
  signal: AbortSignal,
  trustNewHostKey = false
): Promise<{
  host: string;
  install: string;
  hostname?: string;
  version?: string;
  elapsedMs: number;
  peerRunning: boolean;
  warning?: string;
}> {
  const started = performance.now();
  const parsed = parseSshTarget(hostSpec);
  const cleanedInstall = installOverride?.trim().replaceAll("\\", "/").replace(/\/+$/, "") || "";
  let install = cleanedInstall;
  let nodePath = install ? install + "/.runtime/" + REQUIRED_NODE_DIR + "/node.exe" : "";
  let remoteHostName: string | undefined;
  let version: string | undefined;

  if (!install) {
    const detected = await detectRemoteInstall(hostSpec, signal, { bypassCache: true, trustNewHostKey });
    install = detected.install;
    nodePath = detected.node;
    remoteHostName = detected.hostname;
    version = detected.version;
  }

  const remoteCmd = '"' + nodePath + '" "' + install + '/src/peer-proxy.ts"';
  const ssh = buildSshArgs(hostSpec, remoteCmd, trustNewHostKey);
  const timeout = AbortSignal.timeout(12_000);
  try {
    const answer = await runPipe(
      resolveOpenSsh(env),
      ssh.args,
      JSON.stringify({ status: true }),
      AbortSignal.any([signal, timeout])
    );
    const result = JSON.parse(answer);
    if (!Array.isArray(result.tools)) {
      return { host: parsed.displayHost, install, hostname: remoteHostName, version, elapsedMs: Math.round(performance.now() - started), peerRunning: false, warning: "Invalid status response from peer." };
    }
    return {
      host: parsed.displayHost,
      install,
      hostname: remoteHostName,
      version: typeof result.version === "string" ? result.version : version,
      elapsedMs: Math.round(performance.now() - started),
      peerRunning: true
    };
  } catch (err: unknown) {
    signal.throwIfAborted();
    if (err instanceof PipeError && isUnknownHostKeyError(err.stderr)) {
      const e = new Error(classifySshError(parsed.displayHost, ssh.port, err, false)) as Error & { needsHostTrust?: boolean };
      e.needsHostTrust = true;
      throw e;
    }
    const reason = classifySshError(parsed.displayHost, ssh.port, err, timeout.aborted);
    if (err instanceof PipeError && err.message.trim().startsWith("{")) {
      try {
        const parsedErr = JSON.parse(err.message);
        if (parsedErr?.code === "peer_not_running") {
          return {
            host: parsed.displayHost,
            install,
            hostname: remoteHostName,
            version,
            elapsedMs: Math.round(performance.now() - started),
            peerRunning: false,
            warning: reason
          };
        }
      } catch {}
    }
    // If an explicit install path wasn't found, surface that clearly instead of swallowing it.
    throw new Error(reason);
  }
}

async function exchangeSsh(peer: SshPeer, request: object, signal: AbortSignal, status: boolean): Promise<string> {
  const parsed = parseSshTarget(peer.host);
  const cacheKey = parsed.displayHost.toLowerCase();
  let install = peer.install;
  let nodePath = install ? install + "/.runtime/" + REQUIRED_NODE_DIR + "/node.exe" : "";

  if (!install) {
    const detected = await detectRemoteInstall(peer.host, signal);
    install = detected.install;
    nodePath = detected.node;
  }

  const runExchange = async (resolvedNode: string, resolvedInstall: string) => {
    const timeout = AbortSignal.timeout(status ? 12_000 : 95_000);
    const remote = '"' + resolvedNode + '" "' + resolvedInstall + '/src/peer-proxy.ts"';
    const ssh = buildSshArgs(peer.host, remote, false);
    return runPipe(resolveOpenSsh(env), ssh.args, JSON.stringify(request), AbortSignal.any([signal, timeout])).catch((err: unknown) => {
      signal.throwIfAborted();
      if (!peer.install) remoteInstallCache.delete(cacheKey);
      const reason = classifySshError(parsed.displayHost, ssh.port, err, timeout.aborted);
      reject(status ? reason : reason + " The operation may have run. Check the target before retrying.");
    });
  };

  return runExchange(nodePath, install);
}

async function exchange(device: string, request: object, signal: AbortSignal, approved: Peer) {
  signal.throwIfAborted();
  const peer = (await peers()).find(x => x.id === device) ?? reject("Unknown device ID. Add it on the Devices tab.");
  if (JSON.stringify(peer) !== JSON.stringify(approved)) reject("The selected device changed. Check the device list before retrying.");
  const status = "status" in request;

  let answer: string;
  if (isDirectPeer(peer)) {
    let creds: { token: string };
    try {
      creds = await loadPeerToken(peer.id, signal);
    } catch (err: unknown) {
      reject(err instanceof Error ? err.message : "Pairing credentials unavailable. Pair this device again.");
    }
    try {
      answer = await exchangeDirectPeer(peer, creds.token, request, signal);
    } catch (err: unknown) {
      signal.throwIfAborted();
      const reason = classifyDirectError(peer.name, peer.endpoints, err);
      reject(status ? reason : reason + " The operation may have run. Check the target before retrying.");
    }
  } else {
    answer = await exchangeSsh(peer, request, signal, status);
  }

  let result: any;
  try { result = JSON.parse(answer); } catch { reject("Invalid peer response."); }
  if (result.error) {
    const code = typeof result.code === "string" ? result.code : "";
    if (code === "peer_not_running") {
      reject("The peer launcher isn't running on " + peer.name + ". Open Devices -> Start sharing (or run Start-Private-PC-Peer.cmd) on that PC.");
    }
    if (code === "peer_auth_failed") {
      reject(isDirectPeer(peer)
        ? "This PC is no longer paired with " + peer.name + ". Pair it again on the Devices tab."
        : "Connected to " + peer.name + ", but the peer rejected local authentication. Restart the peer launcher.");
    }
    if (code === "peer_timeout") {
      reject(peer.name + " timed out responding. Check the target before retrying.");
    }
    if (code === "response_too_large") {
      reject("Device response exceeded the size limit.");
    }
    reject("Peer declined or failed the call. Check target state before retrying.");
  }
  if (result.result?.isError) {
    let detail = "";
    try {
      const parsed = JSON.parse(result.result.content?.[0]?.text ?? "");
      if (typeof parsed?.code === "string" && /^[a-z0-9_]{1,40}$/i.test(parsed.code)) detail += " (" + parsed.code + ")";
      if (typeof parsed?.error === "string" && parsed.error.length <= 240) detail += ": " + redact(parsed.error);
    } catch {}
    reject("Peer declined or failed the call" + detail + ". Check target state before retrying.");
  }
  return status ? result : result.result;
}

// The peer's private proof stays inside the relay. Only the reviewed preview
// crosses into the local ChatGPT component. A decision resumes the peer ID.
export class PeerReview {
  preview: object;
  phase: "request" | "output";
  expiresAt: number;
  decide: (choice: "allow" | "deny", signal: AbortSignal) => Promise<unknown>;
  constructor(peer: Peer, review: any) {
    const { id, proof, exact, phase, expiresAt } = review;
    if (typeof exact !== "string" || !Number.isFinite(expiresAt) || !["request", "output"].includes(phase) ||
        typeof id !== "string" || typeof proof !== "string") reject("Invalid peer review.");
    this.preview = { device: peer.id, peerRequest: JSON.parse(exact) };
    this.phase = phase;
    this.expiresAt = expiresAt;
    this.decide = async (choice, signal) => {
      const answer = await exchange(peer.id, { tool: "terminal_review_decision", args: { id, proof, choice } }, signal, peer);
      if (choice === "deny") return;
      if (answer._meta?.review) return new PeerReview(peer, answer._meta.review);
      if (answer.structuredContent?.status !== "completed") reject("Peer did not complete this request. Check its status before retrying.");
      const result = await exchange(peer.id, { tool: "get_tool_result", args: { id } }, signal, peer);
      const receipt = JSON.parse(result.content[0].text);
      if (!receipt.resultAvailable || receipt.id !== id) reject("Peer result no longer available.");
      return peerOutput(peer.id, {
        ...result,
        _meta: { call_id: id, status: receipt.status, stage: receipt.stage, elapsed_ms: receipt.elapsedMs },
        content: [{ type: "text", text: JSON.stringify(receipt.result) }, ...result.content.slice(1)]
      });
    };
  }
}

const peerCapabilityCache = new Map<string, { fingerprint: string; tools: string[]; at: number }>();
const PEER_CAP_CACHE_TTL_MS = 5 * 60 * 1000;

export async function peerRequest(device: string, request: object, signal: AbortSignal, approved: Peer) {
  const peerFingerprint = JSON.stringify(approved);
  if ("status" in request) {
    const started = performance.now();
    const result = await exchange(device, request, signal, approved);
    if (!Array.isArray(result.tools) || !result.tools.every((v: unknown) => typeof v === "string")) reject("Invalid device status response.");
    peerCapabilityCache.set(device, { fingerprint: peerFingerprint, tools: result.tools, at: Date.now() });
    return {
      device,
      name: approved.name,
      transport: approved.transport ?? "ssh",
      online: true,
      tools: result.tools.filter((n: string) => n !== "terminal_review_decision" && n !== "review_status"),
      version: result.version,
      elapsedMs: Math.round(performance.now() - started)
    };
  }
  // Do not send an action to an older host that might open a Windows dialog.
  // Cache verified peer capabilities briefly to avoid doubling round-trips.
  const cached = peerCapabilityCache.get(device);
  if (!cached || cached.fingerprint !== peerFingerprint || Date.now() - cached.at > PEER_CAP_CACHE_TTL_MS) {
    const inventory = await exchange(device, { status: true }, signal, approved);
    if (!Array.isArray(inventory.tools) || !inventory.tools.includes("review_device_call"))
      reject("Update the peer to support ChatGPT review before sending actions.");
    peerCapabilityCache.set(device, { fingerprint: peerFingerprint, tools: inventory.tools, at: Date.now() });
  }
  let result: any;
  try {
    result = await exchange(device, request, signal, approved);
  } catch (err) {
    peerCapabilityCache.delete(device);
    throw err;
  }
  if (result.structuredContent?.status === "review_required") {
    const id = result.structuredContent.callId;
    const rendered = await exchange(device, { tool: "review_device_call", args: { id } }, signal, approved);
    if (!id || rendered._meta?.review?.id !== id) reject("Peer review is unavailable.");
    return new PeerReview(approved, rendered._meta.review);
  }
  return peerOutput(device, result);
}

function peerOutput(device: string, result: any) {
  const meta = result?._meta;
  const peerMeta = meta ? { call_id: meta.call_id, status: meta.status, stage: meta.stage, elapsed_ms: meta.elapsed_ms } : undefined;
  const content = result?.content;
  if (!Array.isArray(content)) reject("Invalid peer response.");
  const texts = content.filter((v: any) => v.type === "text" && typeof v.text === "string").map((v: any) => v.text);
  const images = content.filter((v: any) => v.type === "image");
  if (images.length === 1 && ["image/jpeg", "image/png"].includes(images[0].mimeType) && typeof images[0].data === "string" && images[0].data.length <= 120000)
    return new ImageResult({ device, output: texts, peerMeta }, images[0].data, images[0].mimeType);
  if (images.length) reject("Unsupported peer image result.");
  return { device, output: texts, peerMeta };
}
