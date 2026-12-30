// Local stdin-JSON / stdout-JSON bridge invoked by Manager.ps1 so device pairing,
// SSH auto-detection, status checks, and peer sharing share the exact TypeScript
// implementation without duplicating crypto or error classification in PowerShell.
import { lstat, readFile } from "node:fs/promises";
import { hostname } from "node:os";
import {
  controlDescriptor,
  deletePeerToken,
  peerRequest,
  peers,
  probeSshPeer,
  savePeers,
  savePeerToken,
  unprotect
} from "./peer.ts";
import {
  callLocalPeerControl,
  classifyDirectError,
  DirectPeerError,
  pairDirectPeer,
  type LocalControlDescriptor
} from "./peer-direct.ts";
import {
  generateDeviceId,
  isDirectPeer,
  suggestDeviceName,
  type DirectPeer,
  type Peer,
  type SshPeer
} from "./peer-policy.ts";

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buf.length;
    if (size > 524_288) throw new Error("Request too large.");
    chunks.push(buf);
  }
  return Buffer.concat(chunks, size).toString("utf8");
}

async function readControl(signal: AbortSignal): Promise<LocalControlDescriptor | undefined> {
  try {
    const st = await lstat(controlDescriptor);
    if (!st.isFile() || st.isSymbolicLink() || st.size > 32768) return undefined;
    const raw = await unprotect((await readFile(controlDescriptor, "utf8")).trim(), signal);
    const parsed = JSON.parse(raw);
    if (typeof parsed?.port === "number" && typeof parsed?.certPin === "string" && typeof parsed?.secret === "string") {
      return parsed as LocalControlDescriptor;
    }
    return undefined;
  } catch {
    return undefined;
  }
}

async function getSharingStatus(signal: AbortSignal) {
  const control = await readControl(signal);
  if (!control) return { running: false };
  try {
    return await callLocalPeerControl(control, "/control/status", {}, signal);
  } catch {
    return { running: false };
  }
}

async function main() {
  const req = JSON.parse(await readStdin());
  const op = String(req?.op ?? "");
  const signal = AbortSignal.timeout(45_000);

  if (op === "pair") {
    const rawCode = String(req?.code ?? "");
    const existing = await peers();
    let paired;
    try {
      paired = await pairDirectPeer(rawCode, hostname() || "Private Desktop", signal);
    } catch (err) {
      throw new Error(err instanceof DirectPeerError ? classifyDirectError("that PC", [], err) : "Could not pair with the other PC.");
    }
    const id = generateDeviceId(paired.name, existing.map(p => p.id));
    await savePeerToken(id, {
      controllerId: paired.controllerId,
      token: paired.token,
      pairedAt: new Date().toISOString()
    }, signal);
    const entry: DirectPeer = {
      id,
      name: paired.name,
      transport: "direct",
      endpoints: paired.endpoints,
      certPin: paired.certPin,
      controllerId: paired.controllerId
    };
    let updated: Peer[];
    try {
      updated = await savePeers([...existing, entry]);
    } catch (err) {
      await deletePeerToken(id).catch(() => {});
      throw err;
    }
    return { ok: true, device: entry, devices: JSON.stringify(updated), version: paired.version };
  }

  if (op === "add_ssh") {
    const host = String(req?.host ?? "").trim();
    const nameInput = String(req?.name ?? "").trim();
    const installInput = String(req?.install ?? "").trim();
    const trustHostKey = req?.trustHostKey === true;
    const saveOffline = req?.saveOffline === true;

    let probe: Awaited<ReturnType<typeof probeSshPeer>> | undefined;
    let probeErr: unknown;
    try {
      probe = await probeSshPeer(host, installInput || undefined, signal, trustHostKey);
    } catch (err) {
      if (!saveOffline) throw err;
      probeErr = err;
    }

    const suggestedName = nameInput || (probe?.hostname ? suggestDeviceName(probe.hostname) : suggestDeviceName(host));
    const resolvedHost = probe?.host ?? host;
    // Persist install only when explicitly supplied so auto-detected peers stay upgrade-safe.
    const explicitInstall = installInput ? installInput.replaceAll("\\", "/").replace(/\/+$/, "") : "";

    const existing = await peers();
    const id = generateDeviceId(suggestedName, existing.map(p => p.id));
    const entry: SshPeer = {
      id,
      name: suggestedName,
      host: resolvedHost,
      ...(explicitInstall ? { install: explicitInstall } : {})
    };
    const updated = await savePeers([...existing, entry]);
    return {
      ok: true,
      device: entry,
      devices: JSON.stringify(updated),
      peerRunning: probe?.peerRunning ?? false,
      version: probe?.version ?? "",
      elapsedMs: probe?.elapsedMs ?? 0,
      warning: probe?.warning ?? (probeErr instanceof Error ? probeErr.message : "")
    };
  }

  if (op === "check_devices") {
    const list = await peers();
    const wanted = Array.isArray(req?.ids) && req.ids.length > 0
      ? new Set((req.ids as unknown[]).map(x => String(x)))
      : undefined;
    const selected = wanted ? list.filter(p => wanted.has(p.id)) : list;
    const results = await Promise.all(selected.map(async peer => {
      const started = performance.now();
      try {
        const res = await peerRequest(peer.id, { status: true }, signal, peer) as { version?: string; elapsedMs?: number };
        return {
          id: peer.id,
          name: peer.name,
          transport: isDirectPeer(peer) ? "direct" : "ssh",
          online: true,
          version: res.version ?? "",
          elapsedMs: res.elapsedMs ?? Math.round(performance.now() - started),
          error: ""
        };
      } catch (err) {
        return {
          id: peer.id,
          name: peer.name,
          transport: isDirectPeer(peer) ? "direct" : "ssh",
          online: false,
          version: "",
          elapsedMs: Math.round(performance.now() - started),
          error: err instanceof Error ? err.message : "Unavailable."
        };
      }
    }));
    return { ok: true, results };
  }

  if (op === "remove_device") {
    const id = String(req?.id ?? "").trim();
    const list = await peers();
    const target = list.find(p => p.id === id);
    const updated = await savePeers(list.filter(p => p.id !== id));
    if (target && isDirectPeer(target)) {
      await deletePeerToken(id).catch(() => {});
    }
    return { ok: true, devices: JSON.stringify(updated) };
  }

  if (op === "cleanup_tokens") {
    const list = await peers();
    const activeIds = new Set(list.filter(isDirectPeer).map(p => p.id));
    const removed = Array.isArray(req?.ids) ? (req.ids as unknown[]).map(String) : [];
    for (const id of removed) {
      if (!activeIds.has(id) && /^[A-Za-z0-9_-]{1,40}$/.test(id) && id.toLowerCase() !== "local") {
        await deletePeerToken(id).catch(() => {});
      }
    }
    return { ok: true };
  }

  if (op === "sharing_status") {
    return { ok: true, sharing: await getSharingStatus(signal) };
  }

  if (op === "sharing_new_code") {
    const control = await readControl(signal);
    if (!control) throw new Error("Sharing is not running. Click Start sharing first.");
    const sharing = await callLocalPeerControl(control, "/control/new-code", {}, signal);
    return { ok: true, sharing };
  }

  if (op === "sharing_revoke") {
    const control = await readControl(signal);
    if (!control) throw new Error("Sharing is not running.");
    const body = req?.all === true ? { all: true } : { controllerId: String(req?.controllerId ?? "") };
    const sharing = await callLocalPeerControl(control, "/control/revoke", body, signal);
    return { ok: true, sharing };
  }

  if (op === "sharing_stop") {
    const control = await readControl(signal);
    if (!control) return { ok: true, sharing: { running: false } };
    try {
      await callLocalPeerControl(control, "/control/stop", {}, signal);
    } catch {}
    return { ok: true, sharing: { running: false } };
  }

  throw new Error("Unknown peer CLI operation.");
}

main()
  .then(result => {
    console.log(JSON.stringify(result));
  })
  .catch((err: any) => {
    const out: Record<string, unknown> = {
      ok: false,
      error: err instanceof Error ? err.message : "Peer operation failed."
    };
    if (err?.needsHostTrust === true) out.needsHostTrust = true;
    console.log(JSON.stringify(out));
    process.exitCode = 1;
  });
