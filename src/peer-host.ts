// Local-only peer agent, reachable over SSH (loopback descriptor) and, when
// enabled, over an authenticated TLS 1.3 direct-pairing listener (no SSH needed).
import { lstat, open, readFile, unlink } from "node:fs/promises";
import { connect } from "node:net";
import { hostname } from "node:os";
import { startBridge } from "./bridge.ts";
import {
  atomicWriteText,
  controlDescriptor,
  controllersPath,
  descriptor,
  identityDescriptor,
  protect,
  serverConfigPath,
  unprotect
} from "./peer.ts";
import {
  DEFAULT_DIRECT_PORT,
  generatePeerIdentity,
  startDirectPeerServer,
  verifyIdentity,
  type DirectServerHandle,
  type PairedControllerRecord,
  type PeerIdentity
} from "./peer-direct.ts";
import { policy } from "./local.ts";
import pkg from "../package.json" with { type: "json" };

async function isLoopbackListening(port: number): Promise<boolean> {
  return new Promise(resolve => {
    const socket = connect({ host: "127.0.0.1", port });
    const done = (alive: boolean) => { socket.destroy(); resolve(alive); };
    socket.setTimeout(800, () => done(false));
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
  });
}

async function openExclusiveDescriptor() {
  try { return await open(descriptor, "wx"); }
  catch (e: any) {
    if (e?.code !== "EEXIST") throw e;
    const st = await lstat(descriptor);
    if (!st.isFile() || st.isSymbolicLink() || st.size > 32768) throw e;
    let alive = false;
    try {
      const data = JSON.parse(await unprotect(await readFile(descriptor, "utf8"), AbortSignal.timeout(3000)));
      const port = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})\/mcp$/.exec(String(data?.url ?? ""))?.[1];
      if (port && Number(port) <= 65535) alive = await isLoopbackListening(Number(port));
    } catch { alive = false; }
    if (alive) {
      const err = new Error("ALREADY_RUNNING");
      throw err;
    }
    await unlink(descriptor);
    return open(descriptor, "wx");
  }
}

async function loadOrCreateIdentity(): Promise<PeerIdentity> {
  try {
    const st = await lstat(identityDescriptor);
    if (st.isFile() && !st.isSymbolicLink() && st.size <= 32768) {
      const raw = await unprotect((await readFile(identityDescriptor, "utf8")).trim(), AbortSignal.timeout(5000));
      return verifyIdentity(JSON.parse(raw));
    }
  } catch (e: any) {
    if (e?.code !== "ENOENT") {
      // Regenerate if unreadable/corrupt? Fail closed only if symlink; otherwise regenerate cleanly.
      const st = await lstat(identityDescriptor).catch(() => undefined);
      if (st?.isSymbolicLink()) throw new Error("Peer identity file is linked.");
    }
  }
  const identity = generatePeerIdentity();
  const cipher = await protect(JSON.stringify(identity), AbortSignal.timeout(5000));
  await atomicWriteText(identityDescriptor, cipher);
  return identity;
}

async function loadPreferredPort(): Promise<number> {
  try {
    const parsed = JSON.parse(await readFile(serverConfigPath, "utf8"));
    const p = Number(parsed?.port);
    if (Number.isInteger(p) && p >= 1 && p <= 65535) return p;
  } catch {}
  return DEFAULT_DIRECT_PORT;
}

async function loadControllers(): Promise<PairedControllerRecord[]> {
  try {
    const st = await lstat(controllersPath);
    if (!st.isFile() || st.isSymbolicLink() || st.size > 65536) return [];
    const parsed = JSON.parse(await readFile(controllersPath, "utf8"));
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(c =>
      c && typeof c.id === "string" && typeof c.name === "string" &&
      typeof c.tokenHash === "string" && /^[A-Za-z0-9_-]{43}$/.test(c.tokenHash) &&
      typeof c.pairedAt === "string"
    );
  } catch {
    return [];
  }
}

async function saveControllers(list: PairedControllerRecord[]): Promise<void> {
  await atomicWriteText(controllersPath, JSON.stringify(list, null, 2) + "\n");
}

const args = new Set(process.argv.slice(2));
const directEnabled = args.has("--pair") || process.env.PRIVATE_PC_DIRECT_PAIR === "1";
const stayOpen = args.has("--share") || process.env.PRIVATE_PC_UNATTENDED === "1";

const stop = new AbortController();
process.once("SIGINT", () => stop.abort());
process.once("SIGTERM", () => stop.abort());
process.once("SIGBREAK", () => stop.abort());

let owned = false;
let controlOwned = false;
let bridge: Awaited<ReturnType<typeof startBridge>> | undefined;
let directServer: DirectServerHandle | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;

try {
  const lock = await openExclusiveDescriptor();
  owned = true;
  try {
    const unrestricted = process.env.PRIVATE_PC_UNATTENDED !== "1" && process.env.PRIVATE_PC_GRANT === "unrestricted";
    const trusted = !unrestricted && process.env.PRIVATE_PC_UNATTENDED !== "1" && process.env.PRIVATE_PC_GRANT === "trusted";
    const routine = !unrestricted && !trusted && process.env.PRIVATE_PC_GRANT === "routine";
    const grantMode = unrestricted ? "unrestricted" : trusted ? "trusted" : routine ? "routine" : "review";
    bridge = await startBridge(
      event => console.log(new Date().toISOString(), event),
      grantMode,
      () => stop.abort()
    );
    await lock.writeFile(await protect(JSON.stringify({ url: bridge.url.href, secret: bridge.secret }), AbortSignal.timeout(5000)));
    await lock.sync();

    if (directEnabled) {
      const identity = await loadOrCreateIdentity();
      const preferredPort = await loadPreferredPort();
      directServer = await startDirectPeerServer({
        identity,
        bridge: { url: bridge.url.href, secret: bridge.secret },
        deviceName: hostname() || "Windows PC",
        version: pkg.version,
        preferredPort,
        loadControllers,
        saveControllers,
        onStopRequested: () => stop.abort(),
        createPairingOnStart: args.has("--new-code") || process.stdout.isTTY || process.env.PRIVATE_PC_PRINT_CODE === "1"
      });
      if (directServer.port !== preferredPort) {
        await atomicWriteText(serverConfigPath, JSON.stringify({ port: directServer.port }) + "\n").catch(() => {});
      }
      await atomicWriteText(controlDescriptor, await protect(JSON.stringify(directServer.control), AbortSignal.timeout(5000)));
      controlOwned = true;
      const st = directServer.getStatus();
      if (process.stdout.isTTY || args.has("--print-code") || process.env.PRIVATE_PC_PRINT_CODE === "1") {
        console.log("Direct pairing listening on: " + st.endpoints.join(", "));
        if (st.pairingCode) {
          console.log("");
          console.log("Pairing code (single-use, expires in 10 minutes):");
          console.log(st.pairingCode);
          console.log("");
          console.log("Paste this code into Private Desktop -> Devices -> Pair on the other PC.");
        } else {
          console.log("Paired controllers: " + st.pairedCount + ". Open Private Desktop -> Devices -> New code to pair another PC.");
        }
        console.log("If Windows Firewall asks, allow Private networks only.");
      }
    }

    if (!stayOpen) timer = setTimeout(() => stop.abort(), policy.sessionMinutes * 60_000);
    if (process.stdout.isTTY || !directEnabled || process.env.PRIVATE_PC_PRINT_CODE === "1") {
      console.log("Private PC peer ready (" + grantMode + " mode). Close this window or click Stop sharing to disconnect.");
    }
  } finally {
    await lock.close();
  }
  if (!stop.signal.aborted) {
    await new Promise<void>(resolve => stop.signal.addEventListener("abort", () => resolve(), { once: true }));
  }
} catch (err: any) {
  if (err?.message === "ALREADY_RUNNING" || err?.code === "EEXIST") {
    console.error("Private Desktop peer is already running. Stop it first before starting another.");
  } else {
    console.error("Peer could not start: " + (err instanceof Error ? err.message : "unexpected error"));
  }
  process.exitCode = 1;
} finally {
  if (timer) clearTimeout(timer);
  if (directServer) await directServer.stop();
  if (bridge) await bridge.stop();
  if (controlOwned) await unlink(controlDescriptor).catch(() => {});
  if (owned) await unlink(descriptor).catch(() => {});
}
