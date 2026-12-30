// Authenticated direct peer transport using TLS 1.3 with SHA-256 certificate
// pinning and per-controller DPAPI-stored bearer tokens. No SSH required.
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { safeEqual as safeEqualHash } from "./runtime-config.ts";
import { createServer, type Server } from "node:https";
import { request as httpRequest } from "node:http";
import { connect as tlsConnect } from "node:tls";
import { networkInterfaces, hostname } from "node:os";
import { isIP, isIPv4, isIPv6 } from "node:net";
import { once } from "node:events";
import type { IncomingMessage, ServerResponse } from "node:http";
import { z } from "zod";
import {
  forwardToBridge,
  PEER_MAX_REQUEST_BYTES,
  PEER_MAX_RESPONSE_BYTES,
  peerRpcSchema,
  PeerRpcError,
  type LoopbackBridgeEndpoint
} from "./peer-rpc.ts";
import { isValidEndpoint, parseEndpoint } from "./peer-policy.ts";

export const DEFAULT_DIRECT_PORT = 47832;
export const PAIRING_TTL_MS = 10 * 60 * 1000;
const MAX_PAIR_ATTEMPTS = 5;

export interface PeerIdentity {
  certPem: string;
  keyPem: string;
  certPin: string; // 43-char base64url SHA-256 of DER cert
}

export interface PairedControllerRecord {
  id: string;
  name: string;
  tokenHash: string; // 43-char base64url SHA-256 of bearer token
  pairedAt: string;
  lastSeenAt?: string;
}

export interface PairingCodePayload {
  v: 1;
  h: string[];
  p: number;
  k: string;
  s: string;
  n: string;
}

export interface LocalControlDescriptor {
  port: number;
  certPin: string;
  secret: string;
}

export interface DirectPairingStatus {
  running: true;
  port: number;
  endpoints: string[];
  certPin: string;
  pairingCode?: string;
  pairingExpiresAt?: string;
  pairedCount: number;
  controllers: Array<{ id: string; name: string; pairedAt: string; lastSeenAt?: string }>;
}

export class DirectPeerError extends Error {
  readonly code: string;
  readonly fatal: boolean; // Do not try alternate endpoints on auth/pin/protocol errors.
  readonly preSend: boolean; // Safe to fail over on non-status RPCs because no HTTP request bytes were sent.
  readonly status?: number;
  constructor(code: string, message: string, fatal = false, status?: number, preSend = false) {
    super(message);
    this.code = code;
    this.fatal = fatal;
    this.preSend = preSend;
    this.status = status;
  }
}

// --- Minimal ASN.1 DER encoder for self-signed EC P-256 X.509 v3 cert ---
function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}
function derSeq(...items: Buffer[]): Buffer { return derTag(0x30, Buffer.concat(items)); }
function derSet(...items: Buffer[]): Buffer { return derTag(0x31, Buffer.concat(items)); }
function derInt(value: Buffer | number): Buffer {
  let bytes = typeof value === "number" ? Buffer.from([value]) : value;
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0 && (bytes[start + 1]! & 0x80) === 0) start++;
  bytes = bytes.subarray(start);
  if (bytes[0]! & 0x80) bytes = Buffer.concat([Buffer.from([0]), bytes]);
  return derTag(0x02, bytes);
}
function derBitString(content: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0]), content]));
}
function derOctet(content: Buffer): Buffer { return derTag(0x04, content); }
function derOid(oid: string): Buffer {
  const parts = oid.split(".").map(Number);
  const out: number[] = [40 * parts[0]! + parts[1]!];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i]!;
    if (v === 0) { out.push(0); continue; }
    const tmp: number[] = [];
    while (v > 0) { tmp.unshift(v & 0x7f); v >>>= 7; }
    for (let j = 0; j < tmp.length - 1; j++) tmp[j]! |= 0x80;
    out.push(...tmp);
  }
  return derTag(0x06, Buffer.from(out));
}
function derUtf8(text: string): Buffer { return derTag(0x0c, Buffer.from(text, "utf8")); }
function derTime(date: Date): Buffer {
  const y = date.getUTCFullYear();
  const pad = (n: number) => String(n).padStart(2, "0");
  const rest = pad(date.getUTCMonth() + 1) + pad(date.getUTCDate()) +
    pad(date.getUTCHours()) + pad(date.getUTCMinutes()) + pad(date.getUTCSeconds()) + "Z";
  if (y >= 1950 && y <= 2049) return derTag(0x17, Buffer.from(String(y).slice(2) + rest, "ascii"));
  return derTag(0x18, Buffer.from(String(y) + rest, "ascii"));
}
function toPem(label: string, der: Buffer): string {
  const b64 = der.toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return "-----BEGIN " + label + "-----\n" + lines.join("\n") + "\n-----END " + label + "-----\n";
}
export function sha256Base64Url(input: Buffer | string): string {
  return createHash("sha256").update(input).digest("base64url");
}

export function generatePeerIdentity(): PeerIdentity {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();

  const serial = randomBytes(16);
  serial[0] = (serial[0]! & 0x7f) || 1;
  const sigAlg = derSeq(derOid("1.2.840.10045.4.3.2")); // ecdsa-with-SHA256
  const name = derSeq(derSet(derSeq(derOid("2.5.4.3"), derUtf8("Private Desktop Peer"))));
  const now = Date.now();
  const validity = derSeq(
    derTime(new Date(now - 86_400_000)),
    derTime(new Date(now + 10 * 365 * 86_400_000))
  );
  const basicConstraints = derSeq(derOid("2.5.29.19"), derTag(0x01, Buffer.from([0xff])), derOctet(derSeq())); // critical cA:FALSE
  const keyUsage = derSeq(derOid("2.5.29.15"), derTag(0x01, Buffer.from([0xff])), derOctet(derTag(0x03, Buffer.from([0x07, 0x80])))); // digitalSignature
  const extKeyUsage = derSeq(derOid("2.5.29.37"), derOctet(derSeq(derOid("1.3.6.1.5.5.7.3.1")))); // serverAuth
  const extensions = derTag(0xa3, derSeq(basicConstraints, keyUsage, extKeyUsage));
  const version = derTag(0xa0, derInt(2)); // v3

  const tbs = derSeq(version, derInt(serial), sigAlg, name, validity, name, spki, extensions);
  const signature = sign("sha256", tbs, privateKey);
  const certDer = derSeq(tbs, sigAlg, derBitString(signature));
  const certPem = toPem("CERTIFICATE", certDer);
  const certPin = sha256Base64Url(certDer);
  return { certPem, keyPem, certPin };
}

export function verifyIdentity(raw: unknown): PeerIdentity {
  const parsed = z.strictObject({
    certPem: z.string().includes("BEGIN CERTIFICATE"),
    keyPem: z.string().includes("BEGIN PRIVATE KEY"),
    certPin: z.string().regex(/^[A-Za-z0-9_-]{43}$/)
  }).parse(raw);
  return parsed;
}

function classifyIpv4(ip: string): number {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return 99;
  const [a, b] = parts as [number, number, number, number];
  if (a === 127) return 99;
  if (a === 169 && b === 254) return 90; // link-local
  if (a === 192 && b === 168) return 1; // typical home/office LAN
  if (a === 100 && b >= 64 && b <= 127) return 2; // Tailscale / CGNAT
  if (a === 10) return 3; // corporate / LAN / VPN
  if (a === 172 && b >= 16 && b <= 31) return 4; // LAN / VPN (may include Hyper-V)
  return 20;
}

export function detectPeerHosts(preferLoopback = false): string[] {
  if (preferLoopback) return ["127.0.0.1"];
  const candidates: Array<{ host: string; rank: number }> = [];
  const ifaces = networkInterfaces();
  for (const [name, list] of Object.entries(ifaces)) {
    if (!list) continue;
    const lower = name.toLowerCase();
    const isVirtual = /vethernet|docker|wsl|hyper-v|virtualbox|vmware|loopback|teredo|isatap/.test(lower);
    const isVpn = /tailscale|zerotier|wireguard|wg\d/.test(lower);
    for (const info of list) {
      if (info.internal) continue;
      if (info.family === "IPv4" && isIPv4(info.address)) {
        const base = classifyIpv4(info.address);
        if (base >= 90) continue;
        const rank = isVpn ? Math.min(base, 2) : isVirtual ? base + 10 : base;
        candidates.push({ host: info.address, rank });
      } else if (info.family === "IPv6" && isIPv6(info.address)) {
        const addr = info.address.toLowerCase();
        // Include Tailscale/ULA (fd7a:115c:a1e0:: or fc00::/7) and global unicast (2000::/3), skip link-local/loopback.
        const isUla = addr.startsWith("fc") || addr.startsWith("fd");
        const isGlobal = /^[23][0-9a-f]{3}:/.test(addr);
        if (isUla || isGlobal) {
          const rank = isVpn ? 5 : isVirtual ? 18 : isUla ? 6 : 8;
          candidates.push({ host: info.address, rank });
        }
      }
    }
  }
  candidates.sort((a, b) => a.rank - b.rank || a.host.localeCompare(b.host));
  const result: string[] = [];
  const seen = new Set<string>();
  const push = (h: string) => {
    const clean = h.trim();
    if (!clean || clean.length > 128) return;
    const key = clean.toLowerCase();
    if (!seen.has(key) && result.length < 6) {
      seen.add(key);
      result.push(clean);
    }
  };
  for (const c of candidates) push(c.host);
  const hostName = hostname().trim();
  if (hostName && /^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$/.test(hostName)) push(hostName);
  if (!result.length) push("127.0.0.1");
  return result;
}

export function formatEndpoint(host: string, port: number): string {
  return isIPv6(host) ? "[" + host + "]:" + port : host + ":" + port;
}

export function splitEndpoint(endpoint: string): { host: string; port: number } {
  const parsed = parseEndpoint(endpoint);
  if (!parsed) throw new DirectPeerError("invalid_endpoint", "Invalid peer endpoint: " + endpoint.trim(), true);
  return parsed;
}

const pairingCodeSchema = z.strictObject({
  v: z.literal(1),
  h: z.array(z.string().trim().min(1).max(128).refine(h => {
    return isValidEndpoint(isIPv6(h) ? "[" + h + "]:1" : h + ":1");
  })).min(1).max(8),
  p: z.number().int().min(1).max(65535),
  k: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  s: z.string().regex(/^[A-Za-z0-9_-]{16,64}$/),
  n: z.string().trim().min(1).max(80).regex(/^[^\x00-\x1f]+$/)
});

export function encodePairingCode(payload: PairingCodePayload): string {
  const checked = pairingCodeSchema.parse(payload);
  return "pd1:" + Buffer.from(JSON.stringify(checked), "utf8").toString("base64url");
}

export function parsePairingCode(raw: string): PairingCodePayload {
  const cleaned = raw.trim().replace(/\s+/g, "");
  if (!cleaned.startsWith("pd1:")) {
    throw new DirectPeerError("invalid_pairing_code", "That doesn't look like a Private Desktop pairing code. Copy the full code starting with pd1: from the other PC.", true);
  }
  try {
    const json = Buffer.from(cleaned.slice(4), "base64url").toString("utf8");
    return pairingCodeSchema.parse(JSON.parse(json));
  } catch {
    throw new DirectPeerError("invalid_pairing_code", "This pairing code is incomplete or corrupted. Copy it again from the other PC.", true);
  }
}

// --- Pinned TLS 1.3 HTTPS client ---
// Connect TLS first and verify the full 256-bit SHA-256 certificate pin BEFORE
// creating the HTTP request, so no headers or tokens ever leave an unverified socket.
export function pinnedPost(
  endpoint: string,
  certPin: string,
  path: string,
  payload: unknown,
  headers: Record<string, string>,
  signal: AbortSignal,
  timeoutMs = 5000,
  maxBytes = PEER_MAX_RESPONSE_BYTES,
  connectMs?: number
): Promise<{ status: number; body: string }> {
  const { host, port } = splitEndpoint(endpoint);
  const expectedPin = certPin.trim();
  const bodyBuf = Buffer.from(JSON.stringify(payload), "utf8");
  const combined = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]);
  const connecting = connectMs === undefined ? undefined : AbortSignal.timeout(connectMs);

  return new Promise((resolve, reject) => {
    let settled = false;
    let requestSent = false;
    let activeReq: ReturnType<typeof httpRequest> | undefined;
    let tlsSocket: ReturnType<typeof tlsConnect> | undefined;
    const finishErr = (err: DirectPeerError) => {
      if (settled) return;
      settled = true;
      combined.removeEventListener("abort", onAbort);
      connecting?.removeEventListener("abort", onAbort);
      try { activeReq?.destroy(); } catch {}
      try { tlsSocket?.destroy(); } catch {}
      reject(err);
    };
    const finishOk = (status: number, body: string) => {
      if (settled) return;
      settled = true;
      combined.removeEventListener("abort", onAbort);
      connecting?.removeEventListener("abort", onAbort);
      resolve({ status, body });
    };

    const onAbort = () => {
      const isTimeout = !signal.aborted;
      finishErr(new DirectPeerError(
        isTimeout ? "timeout" : "aborted",
        isTimeout ? "Connection timed out." : "Connection cancelled.",
        false,
        undefined,
        !requestSent && isTimeout
      ));
    };
    if (combined.aborted) { onAbort(); return; }
    combined.addEventListener("abort", onAbort, { once: true });
    connecting?.addEventListener("abort", onAbort, { once: true });

    const onSocketError = (err: NodeJS.ErrnoException) => {
      const code = err?.code ?? "";
      const canRetry = !requestSent;
      if (code === "ECONNREFUSED") {
        finishErr(new DirectPeerError("refused", "Connection refused at " + endpoint + ".", false, undefined, canRetry));
      } else if (code === "ENOTFOUND" || code === "EAI_AGAIN") {
        finishErr(new DirectPeerError("dns", "Could not resolve host '" + host + "'.", false, undefined, canRetry));
      } else if (code === "EHOSTUNREACH" || code === "ENETUNREACH" || code === "ETIMEDOUT") {
        finishErr(new DirectPeerError("unreachable", "Could not reach " + endpoint + ".", false, undefined, canRetry));
      } else {
        finishErr(new DirectPeerError("connect_error", "Could not connect to " + endpoint + (code ? " (" + code + ")" : "") + ".", false, undefined, canRetry));
      }
    };

    tlsSocket = tlsConnect({
      host,
      port,
      minVersion: "TLSv1.3",
      rejectUnauthorized: false,
      ...(isIP(host) === 0 ? { servername: host } : {})
    });
    tlsSocket.once("error", onSocketError);
    tlsSocket.once("close", () => {
      if (!settled) finishErr(new DirectPeerError("connection_reset", "Connection to peer closed unexpectedly.", false));
    });
    tlsSocket.once("secureConnect", () => {
      if (settled || !tlsSocket) return;
      try {
        const cert = tlsSocket.getPeerCertificate(true);
        if (!cert || !Buffer.isBuffer(cert.raw) || cert.raw.length === 0) {
          finishErr(new DirectPeerError("pin_mismatch", "Peer did not present a valid certificate.", true));
          return;
        }
        const actualPin = sha256Base64Url(cert.raw);
        if (!safeEqualHash(actualPin, expectedPin)) {
          finishErr(new DirectPeerError("pin_mismatch", "The PC's security certificate did not match the pairing code. Re-pair from the other PC.", true));
          return;
        }
      } catch {
        finishErr(new DirectPeerError("pin_mismatch", "Could not verify the peer certificate.", true));
        return;
      }

      // Only DNS and the pinned TLS handshake share the short failover window.
      connecting?.removeEventListener("abort", onAbort);
      const verifiedSocket = tlsSocket;
      const verifiedAgent = {
        addRequest(req: any) {
          req.onSocket(verifiedSocket);
        }
      } as any;
      const req = httpRequest({
        hostname: host,
        port,
        path,
        method: "POST",
        agent: verifiedAgent,
        headers: {
          "Host": formatEndpoint(host, port),
          "Content-Type": "application/json",
          "Content-Length": String(bodyBuf.length),
          "Connection": "close",
          ...headers
        }
      });
      activeReq = req;
      req.on("error", onSocketError);
      requestSent = true;
      req.on("response", (res: IncomingMessage) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > maxBytes) {
            finishErr(new DirectPeerError("response_too_large", "Device response exceeded the size limit.", true));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          finishOk(res.statusCode ?? 0, Buffer.concat(chunks).toString("utf8"));
        });
        res.on("error", () => {
          finishErr(new DirectPeerError("connection_reset", "Connection to peer was interrupted.", false));
        });
      });
      req.end(bodyBuf);
    });
  });
}

export function classifyDirectError(name: string, endpoints: string[], err: unknown): string {
  const list = endpoints.slice(0, 3).join(", ");
  if (err instanceof DirectPeerError) {
    if (err.code === "pin_mismatch") return err.message;
    if (err.code === "invalid_pairing_code") return err.message;
    if (err.code === "response_too_large") return "Device response exceeded the size limit.";
    if (err.code === "peer_auth_failed") return "This PC is no longer paired with " + name + ". Click New code on " + name + " and pair again.";
    if (err.code === "pairing_expired") return "This pairing code has expired or was already used. Click New code on the other PC and try again.";
    if (err.code === "pairing_rejected") return "Pairing code rejected or locked out after too many attempts. Click New code on the other PC and try again.";
    if (err.code === "refused") return name + " refused the connection (" + list + "). Make sure Share this PC is running on " + name + ".";
    if (err.code === "timeout" || err.code === "unreachable" || err.code === "dns") {
      return "Could not reach " + name + " (" + list + "). Make sure Share this PC is running, both PCs are on the same network or VPN (such as Tailscale), and Windows Firewall allows Private Desktop on Private networks.";
    }
    return err.message;
  }
  return "Could not reach " + name + " (" + list + "). Make sure Share this PC is running on that PC.";
}

const pairResponseSchema = z.object({
  version: z.string(),
  name: z.string().trim().min(1).max(80),
  controllerId: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/),
  token: z.string().regex(/^[A-Za-z0-9_-]{43}$/)
});

export async function pairDirectPeer(
  rawCode: string,
  clientName: string,
  signal: AbortSignal
): Promise<{ name: string; endpoints: string[]; certPin: string; controllerId: string; token: string; version: string }> {
  const code = parsePairingCode(rawCode);
  const endpoints = code.h.map(h => formatEndpoint(h, code.p));
  let lastError: DirectPeerError | undefined;
  for (let i = 0; i < endpoints.length; i++) {
    const endpoint = endpoints[i]!;
    signal.throwIfAborted();
    try {
      const resp = await pinnedPost(
        endpoint,
        code.k,
        "/pair",
        { secret: code.s, clientName: clientName.trim().slice(0, 60) || "Private Desktop" },
        {},
        signal,
        4000,
        16_384
      );
      if (resp.status === 409) {
        throw new DirectPeerError("pairing_failed", "The other PC has 32 controllers. Revoke an old controller there before generating a new code.", true, 409);
      }
      if (resp.status === 410) {
        throw new DirectPeerError("pairing_expired", "This pairing code has expired or was already used. Click New code on the other PC and try again.", true, 410);
      }
      if (resp.status === 401 || resp.status === 429) {
        throw new DirectPeerError("pairing_rejected", "Pairing code rejected or locked out after too many attempts. Click New code on the other PC and try again.", true, resp.status);
      }
      if (resp.status !== 200) {
        throw new DirectPeerError("pairing_failed", "The other PC declined pairing (HTTP " + resp.status + ").", true, resp.status);
      }
      const parsed = pairResponseSchema.parse(JSON.parse(resp.body));
      // Put the endpoint that actually succeeded first so future calls hit it immediately.
      const ordered = [endpoint, ...endpoints.filter(e => e !== endpoint)];
      return {
        name: parsed.name || code.n,
        endpoints: ordered,
        certPin: code.k,
        controllerId: parsed.controllerId,
        token: parsed.token,
        version: parsed.version
      };
    } catch (err) {
      if (err instanceof DirectPeerError) {
        if (err.fatal || !err.preSend) throw err;
        lastError = err;
        continue;
      }
      throw new DirectPeerError("pairing_failed", "Could not parse the pairing response from " + code.n + ".", true);
    }
  }
  throw lastError ?? new DirectPeerError("unreachable", classifyDirectError(code.n, endpoints, new DirectPeerError("unreachable", "", false)), false);
}

const preferredEndpointByPin = new Map<string, string>();
export async function exchangeDirectPeer(
  peer: { name: string; endpoints: string[]; certPin: string },
  token: string,
  request: object,
  signal: AbortSignal
): Promise<string> {
  const status = "status" in request;
  const deadline = performance.now() + 92_000;
  const preferred = preferredEndpointByPin.get(peer.certPin);
  const endpoints = preferred && peer.endpoints.includes(preferred)
    ? [preferred, ...peer.endpoints.filter(e => e !== preferred)]
    : peer.endpoints;
  let lastError: DirectPeerError | undefined;
  for (let i = 0; i < endpoints.length; i++) {
    const endpoint = endpoints[i]!;
    signal.throwIfAborted();
    if (!status && performance.now() >= deadline) throw new DirectPeerError("timeout", "Peer action deadline expired.", false);
    try {
      const resp = await pinnedPost(
        endpoint,
        peer.certPin,
        "/peer",
        request,
        { Authorization: "Bearer " + token },
        signal,
        status ? 4000 : Math.max(1, Math.floor(deadline - performance.now())),
        PEER_MAX_RESPONSE_BYTES,
        !status && i < endpoints.length - 1 ? 6000 : undefined
      );
      if (resp.status === 401 || resp.status === 403) {
        throw new DirectPeerError("peer_auth_failed", "This PC is no longer paired with " + peer.name + ". Click New code on " + peer.name + " and pair again.", true, resp.status);
      }
      if (resp.status === 200 || (resp.status >= 400 && resp.body.trim().startsWith("{"))) {
        preferredEndpointByPin.set(peer.certPin, endpoint);
        return resp.body;
      }
      throw new DirectPeerError("peer_http_error", peer.name + " returned HTTP " + resp.status + ".", true, resp.status);
    } catch (err) {
      if (err instanceof DirectPeerError) {
        // Safe to fail over on preSend failures even for mutating RPCs because
        // no HTTP bytes were written before TCP/TLS connect failed.
        if (err.fatal || (!status && !err.preSend)) throw err;
        lastError = err;
        continue;
      }
      throw new DirectPeerError("connect_error", "Could not communicate with " + peer.name + ".", true);
    }
  }
  throw lastError ?? new DirectPeerError("unreachable", "Could not reach " + peer.name + ".", false);
}

function isLoopback(addr: string | undefined): boolean {
  return addr === "127.0.0.1" || addr === "::1" || addr === "::ffff:127.0.0.1";
}
function sendJson(res: ServerResponse, status: number, obj: unknown) {
  if (res.headersSent) { res.destroy(); return; }
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    "connection": "close",
    "content-length": Buffer.byteLength(payload)
  });
  res.end(payload);
}
async function readBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const part of req.iterator({ destroyOnReturn: false })) {
    const buf = Buffer.isBuffer(part) ? part : Buffer.from(part);
    size += buf.length;
    if (size > maxBytes) throw new PeerRpcError("request_too_large", "Request exceeded size limit.", 413);
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export interface DirectServerOptions {
  identity: PeerIdentity;
  bridge: LoopbackBridgeEndpoint;
  deviceName: string;
  version: string;
  preferredPort?: number;
  bindHost?: string;
  preferLoopbackHosts?: boolean;
  loadControllers: () => Promise<PairedControllerRecord[]>;
  saveControllers: (list: PairedControllerRecord[]) => Promise<void>;
  onStopRequested: () => void;
  createPairingOnStart?: boolean;
}

export interface DirectServerHandle {
  port: number;
  endpoints: string[];
  certPin: string;
  control: LocalControlDescriptor;
  getStatus: () => DirectPairingStatus;
  stop: () => Promise<void>;
}

const pairBodySchema = z.strictObject({
  secret: z.string().regex(/^[A-Za-z0-9_-]{16,64}$/),
  clientName: z.string().trim().max(80).optional()
});

export async function startDirectPeerServer(options: DirectServerOptions): Promise<DirectServerHandle> {
  const bindHost = options.bindHost ?? "0.0.0.0";
  const controlSecret = randomBytes(32).toString("base64url");
  const controlSecretHash = sha256Base64Url(controlSecret);
  let controllers = await options.loadControllers();
  let controllerWrites: Promise<void> = Promise.resolve();
  const mutateControllers = (update: (current: PairedControllerRecord[]) => PairedControllerRecord[]) => {
    const next = controllerWrites.then(async () => {
      const updated = update(controllers);
      if (updated === controllers) return;
      await options.saveControllers(updated.map(c => ({ ...c })));
      controllers = updated;
    });
    controllerWrites = next.catch(() => {});
    return next;
  };
  let lastTouchWrite = 0;
  let activeRequests = 0;
  let stopped = false;

  let activePairing: { secretHash: string; code: string; expiresAt: number; attempts: number } | undefined;

  let boundPort = 0;
  const currentHosts = () => detectPeerHosts(options.preferLoopbackHosts ?? bindHost === "127.0.0.1");
  const currentEndpoints = () => currentHosts().map(h => formatEndpoint(h, boundPort));

  const issuePairingCode = () => {
    const secret = randomBytes(16).toString("base64url");
    const expiresAt = Date.now() + PAIRING_TTL_MS;
    const code = encodePairingCode({
      v: 1,
      h: currentHosts(),
      p: boundPort,
      k: options.identity.certPin,
      s: secret,
      n: options.deviceName.replace(/[\x00-\x1f]/g, "").trim().slice(0, 60) || "Windows PC"
    });
    activePairing = { secretHash: sha256Base64Url(secret), code, expiresAt, attempts: 0 };
    return { pairingCode: code, pairingExpiresAt: new Date(expiresAt).toISOString() };
  };

  const getStatus = (): DirectPairingStatus => {
    if (activePairing && Date.now() >= activePairing.expiresAt) activePairing = undefined;
    return {
      running: true,
      port: boundPort,
      endpoints: currentEndpoints(),
      certPin: options.identity.certPin,
      ...(activePairing ? {
        pairingCode: activePairing.code,
        pairingExpiresAt: new Date(activePairing.expiresAt).toISOString()
      } : {}),
      pairedCount: controllers.length,
      controllers: controllers.map(c => ({
        id: c.id,
        name: c.name,
        pairedAt: c.pairedAt,
        ...(c.lastSeenAt ? { lastSeenAt: c.lastSeenAt } : {})
      }))
    };
  };

  const handleRequest = async (req: IncomingMessage, res: ServerResponse) => {
    if (stopped) { res.destroy(); return; }
    if (req.method !== "POST") { sendJson(res, 405, { code: "method_not_allowed", error: "POST required." }); return; }
    if (req.headers["content-encoding"] || req.headers["content-type"]?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
      sendJson(res, 415, { code: "unsupported_media_type", error: "application/json required." });
      return;
    }
    if (activeRequests >= 16) { sendJson(res, 429, { code: "busy", error: "Too many concurrent peer requests." }); return; }
    activeRequests++;
    res.once("close", () => { activeRequests--; });

    const url = req.url ?? "";
    // Local-only control routes (loopback + DPAPI-stored secret)
    if (url.startsWith("/control/")) {
      if (!isLoopback(req.socket.remoteAddress)) { sendJson(res, 404, { code: "not_found", error: "Not found." }); return; }
      const supplied = String(req.headers["x-private-pc-control"] ?? "");
      if (!supplied || !safeEqualHash(sha256Base64Url(supplied), controlSecretHash)) {
        sendJson(res, 401, { code: "control_auth_failed", error: "Control authentication failed." });
        return;
      }
      const raw = await readBody(req, 16_384);
      if (stopped) {
        sendJson(res, 503, { code: "peer_stopping", error: "Peer is shutting down." });
        return;
      }
      let body: any;
      try {
        body = raw.trim() ? JSON.parse(raw) : {};
      } catch {
        sendJson(res, 400, { code: "invalid_request", error: "Invalid JSON control payload." });
        return;
      }
      if (url === "/control/status") {
        sendJson(res, 200, getStatus());
        return;
      }
      if (url === "/control/new-code") {
        issuePairingCode();
        sendJson(res, 200, getStatus());
        return;
      }
      if (url === "/control/revoke") {
        await mutateControllers(current => body?.all === true
          ? []
          : typeof body?.controllerId === "string"
            ? current.filter(c => c.id !== body.controllerId)
            : current);
        sendJson(res, 200, getStatus());
        return;
      }
      if (url === "/control/stop") {
        sendJson(res, 200, { stopping: true });
        setTimeout(() => options.onStopRequested(), 50);
        return;
      }
      sendJson(res, 404, { code: "not_found", error: "Not found." });
      return;
    }

    if (url === "/pair") {
      if (!activePairing || Date.now() >= activePairing.expiresAt) {
        activePairing = undefined;
        sendJson(res, 410, { code: "pairing_expired", error: "No active pairing code. Click New code on this PC." });
        return;
      }
      const pairing = activePairing;
      const raw = await readBody(req, 4096);
      if (stopped) {
        sendJson(res, 503, { code: "peer_stopping", error: "Peer is shutting down." });
        return;
      }
      if (activePairing !== pairing || Date.now() >= pairing.expiresAt) {
        sendJson(res, 410, { code: "pairing_expired", error: "Pairing code expired or already used." });
        return;
      }
      let parsed: z.infer<typeof pairBodySchema>;
      try {
        parsed = pairBodySchema.parse(JSON.parse(raw));
      } catch {
        sendJson(res, 400, { code: "invalid_request", error: "Invalid pairing request." });
        return;
      }
      const suppliedHash = sha256Base64Url(parsed.secret);
      if (!safeEqualHash(suppliedHash, activePairing.secretHash)) {
        activePairing.attempts++;
        if (activePairing.attempts >= MAX_PAIR_ATTEMPTS) {
          activePairing = undefined;
          sendJson(res, 429, { code: "pairing_locked", error: "Too many failed pairing attempts. Generate a new code." });
          return;
        }
        sendJson(res, 401, { code: "pairing_rejected", error: "Invalid pairing code." });
        return;
      }
      if (controllers.length >= 32) {
        sendJson(res, 409, { code: "controller_limit", error: "Controller capacity reached." });
        return;
      }
      // Consume immediately so every pairing code is strictly single-use.
      activePairing = undefined;
      const controllerId = randomBytes(12).toString("base64url");
      const token = randomBytes(32).toString("base64url");
      const record: PairedControllerRecord = {
        id: controllerId,
        name: (parsed.clientName?.replace(/[\x00-\x1f]/g, "").trim() || "Private Desktop").slice(0, 80),
        tokenHash: sha256Base64Url(token),
        pairedAt: new Date().toISOString()
      };
      let capacityHit = false;
      await mutateControllers(current => {
        if (current.length >= 32) { capacityHit = true; return current; }
        return [...current, record];
      });
      if (capacityHit) {
        sendJson(res, 409, { code: "controller_limit", error: "Controller capacity reached." });
        return;
      }
      sendJson(res, 200, {
        version: options.version,
        name: options.deviceName,
        controllerId,
        token
      });
      return;
    }

    if (url === "/peer") {
      const auth = String(req.headers.authorization ?? "");
      const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(auth);
      if (!match) {
        sendJson(res, 401, { code: "peer_auth_failed", error: "Missing or invalid bearer token." });
        return;
      }
      const tokenHash = sha256Base64Url(match[1]!);
      let matched: PairedControllerRecord | undefined;
      for (const c of controllers) {
        if (safeEqualHash(c.tokenHash, tokenHash)) matched = c;
      }
      if (!matched) {
        sendJson(res, 401, { code: "peer_auth_failed", error: "Controller is not paired or has been revoked." });
        return;
      }
      const now = Date.now();
      if (now - lastTouchWrite > 60_000) {
        lastTouchWrite = now;
        const stamp = new Date(now).toISOString();
        const touchId = matched.id;
        void mutateControllers(current => current.map(c => c.id === touchId ? { ...c, lastSeenAt: stamp } : c)).catch(() => {});
      }
      const raw = await readBody(req, PEER_MAX_REQUEST_BYTES);
      let rpcReq;
      try {
        rpcReq = peerRpcSchema.parse(JSON.parse(raw));
      } catch {
        sendJson(res, 400, { code: "invalid_request", error: "Invalid peer RPC request." });
        return;
      }
      const ac = new AbortController();
      res.once("close", () => { if (!res.writableEnded) ac.abort(); });
      const result = await forwardToBridge(options.bridge, rpcReq, options.version, ac.signal);
      sendJson(res, 200, result);
      return;
    }

    sendJson(res, 404, { code: "not_found", error: "Not found." });
  };

  const server: Server = createServer({
    cert: options.identity.certPem,
    key: options.identity.keyPem,
    minVersion: "TLSv1.3",
    requestTimeout: 10_000,
    headersTimeout: 10_000,
    maxHeaderSize: 16_384
  }, (req, res) => {
    void handleRequest(req, res).catch(err => {
      if (err instanceof PeerRpcError) {
        sendJson(res, err.status, { code: err.code, error: err.message });
      } else {
        sendJson(res, 500, { code: "internal_error", error: "Peer could not process the request." });
      }
    });
  });
  server.maxConnections = 32;
  server.setTimeout(105_000, socket => socket.destroy());

  const listen = async (port: number) => {
    server.listen({ host: bindHost, port, exclusive: true });
    await once(server, "listening");
  };

  const preferred = options.preferredPort ?? DEFAULT_DIRECT_PORT;
  try {
    await listen(preferred);
  } catch (err: any) {
    if (preferred !== 0 && (err?.code === "EADDRINUSE" || err?.code === "EACCES")) {
      await listen(0);
    } else {
      throw err;
    }
  }
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Direct peer listener unavailable.");
  boundPort = addr.port;

  if (options.createPairingOnStart || controllers.length === 0) {
    issuePairingCode();
  }

  let closing: Promise<void> | undefined;
  const stop = () => {
    if (closing) return closing;
    stopped = true;
    activePairing = undefined;
    closing = (async () => {
      const closed = new Promise<void>(resolve => { server.close(() => resolve()); });
      await controllerWrites.catch(() => {});
      // Let completed control/pair responses flush before closing remaining keep-alive sockets.
      await new Promise<void>(resolve => setImmediate(resolve));
      server.closeAllConnections?.();
      await closed;
      let pendingWrites = controllerWrites;
      while (true) {
        await pendingWrites.catch(() => {});
        if (pendingWrites === controllerWrites) break;
        pendingWrites = controllerWrites;
      }
    })();
    return closing;
  };

  return {
    port: boundPort,
    endpoints: currentEndpoints(),
    certPin: options.identity.certPin,
    control: { port: boundPort, certPin: options.identity.certPin, secret: controlSecret },
    getStatus,
    stop
  };
}

export async function callLocalPeerControl<T = DirectPairingStatus>(
  control: LocalControlDescriptor,
  path: "/control/status" | "/control/new-code" | "/control/revoke" | "/control/stop",
  body: object = {},
  signal: AbortSignal = AbortSignal.timeout(4000)
): Promise<T> {
  const resp = await pinnedPost(
    "127.0.0.1:" + control.port,
    control.certPin,
    path,
    body,
    { "X-Private-PC-Control": control.secret },
    signal,
    4000,
    65_536
  );
  if (resp.status !== 200) {
    throw new DirectPeerError("control_failed", "Local peer control request failed (HTTP " + resp.status + ").", true, resp.status);
  }
  return JSON.parse(resp.body) as T;
}
