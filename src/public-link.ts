import { createHash, randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";
import { z } from "zod";
import pkg from "../package.json" with { type: "json" };
import { requestFrame, type RelayRequest } from "./public-tools.ts";

const hash = z.string().regex(/^[a-f0-9]{64}$/);
export const credential = z.strictObject({ account: hash, id: z.uuid(), secret: hash });
type Credential = z.infer<typeof credential>;
type Operation = (req: RelayRequest, signal: AbortSignal) => Promise<unknown>;

// Identify the native client on workers.dev, which checks default library user agents.
export const userAgent = "Private-Desktop/" + pkg.version + " (+https://github.com/AntnyGamer/private-desktop)";

const wsMagic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const maxIncomingBytes = 512 * 1024;
const maxOutgoingBytes = 1024 * 1024;
const maxErrorBodyBytes = 16384;
const emptyBuf = Buffer.alloc(0);
export const quotaExhaustedRe = /(?:error(?:\s+code)?[:\s]+1027\b|exceeded\s+(?:the\s+)?daily\s+(?:request\s+)?limit)/i;
const utf8 = new TextDecoder("utf-8", { fatal: true });

export function authorization(link: Credential) {
  return "Device " + [link.account, link.id, link.secret].join(".");
}

export function msUntilUtcMidnight(jitterMinMs = 60000, jitterMaxMs = 900000) {
  const now = new Date();
  const next = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
  return Math.max(60000, next - now.getTime()) + jitterMinMs + Math.random() * (jitterMaxMs - jitterMinMs);
}

export function parseRetryAfter(value: string | string[] | null | undefined) {
  const raw = (Array.isArray(value) ? value[0] : value)?.trim();
  if (!raw) return 0;
  const seconds = Number(raw);
  if (Number.isFinite(seconds) && seconds > 0) return Math.min(seconds * 1000, 3600000);
  const dateMs = Date.parse(raw) - Date.now();
  return Number.isFinite(dateMs) && dateMs > 0 ? Math.min(dateMs, 3600000) : 0;
}

function encodeClientFrame(opcode: number, payload: Buffer) {
  const len = payload.length;
  let headerLen = 2;
  if (len >= 65536) headerLen = 10;
  else if (len >= 126) headerLen = 4;
  const mask = randomBytes(4);
  const frame = Buffer.allocUnsafe(headerLen + 4 + len);
  frame[0] = 0x80 | opcode;
  if (len < 126) {
    frame[1] = 0x80 | len;
  } else if (len < 65536) {
    frame[1] = 0x80 | 126;
    frame.writeUInt16BE(len, 2);
  } else {
    frame[1] = 0x80 | 127;
    frame.writeBigUInt64BE(BigInt(len), 2);
  }
  mask.copy(frame, headerLen);
  for (let i = 0; i < len; i++) frame[headerLen + 4 + i] = payload[i]! ^ mask[i & 3]!;
  return frame;
}

interface WsClient {
  sendText(text: string): void;
  ping(): void;
  close(code?: number): void;
}

interface WsCallbacks {
  onOpen(client: WsClient): void;
  onMessage(text: string): void;
  onPong(): void;
  onReject(status: number, headers: Record<string, string | string[] | undefined>, body: string): void;
  onClose(): void;
}

// Minimal RFC 6455 client over Node's built-in http/https so keepalives use
// unbilled protocol pings (opcode 0x9) and HTTP 403/429/1027 upgrade rejections are visible.
function openRfc6455(origin: string, headers: Record<string, string>, cb: WsCallbacks) {
  const target = new URL("/connect", origin);
  const secure = target.protocol === "https:";
  const makeRequest = secure ? httpsRequest : httpRequest;
  const key = randomBytes(16).toString("base64");
  const expectedAccept = createHash("sha1").update(key + wsMagic).digest("base64");
  let closed = false;
  let open = false;
  let rawSocket: import("node:net").Socket | undefined;
  let buffer: Buffer = emptyBuf;
  let fragmented: Buffer[] = [];
  let fragmentedBytes = 0;
  let expectingContinuation = false;

  const finish = () => {
    if (closed) return;
    closed = true;
    rawSocket?.destroy();
    cb.onClose();
  };

  const sendFrame = (opcode: number, payload: Buffer) => {
    if (closed || !rawSocket || rawSocket.destroyed) return;
    try { rawSocket.write(encodeClientFrame(opcode, payload)); } catch { finish(); }
  };

  const req = makeRequest({
    hostname: target.hostname.replace(/^\[|\]$/g, ""),
    port: target.port || (secure ? 443 : 80),
    path: target.pathname,
    method: "GET",
    headers: {
      ...headers,
      Connection: "Upgrade",
      Upgrade: "websocket",
      "Sec-WebSocket-Version": "13",
      "Sec-WebSocket-Key": key
    }
  });

  const consume = (chunk: Buffer) => {
    if (closed || !chunk.length) return;
    if (buffer.length + chunk.length > maxIncomingBytes + 256) return finish();
    buffer = buffer.length ? Buffer.concat([buffer, chunk]) : chunk;
    while (buffer.length >= 2 && !closed) {
      const b0 = buffer[0]!, b1 = buffer[1]!;
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      if (rsv !== 0 || masked) return finish();
      let payloadLen = b1 & 0x7f;
      let offset = 2;
      if (payloadLen === 126) {
        if (buffer.length < 4) return;
        payloadLen = buffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (buffer.length < 10) return;
        const big = buffer.readBigUInt64BE(2);
        if (big > BigInt(maxIncomingBytes)) return finish();
        payloadLen = Number(big);
        offset = 10;
      }
      if (payloadLen > maxIncomingBytes) return finish();
      if (opcode >= 0x8 && (!fin || payloadLen > 125)) return finish();
      if (buffer.length < offset + payloadLen) return;
      const payload = buffer.subarray(offset, offset + payloadLen);
      buffer = offset + payloadLen < buffer.length ? buffer.subarray(offset + payloadLen) : emptyBuf;
      const deliverText = (bytes: Buffer) => {
        let text: string;
        try { text = utf8.decode(bytes); } catch { return finish(); }
        cb.onMessage(text);
      };
      if (opcode === 0x9) {
        sendFrame(0xA, payload);
      } else if (opcode === 0xA) {
        cb.onPong();
      } else if (opcode === 0x8) {
        sendFrame(0x8, emptyBuf);
        return finish();
      } else if (opcode === 0x1) {
        if (expectingContinuation) return finish();
        if (fin) {
          deliverText(payload);
        } else {
          expectingContinuation = true;
          fragmented = [Buffer.from(payload)];
          fragmentedBytes = payload.length;
        }
      } else if (opcode === 0x0) {
        if (!expectingContinuation) return finish();
        fragmentedBytes += payload.length;
        if (fragmentedBytes > maxIncomingBytes) return finish();
        fragmented.push(Buffer.from(payload));
        if (fin) {
          const full = Buffer.concat(fragmented);
          fragmented = [];
          fragmentedBytes = 0;
          expectingContinuation = false;
          deliverText(full);
        }
      } else {
        return finish();
      }
    }
  };

  const closeGracefully = (code = 1000) => {
    if (closed) return;
    if (open && rawSocket && !rawSocket.destroyed) {
      const payload = Buffer.allocUnsafe(2);
      payload.writeUInt16BE(code, 0);
      sendFrame(0x8, payload);
      const sock = rawSocket;
      closed = true;
      sock.end();
      const kill = setTimeout(() => sock.destroy(), 250);
      kill.unref();
      sock.once("close", () => clearTimeout(kill));
      return;
    }
    closed = true;
    rawSocket?.destroy();
  };

  req.on("upgrade", (res, socket, head) => {
    if (closed) { socket.destroy(); return; }
    if (res.headers.upgrade?.toLowerCase() !== "websocket" ||
        res.headers["sec-websocket-accept"] !== expectedAccept) {
      socket.destroy();
      finish();
      return;
    }
    rawSocket = socket;
    socket.setNoDelay(true);
    socket.setKeepAlive(true, 30000);
    socket.on("data", consume);
    socket.on("error", finish);
    socket.on("close", finish);
    open = true;
    cb.onOpen({
      sendText: text => sendFrame(0x1, Buffer.from(text, "utf8")),
      ping: () => sendFrame(0x9, emptyBuf),
      close: closeGracefully
    });
    if (head.length) consume(head);
  });

  req.on("response", res => {
    if (closed) return;
    let body = "";
    const settle = () => {
      clearTimeout(bodyTimer);
      if (!closed) {
        cb.onReject(res.statusCode ?? 0, res.headers, body);
        finish();
      }
    };
    const bodyTimer = setTimeout(() => { res.destroy(); settle(); }, 1000);
    bodyTimer.unref();
    res.setEncoding("utf8");
    res.on("data", chunk => { if (body.length < maxErrorBodyBytes) body += chunk; });
    res.on("end", settle);
    res.on("error", settle);
  });

  req.on("error", finish);
  req.end();

  return () => {
    if (!open) req.destroy();
    closeGracefully(1000);
  };
}

export async function maintainLink(origin: string, link: Credential, stop: AbortSignal,
  perform: Operation, status: (online: boolean) => void) {
  let delay = 3000;
  while (!stop.aborted) {
    const session = new AbortController();
    const signal = AbortSignal.any([stop, session.signal]);
    const active = new Set<string>();
    let heartbeat: NodeJS.Timeout | undefined;
    let healthyTimer: NodeJS.Timeout | undefined;
    let last = Date.now();
    let wasHealthy = false;
    let awaitingPong = false;
    let permanentStop = false;
    let nextWaitMs: number | null = null;
    let client: WsClient | undefined;
    const end = () => session.abort();
    const connectTimer = setTimeout(end, 15000);

    const schedulePing = (baseWait?: number) => {
      clearTimeout(heartbeat);
      // 50-60 s jittered interval stays well inside Cloudflare's ~100 s WebSocket idle timeout.
      const wait = baseWait ?? (50000 + Math.floor(Math.random() * 10000));
      heartbeat = setTimeout(() => {
        if (signal.aborted) return;
        const idle = Date.now() - last;
        if (idle > 130000) return end();
        // RFC 6455 protocol ping (0x9): answered by Cloudflare without waking the DO,
        // without billing duration, and without counting toward the DO request quota.
        if (idle >= 45000) {
          if (awaitingPong) return end();
          awaitingPong = true;
          client?.ping();
          schedulePing(15000);
        } else {
          // Wait only until the idle window actually reaches 50-60 s.
          schedulePing(Math.max(5000, 50000 - idle + Math.floor(Math.random() * 10000)));
        }
      }, wait);
    };

    const markAlive = () => {
      awaitingPong = false;
      last = Date.now();
      schedulePing();
    };

    const destroy = openRfc6455(origin, {
      Authorization: authorization(link), "User-Agent": userAgent
    }, {
      onOpen(ws) {
        if (signal.aborted) return ws.close();
        client = ws;
        clearTimeout(connectTimer);
        status(true);
        last = Date.now();
        wasHealthy = false;
        awaitingPong = false;
        schedulePing();
        // Require 60 s of stable connection before resetting reconnect backoff so flapping
        // networks cannot burn thousands of /connect Worker requests per day.
        healthyTimer = setTimeout(() => { delay = 3000; wasHealthy = true; }, 60000);
        healthyTimer.unref();
      },
      onPong: markAlive,
      onReject(statusCode, headers, body) {
        if (statusCode === 403 && headers["x-device-state"] === "absent") {
          permanentStop = true;
        } else if ((statusCode === 429 || statusCode === 503 || statusCode === 500) && quotaExhaustedRe.test(body)) {
          nextWaitMs = msUntilUtcMidnight();
        } else if (statusCode === 429 || statusCode === 503) {
          const ra = parseRetryAfter(headers["retry-after"]);
          if (ra > 0) nextWaitMs = ra * (0.75 + Math.random() * 0.5);
        }
      },
      async onMessage(data) {
        if (signal.aborted || data.length > maxIncomingBytes) return end();
        if (data === "disconnect") return end();
        markAlive();
        if (data === "pong") return;
        let frame;
        try { frame = requestFrame.parse(JSON.parse(data)); } catch { return end(); }
        const { id, deadline } = frame;
        const remaining = Math.min(104000, deadline - Date.now());
        // Ignore stale or duplicate frames instead of tearing down sibling in-flight calls.
        if (remaining <= 0 || active.has(id)) return;
        const callAbort = new AbortController();
        const callTimer = setTimeout(() => callAbort.abort(), remaining);
        callTimer.unref();
        const limit = AbortSignal.any([signal, callAbort.signal]);
        let reply;
        try {
          if (active.size < 8) {
            active.add(id);
            try { reply = await perform(frame, limit); } catch { /* no local paths/errors over the wire */ }
            finally { active.delete(id); }
          } else {
            reply = { isError: true, content: [{ type: "text", text: "Computer busy. Wait for active requests to finish." }] };
          }
        } finally {
          clearTimeout(callTimer);
        }
        if (!limit.aborted && client) {
          const encoded = JSON.stringify({ id, data: reply });
          if (Buffer.byteLength(encoded, "utf8") <= maxOutgoingBytes) {
            client.sendText(encoded);
          } else {
            client.sendText(JSON.stringify({
              id,
              data: { isError: true, content: [{ type: "text", text: "Response exceeded the 1 MiB relay limit. Request a smaller page or lower preview resolution." }] }
            }));
          }
        }
      },
      onClose: end
    });

    await new Promise<void>(resolve => signal.addEventListener("abort", () => resolve(), { once: true }));
    clearTimeout(connectTimer);
    clearTimeout(heartbeat);
    clearTimeout(healthyTimer);
    destroy();
    status(false);
    if (permanentStop) return;
    // Reconnect quickly after a transient drop on a healthy link; otherwise use full-range
    // jitter escalating to 15 min (or wait until UTC reset on Error 1027).
    const waitMs = nextWaitMs ?? (wasHealthy ? 400 + Math.random() * 400 : delay * (0.5 + Math.random()));
    await sleep(waitMs, undefined, { signal: stop }).catch(() => {});
    delay = wasHealthy ? 3000 : (delay >= 240000 ? 900000 : Math.min(delay * 2, 240000));
  }
}
