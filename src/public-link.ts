import { setTimeout as sleep } from "node:timers/promises";
import { z } from "zod";
import pkg from "../package.json" with { type: "json" };
import { requestFrame, type DesktopCall } from "./public-tools.ts";

// Node 24+ accepts WebSocketInit in addition to the standard browser overload.
const NodeSocket = WebSocket as typeof import("undici-types").WebSocket;
const hash = z.string().regex(/^[a-f0-9]{64}$/);
export const credential = z.strictObject({ account: hash, id: z.uuid(), secret: hash });
type Credential = z.infer<typeof credential>;
type Operation = (call: DesktopCall, signal: AbortSignal) => Promise<unknown>;

// Identify the native client on workers.dev, which checks default library user agents.
export const userAgent = "Private-Desktop/" + pkg.version + " (+https://github.com/AntnyGamer/private-desktop)";

export function authorization(link: Credential) {
  return "Device " + [link.account, link.id, link.secret].join(".");
}

export async function maintainLink(origin: string, link: Credential, stop: AbortSignal,
  perform: Operation, status: (online: boolean) => void) {
  let delay = 1000;
  while (!stop.aborted) {
    const session = new AbortController();
    const signal = AbortSignal.any([stop, session.signal]);
    const active = new Set<string>();
    let heartbeat: NodeJS.Timeout | undefined;
    let last = Date.now();
    const socket = new NodeSocket(origin.replace(/^http/, "ws") + "/connect", {
      headers: { Authorization: authorization(link), "User-Agent": userAgent }
    });
    const end = () => session.abort();
    socket.onclose = socket.onerror = end;
    const timeout = setTimeout(end, 15000);
    socket.onopen = () => {
      if (signal.aborted) return socket.close();
      clearTimeout(timeout);
      status(true);
      last = Date.now();
      heartbeat = setInterval(() => {
        const idle = Date.now() - last;
        if (idle > 190000 || socket.readyState !== WebSocket.OPEN) return end();
        // Cloudflare answers without waking the object. Live traffic also proves liveness.
        if (idle >= 85000) socket.send("ping");
      }, 90000);
    };
    socket.onmessage = async ({ data }) => {
      if (signal.aborted || typeof data !== "string" || data.length > 16384) return end();
      if (data === "disconnect") return end();
      last = Date.now();
      delay = 1000;
      if (data === "pong") return;
      let frame;
      try { frame = requestFrame.parse(JSON.parse(data)); } catch { return end(); }
      const { id, deadline, call } = frame;
      const remaining = Math.min(44000, deadline - Date.now());
      if (call.args.computer !== link.id || remaining <= 0 || active.has(id)) return end();
      const limit = AbortSignal.any([signal, AbortSignal.timeout(remaining)]);
      let reply;
      if (active.size < 4) {
        active.add(id);
        try { reply = await perform(call, limit); } catch { /* no local paths/errors over the wire */ }
        finally { active.delete(id); }
      }
      if (!limit.aborted && socket.readyState === WebSocket.OPEN)
        socket.send(JSON.stringify({ id, data: reply }));
    };
    await new Promise<void>(resolve => signal.addEventListener("abort", () => resolve(), { once: true }));
    clearTimeout(timeout);
    clearInterval(heartbeat);
    socket.close();
    status(false);
    await sleep(delay * (1 + Math.random() / 2), undefined, { signal: stop }).catch(() => {});
    delay = Math.min(delay * 2, 240000);
  }
}
