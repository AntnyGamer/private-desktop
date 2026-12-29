import { randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { once } from "node:events";
import {
  createMcpHandler,
  isLegacyRequest,
  MissingRequiredClientCapabilityError,
  UnsupportedProtocolVersionError,
  WebStandardStreamableHTTPServerTransport
} from "@modelcontextprotocol/server";
import { createProbe, type Audit } from "./probe.ts";
import { type ToolActivityEvent } from "./presentation.ts";
import { safeEqual } from "./runtime-config.ts";

export const localHeader = "X-Private-PC";
const probeMaxBody = 64 * 1024;
export const knownRpcMethods = new Set(["server/discover", "initialize", "tools/list", "tools/call", "resources/list", "resources/read", "ping", "notifications/initialized"]);

function deny(res: ServerResponse, status: number) {
  if (res.headersSent) return res.destroy();
  res.writeHead(status, { connection: "close", "cache-control": "no-store" });
  res.end();
}

export async function startBridge(sink: Audit, mode: "probe" | "review" | "trusted" | "routine" | "unrestricted" = "probe", disconnect?:()=>void, onActivity?:(event:ToolActivityEvent)=>void) {
  const audit:Audit=event=>{try{sink(event);}catch{/* Logging must not alter bridge behavior. */}};
  const maxBody = mode === "probe" ? probeMaxBody : 512 * 1024;
  const probe = mode === "probe" ? await createProbe(audit)
    : (await import("./desktop.ts")).desktop(audit,mode === "trusted",disconnect,mode === "routine",mode === "unrestricted" ? new (await import("./browser.ts")).BrowserSessions(undefined,undefined,undefined,true) : undefined,mode === "unrestricted",onActivity);
  const secret = randomBytes(32).toString("base64url");
  const expected = Buffer.from(secret);
  let host: string;
  let endpointUrl: string;
  let stopped = false;
  let active = 0;

  const modernHandler = createMcpHandler(() => probe.server(), {
    legacy: "reject",
    responseMode: "auto",
    maxRequestBodySize: maxBody,
    onerror: error => {
      // Inbound 4xx validation/negotiation rejections are already audited as request.rejected | status=4xx.
      if (
        error.message.startsWith("Rejected inbound request ") ||
        error.message.startsWith("Rejected 2025-era request ") ||
        error.message.startsWith("Unsupported Media Type:") ||
        error instanceof UnsupportedProtocolVersionError ||
        error instanceof MissingRequiredClientCapabilityError
      ) return;
      audit("request.failed");
    }
  });

  function toWebRequest(req: IncomingMessage, signal: AbortSignal) {
    const headers = new Headers();
    for (const [key, value] of Object.entries(req.headers)) {
      if (value === undefined) continue;
      const lower = key.toLowerCase();
      if (lower === "content-length" || lower === "transfer-encoding") continue;
      if (Array.isArray(value)) {
        for (const item of value) headers.append(key, item);
      } else {
        headers.set(key, value);
      }
    }
    return new Request(endpointUrl, { method: req.method, headers, signal });
  }

  async function writeWebResponse(res: ServerResponse, webRes: Response) {
    if (res.destroyed || res.headersSent) return;
    const headers: Record<string, string | string[]> = { "cache-control": "no-store" };
    webRes.headers.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (lower === "cache-control" || lower === "content-length" || lower === "transfer-encoding") return;
      headers[key] = value;
    });
    const payload = Buffer.from(await webRes.arrayBuffer());
    if (res.destroyed || res.headersSent) return;
    headers["content-length"] = String(payload.length);
    res.writeHead(webRes.status, headers);
    res.end(payload);
  }

  async function route(req: IncomingMessage, res: ServerResponse) {
    if (stopped || req.socket.remoteAddress !== "127.0.0.1" ||
        req.headers.host !== host || req.headers.origin !== undefined) {
      return deny(res, 403);
    }
    const received = Buffer.from(String(req.headers[localHeader.toLowerCase()] ?? ""));
    if (!safeEqual(received, expected)) {
      audit("access.denied");
      return deny(res, 401);
    }
    if (req.url !== "/mcp") return deny(res, 404);
    if (req.method !== "POST") {
      audit("request.rejected | status=405 | reason=method_not_allowed");
      // Keep the socket reusable for expected GET/HEAD probes after auth passes
      // so concurrent MCP POST calls sharing a keep-alive pool do not hit ECONNRESET.
      if (req.method === "GET" || req.method === "HEAD") {
        res.writeHead(405, { allow: "POST", "cache-control": "no-store", "content-length": 0 });
        res.end();
        return;
      }
      res.setHeader("Allow", "POST");
      return deny(res, 405);
    }
    if (req.headers["content-encoding"] ||
        req.headers["content-type"]?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
      return deny(res, 415);
    }
    if (Number(req.headers["content-length"]) > maxBody) {audit("request.rejected | reason=body_limit");return deny(res,413); }
    if (active >= 16) {audit("request.rejected | reason=concurrency_limit");return deny(res,429); }
    // Reviews return immediately. Execution has its own deadline.
    res.setTimeout(mode === "probe" ? 15_000 : 115_000, () => {audit("request.timeout | reason=http_idle_deadline");res.destroy();});
    active++;
    res.once("close", () => { active--; });
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const part of req.iterator({ destroyOnReturn: false })) {
      size += part.length;
      if (size > maxBody) {audit("request.rejected | reason=body_limit");return deny(res,413); }
      chunks.push(part);
    }
    let body;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch {
      audit("request.rejected | reason=invalid_json");return deny(res, 400);
    }
    if (res.destroyed) return;
    if (stopped || !body || typeof body !== "object" || Array.isArray(body)) {
      if (!stopped) audit("request.rejected | status=400 | reason=invalid_jsonrpc_envelope");
      return deny(res, 400);
    }
    const method = typeof body.method === "string"
      ? (knownRpcMethods.has(body.method) ? body.method : "other")
      : "none";
    if (body.method === "initialize") {
      audit("initialize");
      const caps=body.params?.capabilities;
      if(caps?.elicitation) audit("client.elicitation_advertised");
      if(caps?.extensions?.["io.modelcontextprotocol/ui"]) audit("client.apps_advertised");
    }
    if (body.method === "server/discover" || body.method === "tools/list" || body.method === "resources/list" || body.method === "resources/read") audit(body.method);
    if (res.destroyed || stopped) return;
    const hasProtoHeader = req.headers["mcp-protocol-version"] !== undefined;
    const abort = new AbortController();
    const onClose = () => { if (!res.writableEnded) abort.abort(); };
    res.once("close", onClose);
    try {
      const webReq = toWebRequest(req, abort.signal);
      if (await isLegacyRequest(webReq, body, { maxRequestBodySize: maxBody })) {
        if (res.destroyed || stopped) return;
        // A fresh transport per POST prevents state from leaking between clients.
        const server = probe.server();
        const transport = new WebStandardStreamableHTTPServerTransport({
          sessionIdGenerator: undefined, enableJsonResponse: true, maxRequestBodySize: maxBody
        });
        const closeServer = () => { void server.close().catch(() => {}); };
        res.once("close", closeServer);
        try {
          await server.connect(transport);
          if (res.destroyed || stopped) return;
          const webRes = await transport.handleRequest(webReq, { parsedBody: body });
          await writeWebResponse(res, webRes);
        } finally {
          res.off("close", closeServer);
          closeServer();
        }
      } else {
        if (res.destroyed || stopped) return;
        const webRes = await modernHandler.fetch(webReq, { parsedBody: body });
        await writeWebResponse(res, webRes);
      }
    } finally {
      res.off("close", onClose);
    }
    if (!res.destroyed && res.statusCode >= 400) {
      audit("request.rejected | status=" + res.statusCode + " | method=" + method + (hasProtoHeader ? " | has_proto_header=true" : ""));
    }
  }

  const http = createServer({
    requestTimeout: 10_000, headersTimeout: 10_000, keepAliveTimeout: 15_000,
    maxHeaderSize: 16_384
  }, (req, res) => {
    void route(req, res).catch(() => { audit("request.failed"); deny(res, 500); });
  });
  // Keep enough TCP headroom above the 16-request active cap for keep-alive
  // sockets (e.g., concurrent Streamable HTTP probes/POSTs) so excess requests
  // get HTTP 429 from route() rather than silent TCP resets.
  http.maxConnections = 64;
  http.setTimeout(mode === "probe" ? 15_000 : 120_000, socket => socket.destroy());
  http.listen({ host: "127.0.0.1", port: 0, exclusive: true });
  try {
    await once(http, "listening");
  } catch (error) {
    await probe.close();
    throw error;
  }
  const address = http.address();
  if (!address || typeof address === "string") throw new Error("Loopback unavailable");
  host = "127.0.0.1:" + address.port;
  endpointUrl = "http://" + host + "/mcp";
  let closing:Promise<void>|undefined;
  function stop() {
    if(closing)return closing;
    stopped=true;
    closing=(async()=>{
      const done=new Promise<void>(resolve=>http.close(()=>resolve()));
      http.closeAllConnections();
      await Promise.all([done, modernHandler.close(), probe.close()]);
      audit("bridge.stopped");
    })();
    return closing;
  }
  audit("bridge.started");
  return { url: new URL("http://" + host + "/mcp"), secret, directory: probe.directory, stop };
}
