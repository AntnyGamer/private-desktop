import { z } from "zod";

// A peer may read this PC's system information, never enumerate or contact other peers.
export function allowedPeerTool(tool:string,args:Record<string,unknown>){
  if(tool==="list_devices")return args.local_only===true && Object.keys(args).length===1;
  return tool!=="device_call" && tool!=="device_status";
}

export const peerRpcSchema = z.union([
  z.strictObject({ status: z.literal(true) }),
  z.strictObject({
    tool: z.string().regex(/^[a-z][a-z0-9_]{0,70}$/),
    args: z.record(z.string(), z.unknown())
  }).refine(({tool,args})=>allowedPeerTool(tool,args))
]);

export type PeerRpcRequest = z.infer<typeof peerRpcSchema>;

export interface LoopbackBridgeEndpoint {
  url: string;
  secret: string;
}

export class PeerRpcError extends Error {
  readonly code: string;
  readonly status: number;
  constructor(code: string, message: string, status = 502) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

export const PEER_MAX_REQUEST_BYTES = 480_000;
export const PEER_MAX_RESPONSE_BYTES = 950_000;

export async function readBoundedUtf8(
  stream: AsyncIterable<string | Buffer | Uint8Array>,
  maxBytes: number,
  onOverflow: () => Error
): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of stream) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buf.length;
    if (size > maxBytes) throw onOverflow();
    chunks.push(buf);
  }
  return Buffer.concat(chunks, size).toString("utf8");
}

export async function forwardToBridge(
  endpoint: LoopbackBridgeEndpoint,
  req: PeerRpcRequest,
  version: string,
  signal: AbortSignal
): Promise<unknown> {
  const body = "status" in req
    ? { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }
    : { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: req.tool, arguments: req.args } };

  let response: Response;
  try {
    response = await fetch(endpoint.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "X-Private-PC": endpoint.secret
      },
      body: JSON.stringify(body),
      signal: AbortSignal.any([signal, AbortSignal.timeout(90_000)]),
      redirect: "error"
    });
  } catch (err: any) {
    if (err?.name === "TimeoutError" || err?.name === "AbortError") {
      throw new PeerRpcError("peer_timeout", "Peer bridge timed out waiting for a response.", 504);
    }
    throw new PeerRpcError("peer_not_running", "The peer bridge is not reachable.", 503);
  }

  if (response.status === 401 || response.status === 403) {
    void response.body?.cancel().catch(() => {});
    throw new PeerRpcError("peer_auth_failed", "The peer bridge rejected authentication.", 401);
  }
  if (!response.ok) {
    void response.body?.cancel().catch(() => {});
    throw new PeerRpcError("peer_request_failed", "Peer bridge returned HTTP " + response.status + ".", 502);
  }

  const reader = response.body!.getReader();
  let size = 0;
  const chunks: Uint8Array[] = [];
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > PEER_MAX_RESPONSE_BYTES) {
        await reader.cancel().catch(() => {});
        throw new PeerRpcError("response_too_large", "Peer response exceeded the size limit.", 502);
      }
      chunks.push(value);
    }
  } catch (err: any) {
    if (err instanceof PeerRpcError) throw err;
    if (err?.name === "TimeoutError" || err?.name === "AbortError") {
      throw new PeerRpcError("peer_timeout", "Peer bridge timed out waiting for a response.", 504);
    }
    throw new PeerRpcError("invalid_response", "Peer bridge connection interrupted while reading response.", 502);
  }

  let result: any;
  try {
    result = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new PeerRpcError("invalid_response", "Peer bridge returned invalid JSON.", 502);
  }

  if ("status" in req) {
    if (!Array.isArray(result.result?.tools)) {
      throw new PeerRpcError("invalid_response", "Peer bridge returned an invalid tool list.", 502);
    }
    return { version, tools: result.result.tools.map((t: any) => t.name) };
  }
  return result;
}
