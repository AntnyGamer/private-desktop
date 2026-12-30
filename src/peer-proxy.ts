// This process runs as the authenticated SSH user on the target PC.
import { lstat, readFile } from "node:fs/promises";
import { descriptor, unprotect } from "./peer.ts";
import { forwardToBridge, PEER_MAX_REQUEST_BYTES, peerRpcSchema, PeerRpcError } from "./peer-rpc.ts";
import { z } from "zod";
import pkg from "../package.json" with { type: "json" };

const endpointSchema = z.strictObject({
  url: z.string().regex(/^http:\/\/127\.0\.0\.1:[0-9]{1,5}\/mcp$/),
  secret: z.string().regex(/^[A-Za-z0-9_-]{43}$/)
});

try {
  process.stdin.setEncoding("utf8");
  let input = "";
  for await (const chunk of process.stdin) {
    input += chunk;
    if (Buffer.byteLength(input) > PEER_MAX_REQUEST_BYTES) {
      throw new PeerRpcError("request_too_large", "Request exceeded the size limit.");
    }
  }
  let req;
  try {
    req = peerRpcSchema.parse(JSON.parse(input));
  } catch {
    throw new PeerRpcError("invalid_request", "Invalid peer request.");
  }

  let rawDescriptor: string;
  try {
    const st = await lstat(descriptor);
    if (!st.isFile() || st.isSymbolicLink() || st.size > 32768) {
      throw new PeerRpcError("peer_auth_failed", "Peer endpoint file is invalid.");
    }
    rawDescriptor = await readFile(descriptor, "utf8");
  } catch (err: any) {
    if (err instanceof PeerRpcError) throw err;
    if (err?.code === "ENOENT") {
      throw new PeerRpcError("peer_not_running", "Peer launcher is not running on this PC.");
    }
    throw err;
  }

  let endpoint;
  try {
    endpoint = endpointSchema.parse(JSON.parse(await unprotect(rawDescriptor, AbortSignal.timeout(3000))));
  } catch {
    throw new PeerRpcError("peer_auth_failed", "Could not unlock the local peer endpoint.");
  }

  const output = await forwardToBridge(endpoint, req, pkg.version, AbortSignal.timeout(90_000));
  console.log(JSON.stringify(output));
} catch (err) {
  const code = err instanceof PeerRpcError ? err.code : "peer_unavailable";
  const error = err instanceof PeerRpcError ? err.message : "Peer not running, refused, or request unavailable.";
  console.log(JSON.stringify({ code, error }));
  process.exitCode = 1;
}
