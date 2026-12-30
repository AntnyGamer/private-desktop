// This process runs as the authenticated SSH user on the target PC.
import { descriptor, readProtectedJson } from "./peer.ts";
import { forwardToBridge, PEER_MAX_REQUEST_BYTES, peerRpcSchema, PeerRpcError, readBoundedUtf8 } from "./peer-rpc.ts";
import { z } from "zod";
import pkg from "../package.json" with { type: "json" };

const endpointSchema = z.strictObject({
  url: z.string().regex(/^http:\/\/127\.0\.0\.1:[0-9]{1,5}\/mcp$/),
  secret: z.string().regex(/^[A-Za-z0-9_-]{43}$/)
});

try {
  const input = await readBoundedUtf8(process.stdin, PEER_MAX_REQUEST_BYTES, () => new PeerRpcError("request_too_large", "Request exceeded the size limit."));
  let req;
  try {
    req = peerRpcSchema.parse(JSON.parse(input));
  } catch {
    throw new PeerRpcError("invalid_request", "Invalid peer request.");
  }

  let endpoint;
  try {
    endpoint = endpointSchema.parse(await readProtectedJson(descriptor, AbortSignal.timeout(3000)));
  } catch (err: any) {
    if (err?.code === "ENOENT") {
      throw new PeerRpcError("peer_not_running", "Peer launcher is not running on this PC.");
    }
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
