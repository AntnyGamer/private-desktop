import { z } from "zod";

// Keep this module self-contained (zod only): build scripts embed it in the
// Windows manager executable and run it standalone with node --eval.
export const MAX_PEERS = 32;

const idSchema = z.string().trim().regex(/^[A-Za-z0-9_-]{1,40}$/).refine(v => v.toLowerCase() !== "local");
const nameSchema = z.string().trim().min(1).max(80).regex(/^[^\x00-\x1f]+$/);
const certPinSchema = z.string().trim().regex(/^[A-Za-z0-9_-]{43}$/);

function isValidHostToken(host: string): boolean {
  if (!host || host.length > 253 || host.startsWith("-") || host.endsWith("-")) return false;
  if (/[\x00-\x20\x7f\\/?#@;'"`$&|<>^*()]/.test(host)) return false;
  if (host.startsWith("[") && host.endsWith("]")) {
    const inner = host.slice(1, -1);
    return /^[0-9A-Fa-f:%._-]{2,64}$/.test(inner) && inner.includes(":");
  }
  return /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(host);
}

function isValidUserToken(user: string): boolean {
  if (!user || user.length > 64 || user.startsWith("-")) return false;
  return /^[A-Za-z0-9._+\\-]{1,64}$/.test(user);
}

export interface ParsedSshTarget {
  target: string;
  user?: string;
  host: string;
  port?: number;
  displayHost: string;
}

export function parseSshTarget(raw: string): ParsedSshTarget {
  let value = raw.trim();
  if (!value || value.length > 260) throw new Error("Enter a valid SSH host or alias.");
  if (value.startsWith("-") || /[\x00-\x20\x7f;'"`$&|<>^*()/?#]/.test(value)) {
    throw new Error("SSH host contains unsupported characters.");
  }
  let user: string | undefined;
  const at = value.lastIndexOf("@");
  if (at >= 0) {
    user = value.slice(0, at);
    value = value.slice(at + 1);
    if (!isValidUserToken(user)) throw new Error("Invalid SSH username.");
  }

  let host = value;
  let port: number | undefined;
  if (value.startsWith("[")) {
    const close = value.indexOf("]");
    if (close < 0) throw new Error("Invalid IPv6 SSH address.");
    host = value.slice(0, close + 1);
    const rest = value.slice(close + 1);
    if (rest) {
      if (!/^:([1-9][0-9]{0,4})$/.test(rest)) throw new Error("Invalid SSH port.");
      port = Number(rest.slice(1));
      if (port < 1 || port > 65535) throw new Error("SSH port must be between 1 and 65535.");
    }
  } else {
    const firstColon = value.indexOf(":");
    const lastColon = value.lastIndexOf(":");
    if (firstColon >= 0) {
      if (firstColon !== lastColon) throw new Error("Wrap IPv6 addresses in brackets, e.g. [::1].");
      const portText = value.slice(lastColon + 1);
      if (!/^[1-9][0-9]{0,4}$/.test(portText)) throw new Error("Invalid SSH port.");
      port = Number(portText);
      if (port < 1 || port > 65535) throw new Error("SSH port must be between 1 and 65535.");
      host = value.slice(0, lastColon);
    }
  }

  if (!isValidHostToken(host)) throw new Error("Invalid SSH host or alias.");
  const targetHost = host.startsWith("[") ? host.slice(1, -1) : host;
  const target = user ? user + "@" + targetHost : targetHost;
  const displayHost = (user ? user + "@" : "") + host + (port ? ":" + port : "");
  return { target, ...(user ? { user } : {}), host: targetHost, ...(port ? { port } : {}), displayHost };
}

export function parseEndpoint(raw: string): { host: string; port: number } | null {
  const value = raw.trim();
  if (!value || value.length > 265) return null;
  if (value.startsWith("[")) {
    const match = /^\[([0-9A-Fa-f:]{2,64})\]:([1-9][0-9]{0,4})$/.exec(value);
    if (!match) return null;
    const port = Number(match[2]);
    return port >= 1 && port <= 65535 ? { host: match[1]!, port } : null;
  }
  const colon = value.lastIndexOf(":");
  if (colon <= 0 || value.indexOf(":") !== colon) return null;
  const host = value.slice(0, colon);
  const portText = value.slice(colon + 1);
  if (!/^[1-9][0-9]{0,4}$/.test(portText)) return null;
  const port = Number(portText);
  return port >= 1 && port <= 65535 && isValidHostToken(host) ? { host, port } : null;
}

export function isValidEndpoint(raw: string): boolean {
  return parseEndpoint(raw) !== null;
}

export function isSafeInstallPath(v: string): boolean {
  if (v.length > 260) return false;
  if (!/^[A-Za-z]:\/[A-Za-z0-9._ ()+@,\u00C0-\u024F/-]+$/.test(v)) return false;
  const parts = v.slice(3).split("/");
  return parts.every(part => part.length > 0 && part !== "." && part !== ".." && !/[. ]$/.test(part));
}

const installSchema = z.string().transform(v => {
  const trimmed = v.trim().replaceAll("\\", "/").replace(/\/+$/, "");
  return trimmed;
}).pipe(
  z.string().refine(v => v === "" || isSafeInstallPath(v), "Invalid Windows installation folder.")
);

const sshPeerSchema = z.strictObject({
  id: idSchema,
  name: nameSchema,
  transport: z.literal("ssh").optional(),
  host: z.string().trim().refine(v => {
    try { parseSshTarget(v); return true; } catch { return false; }
  }, "Invalid SSH host or alias."),
  install: installSchema.optional()
}).transform((peer): { id: string; name: string; transport?: "ssh"; host: string; install?: string } => {
  if (peer.install === "" || peer.install === undefined) {
    const { install: _, ...rest } = peer;
    return rest;
  }
  return peer;
});

const directPeerSchema = z.strictObject({
  id: idSchema,
  name: nameSchema,
  transport: z.literal("direct"),
  endpoints: z.array(z.string().trim().refine(isValidEndpoint, "Invalid peer endpoint.")).min(1).max(8),
  certPin: certPinSchema,
  controllerId: z.string().trim().regex(/^[A-Za-z0-9_-]{1,64}$/).optional()
});

const peerSchema = z.union([directPeerSchema, sshPeerSchema]);

export type SshPeer = z.infer<typeof sshPeerSchema>;
export type DirectPeer = z.infer<typeof directPeerSchema>;
export type Peer = z.infer<typeof peerSchema>;

export function isDirectPeer(peer: Peer): peer is DirectPeer {
  return peer.transport === "direct";
}

export function parsePeers(value: unknown): Peer[] {
  const list = z.array(peerSchema).max(MAX_PEERS).parse(value);
  if (new Set(list.map(x => x.id.toLowerCase())).size !== list.length) {
    throw new Error("Duplicate device ID.");
  }
  return list;
}

export function suggestDeviceName(input: string): string {
  let clean = input.trim();
  if (!clean) return "Remote PC";
  const at = clean.lastIndexOf("@");
  if (at >= 0) clean = clean.slice(at + 1);
  if (clean.startsWith("[")) {
    const close = clean.indexOf("]");
    if (close > 0) clean = clean.slice(1, close);
  } else if (clean.indexOf(":") > 0 && clean.indexOf(":") === clean.lastIndexOf(":")) {
    clean = clean.slice(0, clean.lastIndexOf(":"));
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean) || clean.includes(":")) {
    return ("PC " + clean).slice(0, 80);
  }
  clean = clean.replace(/\.local$/i, "");
  clean = clean.replace(/[\x00-\x1f]/g, "").trim();
  if (!clean) return "Remote PC";
  if (/^[a-z0-9_-]+$/.test(clean) && !/^[A-Z0-9-]+$/.test(clean)) {
    const words = clean.split(/[-_]+/).filter(Boolean).map(w => {
      if (w.length <= 2) return w.toUpperCase();
      return w[0]!.toUpperCase() + w.slice(1);
    });
    if (words.length) return words.join(" ").slice(0, 80);
  }
  return clean.slice(0, 80);
}

export function generateDeviceId(name: string, existingIds: Iterable<string>): string {
  const used = new Set<string>(["local"]);
  for (const id of existingIds) used.add(id.toLowerCase());
  let slug = name.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^[-_]+|[-_]+$/g, "");
  if (!slug) slug = "device";
  if (slug.length > 32) slug = slug.slice(0, 32).replace(/[-_]+$/, "") || "device";
  if (!used.has(slug)) return slug;
  for (let suffix = 2; suffix < 1000; suffix++) {
    const candidate = slug + "-" + suffix;
    if (!used.has(candidate)) return candidate;
  }
  return "device-" + Date.now().toString(36).slice(-8);
}
