// The manager owns this process and its stdin. No dependency on the private tunnel.
import { mkdir, readFile } from "node:fs/promises";
import { hostname } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { z } from "zod";
import { base, root, file, closeGuardPool } from "./local.ts";
import { protect, unprotect, atomicWriteText } from "./peer.ts";
import { authorization, credential, maintainLink, userAgent } from "./public-link.ts";
import { login } from "./public-login.ts";
import { folderFor, perform } from "./public-actions.ts";

const config = z.object({
  ORIGIN: z.string().regex(/^https:\/\/[a-z0-9.-]+$/),
  ISSUER: z.string().regex(/^https:\/\/[a-z0-9.-]+\/$/),
  WINDOWS_CLIENT: z.string().regex(/^[a-zA-Z0-9_-]+$/)
});
const { ORIGIN, ISSUER, WINDOWS_CLIENT } = config.parse(
  JSON.parse(await readFile(join(base, "src", "public-release.json"), "utf8")));
const record = credential.extend({
  email: z.email(), origin: z.string(), issuer: z.string(), workspace: z.string(), revoked: z.boolean()
});
type Link = z.infer<typeof record>;
const store = join(base, ".runtime", "chatgpt.dpapi");
let links: Link[] = [];
try {
  const encrypted = await readFile(store, "utf8");
  links = z.array(record).max(12).parse(JSON.parse(await unprotect(encrypted, AbortSignal.timeout(5000))));
} catch (e: any) {
  if (e?.code !== "ENOENT") throw e;
}

async function save(next: Link[]) {
  const encrypted = await protect(JSON.stringify(next), AbortSignal.timeout(5000));
  if (encrypted.length > 16384) throw new Error("Too many connections for the Windows credential store");
  await atomicWriteText(store, encrypted);
  links = next;
}

const active = new Map<string, AbortController>();
const online = new Set<string>();
const send = (value: object) => process.stdout.write(JSON.stringify(value) + "\n");
function status() {
  const visible = links.filter(link => !link.revoked);
  send({
    ids: visible.map(link => link.id),
    labels: visible.map(link => link.email + (online.has(link.id) ? " (online)" : " (offline)")),
    pending: links.length - visible.length,
    workspace: root
  });
}

function connect(link: Link) {
  // Never forward a saved device secret to a different deployment after an update.
  if (link.revoked || link.workspace !== root || link.origin !== ORIGIN || link.issuer !== ISSUER) return;
  const control = new AbortController();
  active.set(link.id, control);
  void maintainLink(ORIGIN, link, control.signal, async (call, signal) => {
    // Idle guards would look like an active private session to the manager.
    try { return await perform(call, signal); } finally { closeGuardPool(); }
  }, connected => {
    if (connected) online.add(link.id); else online.delete(link.id);
    status();
  });
}

async function purge() {
  for (const link of links) {
    if (!link.revoked || link.origin !== ORIGIN) continue;
    const response = await fetch(ORIGIN + "/revoke", {
      method: "POST", headers: { "User-Agent": userAgent, Authorization: authorization(link) }, redirect: "error",
      signal: AbortSignal.timeout(7000)
    }).catch(() => null);
    if (response?.ok || (response?.status === 403 && response.headers.get("X-Device-State") === "absent"))
      await save(links.filter(other => other !== link));
  }
  status();
}

let waiting: Awaited<ReturnType<typeof login>> | undefined;
let signingIn = false;
function signIn() {
  if (signingIn || waiting) return;
  signingIn = true;
  void login(ORIGIN, ISSUER, WINDOWS_CLIENT, url => send({ open: url })).then(user => {
    if (links.some(link => link.account === user.account && !link.revoked)) {
      send({ error: "This account is already linked." });
      return;
    }
    waiting = user;
    send({ confirm: user.email });
    setTimeout(() => { if (waiting === user) waiting = undefined; }, 90000).unref();
  }).catch(() => send({ error: "Sign-in failed. Verify your email and try again." }))
    .finally(() => { signingIn = false; });
}

async function action(line: string) {
  if (line === "add") return signIn();
  if (line === "cancel") { waiting = undefined; return; }
  if (line === "approve") {
    const user = waiting;
    waiting = undefined;
    if (!user || links.length >= 12) throw new Error();
    const response = await fetch(ORIGIN + "/pair", {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(12000),
      headers: { "User-Agent": userAgent, Authorization: user.Authorization, "X-Computer-Name": hostname() }
    });
    if (!response.ok) throw new Error();
    const grant = credential.parse(await response.json());
    const link = { ...grant, email: user.email, origin: ORIGIN, issuer: ISSUER, workspace: root, revoked: false };
    try {
      if (grant.account !== user.account) throw new Error();
      await mkdir(file(folderFor(link.id), true));
      await save([...links, link]);
    } catch (e) {
      await fetch(ORIGIN + "/revoke", { method: "POST", redirect: "error",
        signal: AbortSignal.timeout(7000), headers: { "User-Agent": userAgent, Authorization: authorization(link) } }).catch(() => {});
      throw e;
    }
    connect(link);
    status();
    return;
  }
  const link = links.find(item => item.id === line && !item.revoked);
  if (!link) return;
  active.get(link.id)?.abort();
  active.delete(link.id);
  await save(links.map(item => item === link ? { ...item, revoked: true } : item));
  status();
  await purge();
}

let queue = Promise.resolve();
function serialize(task: () => Promise<void>) {
  queue = queue.then(task).catch(() => {
    send({ error: "Could not save the connection change. Check the network and local installation before reopening." });
  });
}
const manager = createInterface({ input: process.stdin });
manager.on("close", () => {
  for (const control of active.values()) control.abort();
  void queue.finally(() => process.exit());
});
manager.on("line", line => serialize(() => action(line)));
for (const link of links) connect(link);
status();
if (links.some(link => link.revoked)) serialize(purge);
setInterval(() => { if (links.some(link => link.revoked)) serialize(purge); }, 60000);
