import { createServer } from "node:http";
import { randomBytes, createHash } from "node:crypto";
import { once } from "node:events";
import { z } from "zod";
import { sha256Hex } from "./runtime-config.ts";

function callbackPage(ok: boolean) {
  const title = ok ? "Return to Private Desktop" : "Sign-in cancelled";
  const heading = ok ? "You're signed in" : "Sign-in cancelled";
  const body = ok
    ? "Return to <strong>Private Desktop</strong> to confirm linking this PC. You can close this tab."
    : "No changes were made. Return to <strong>Private Desktop</strong> to try again, or close this tab.";
  const accent = ok ? "#059669" : "#d97706";
  const soft = ok ? "#ecfdf5" : "#fffbeb";
  const icon = ok
    ? `<path d="M9 12.5l2 2 4.5-4.5" fill="none" stroke="${accent}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>`
    : `<path d="M12 8v5m0 3.2h.01" fill="none" stroke="${accent}" stroke-width="2.2" stroke-linecap="round"/>`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} - Private Desktop</title>
<style>
:root{color-scheme:light dark;--bg:#f3f5f9;--card:#fff;--border:#e2e8f0;--ink:#0f172a;--muted:#475569;--shadow:0 12px 32px rgba(15,23,42,.08)}
@media (prefers-color-scheme:dark){:root{--bg:#0b1220;--card:#111a2e;--border:#24324d;--ink:#f1f5f9;--muted:#94a3b8;--shadow:0 16px 40px rgba(0,0,0,.45)}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--ink)}
main{width:100%;max-width:420px;background:var(--card);border:1px solid var(--border);border-radius:16px;padding:32px 28px;text-align:center;box-shadow:var(--shadow)}
.badge{width:56px;height:56px;border-radius:999px;background:${soft};display:grid;place-items:center;margin:0 auto 18px}
@media (prefers-color-scheme:dark){.badge{background:rgba(255,255,255,.06)}}
h1{margin:0 0 8px;font-size:1.35rem;font-weight:700;letter-spacing:-.01em}
p{margin:0;color:var(--muted);font-size:.96rem}
.brand{margin-top:22px;padding-top:16px;border-top:1px solid var(--border);font-size:.82rem;color:var(--muted);font-weight:600;letter-spacing:.02em}
</style></head><body><main>
<div class="badge"><svg width="28" height="28" viewBox="0 0 24 24" aria-hidden="true">${icon}</svg></div>
<h1>${heading}</h1>
<p>${body}</p>
<div class="brand">Private Desktop</div>
</main></body></html>`;
}

// Native OAuth client. Only the random authorization code comes back over loopback.
// The Windows refresh path uses a revocable device grant, never an OAuth refresh token.
export async function login(origin: string, issuer: string, client_id: string, open: (url: string) => void) {
  const state = randomBytes(32).toString("base64url");
  const code_verifier = randomBytes(32).toString("base64url");
  const code_challenge = createHash("sha256").update(code_verifier).digest("base64url");
  const redirect_uri = "http://127.0.0.1:47833/callback";
  const abort = new AbortController();
  const timeout = setTimeout(() => abort.abort(new DOMException("Login timed out", "TimeoutError")), 180000);
  timeout.unref();
  const signal = abort.signal;
  const code = Promise.withResolvers<string>();
  const server = createServer((req, res) => {
    if (!req.url?.startsWith("/callback?")) { res.writeHead(400).end(); return; }
    let url: URL;
    try { url = new URL(req.url, redirect_uri); } catch { res.writeHead(400).end(); return; }
    const value = url.searchParams.get("code");
    if (req.method !== "GET" || req.headers.host !== "127.0.0.1:47833" ||
        url.origin + url.pathname !== redirect_uri || url.searchParams.get("state") !== state ||
        (url.searchParams.has("iss") && url.searchParams.get("iss") !== issuer)) {
      res.writeHead(400).end();
      return;
    }
    res.writeHead(200, {
      "Cache-Control": "no-store",
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer"
    });
    res.end(callbackPage(!!value));
    if (value) code.resolve(value);
    else code.reject(new Error("Login cancelled"));
  });
  const audience = origin + "/mcp";
  const onAbort = () => code.reject(signal.reason);
  try {
    let authorizationCode;
    try {
      server.listen(47833, "127.0.0.1");
      await once(server, "listening");
      open(issuer + "authorize?" + new URLSearchParams({
        client_id, redirect_uri, scope: "openid email desktop:pair", audience, response_type: "code",
        state, code_challenge, code_challenge_method: "S256", prompt: "login"
      }));
      signal.addEventListener("abort", onAbort, { once: true });
      authorizationCode = await code.promise;
    } finally {
      signal.removeEventListener("abort", onAbort);
      server.close();
      server.closeIdleConnections();
    }
    const token = await fetch(issuer + "oauth/token", {
      method: "POST", signal, redirect: "error",
      body: new URLSearchParams({ grant_type: "authorization_code", code: authorizationCode, code_verifier, client_id, redirect_uri })
    });
    if (!token.ok) {
      void token.body?.cancel().catch(() => {});
      throw new Error("Login failed");
    }
    const { access_token } = z.object({ access_token: z.string().min(1) }).parse(await token.json());
    const Authorization = "Bearer " + access_token;
    const user = await fetch(issuer + "userinfo", { headers: { Authorization }, signal, redirect: "error" });
    if (!user.ok) {
      void user.body?.cancel().catch(() => {});
      throw new Error("Login failed");
    }
    const { email, sub } = z.object({
      email: z.email().max(254), email_verified: z.literal(true), sub: z.string().min(1)
    }).parse(await user.json());
    const account = sha256Hex(JSON.stringify([issuer, sub]));
    return { Authorization, email, account };
  } finally {
    clearTimeout(timeout);
  }
}
