import { createServer } from "node:http";
import { randomBytes, createHash } from "node:crypto";
import { once } from "node:events";
import { z } from "zod";
import { sha256Hex } from "./runtime-config.ts";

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
    const url = new URL(req.url, redirect_uri);
    const value = url.searchParams.get("code");
    if (req.method !== "GET" || req.headers.host !== "127.0.0.1:47833" ||
        url.origin + url.pathname !== redirect_uri || url.searchParams.get("state") !== state ||
        (url.searchParams.has("iss") && url.searchParams.get("iss") !== issuer)) {
      res.writeHead(400).end();
      return;
    }
    res.writeHead(200, { "Cache-Control": "no-store", "Content-Type": "text/plain", "Referrer-Policy": "no-referrer" });
    res.end("Return to Private Desktop to finish. You can close this tab.");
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
