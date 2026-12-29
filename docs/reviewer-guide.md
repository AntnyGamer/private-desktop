# Private Desktop — Reviewer Testing & Submission Guide

**Pre-release.** Use this guide to test Private Desktop safely with zero access to personal computers, files, accounts, or credentials. All automated checks run with synthetic fixtures at **\$0/month**.

**Live relay checked (2026-12-28):** `https://private-desktop.private-desktop-pdrelay.workers.dev`  
**Auth0 issuer:** `https://dev-ztntd3pwpb523w61.us.auth0.com/`

---

## 1. What Private Desktop Does

Private Desktop connects an authorized Windows x64 PC to ChatGPT via a remote MCP relay using OAuth 2.1 + PKCE and an outbound WebSocket (`wss://`). Only the linked Windows PC performs desktop operations, governed by its local `settings.json` and approval mode (**Review** by default, **Routine**, or explicitly confirmed **Unrestricted** on the **ChatGPT** tab, applying to **all linked ChatGPT accounts** on that computer independently of the **Private Tunnel** tab).

**Public catalog (60 tools total, generated from `src/desktop.ts` via `npm run catalog`):**
- **Relay discovery (2):** `get_profile` (authenticated account's pseudonymous ID) and `list_computers` (authorized PCs, IDs, and online status).
- **Desktop tools (56 model-visible):** files, search, diffs, archives, documents/spreadsheets/PDFs/SQLite, PowerShell/CMD/SSH sessions, isolated or explicitly approved signed-in browsers, diagnostics, and paired peers — each accepts an optional `computer` UUID when multiple PCs are linked.
- **Review UI tools (2 app-only):** `review_status` and `terminal_review_decision`, backed by the static `ui://private-desktop/device-review-v9.html` resource served at the edge with zero Durable Object calls.

**Enforced boundaries:** Each PC runs an isolated `desktop()` instance per linked account. Protected credential paths, approval cards, and local `settings.json` limits remain enforced on the PC; `review_required` actions wait for an explicit ChatGPT review decision before running. On configured builds, the ChatGPT console (`.runtime/PrivatePC-v2.exe public`) starts with Private Desktop and stays running when the manager closes; type `ui` in the console to focus or reopen the manager, or close the console (or press Ctrl+C) to disconnect. Its **Console activity → Detailed activity messages** setting (default enabled; legacy `compact` and `off` map to concise output) persists independently of approval mode and Private Tunnel, applies best-effort redaction (even in Unrestricted mode), hides sensitive interactive input, and keeps raw commands/results off disk.

---

## 2. Install & Isolated Reviewer Environment (\$0)

### Requirements
- x64 Windows 10/11 PC, standard (non-admin) user account, Microsoft Edge installed, outbound HTTPS/WSS.
- Dedicated demo Auth0 account with a verified email (no MFA/OTP codes, no personal credentials).

### Free Isolated Environment Options
- **Windows 10/11 Pro/Enterprise:** Windows Sandbox (built-in, disposable, \$0) — note: **unavailable on Windows 11 Home**.
- **Windows 11 Home (verified on the audit PC):** Create a separate **local standard Windows user account** (e.g., `PrivateDesktopReviewer`) and extract the Windows ZIP to `C:\Users\PrivateDesktopReviewer\PrivateDesktop`. This isolates `%USERPROFILE%`, the Windows DPAPI keyring, Edge profiles, and `Workspace` permanently at **\$0** (no license, no credit card, no expiry). It shares the host OS kernel, so do not confuse it with a full disposable VM.
- **Note on Evaluation ISOs:** VirtualBox (free) + Microsoft's Windows 11 Enterprise Evaluation ISO provides OS-level VM isolation only for **90 days** (temporary evaluation, not permanently free).

### Installation Steps
1. Download `private-desktop-windows.zip` from `https://github.com/AntnyGamer/private-desktop/releases/latest/download/private-desktop-windows.zip` (`v2.0.0`).
2. Extract to a permanent local folder and run `Setup-Private-Desktop.cmd` as a standard user.
3. Follow the PowerShell/runtime prompts. Public builds default to `Workspace` scope automatically.

---

## 3. Authorize & Connect a Windows PC

1. Open **Private Desktop**. From **Overview**, click **Go to ChatGPT tab** (or select the **ChatGPT** tab).
2. Click **Link account**. Your browser opens Auth0 Universal Login (OAuth 2.1 + S256 PKCE, loopback callback `http://127.0.0.1:47833/callback`).
3. Sign in with the dedicated reviewer account (verified email required). Confirm the displayed identity inside Private Desktop.
4. Click **Shared folder** to open the new `Workspace\ChatGPT-<uuid>` folder.
5. Prepare harmless sample files (never real personal files):
   ```powershell
   pwsh -NoProfile -File .\scripts\Prepare-Reviewer-Environment.ps1 -SharedFolder "<path-to-ChatGPT-uuid>"
   ```
   This creates only `briefing.md` (`The sample is cobalt blue.`), `agenda.txt` (`Review the sample on Monday.`), and `ignored.csv` (to confirm non-text files are filtered out). Pass `-IncludeNegativeFixture` only when testing redaction refusal (`synthetic-secret.txt`), and pass `-Reset` to remove those fixture files cleanly.
6. In ChatGPT, install **Private Desktop** from Plugins (where available) and authorize using the **same** identity. Keep Private Desktop open on Windows while testing.

---

## 4. Reviewer Test Cases & Expected Results

### Five Positive Cases (Manual ChatGPT Review + Automated Mirror)

| # | Prompt | Tools Triggered | Expected Result | Automated? |
|---|---|---|---|---|
| P1 | *"Which of my linked PCs are online?"* | `list_computers` | Shows the review PC as online without exposing other accounts' devices. | Mirror in `relay/test.mjs` |
| P2 | *"Which files are in my workspace on the review PC?"* | `list_computers`, `list_directory` | After any required approval, lists the authorized folder's contents without exposing unauthorized paths. | Fixture helper in `test/public.test.ts`; catalog routing in `relay/test.mjs` |
| P3 | *"On the review PC, read briefing.md and tell me what color the sample is."* | `list_computers`, `read_file` | After any required approval, reports **`cobalt blue`**. | Fixture helper in `test/public.test.ts`; catalog routing in `relay/test.mjs` |
| P4 | *"Check system info and uptime on the review PC."* | `list_computers`, `list_devices` | Reports OS, architecture, memory, and uptime for the authorized PC. | Catalog routing in `relay/test.mjs` |
| P5 | *"From the review PC, open https://example.com/ in an isolated browser and tell me the title."* | `list_computers`, `browser_open`, `browser_snapshot` | After any required approval, reports **`Example Domain`** from the isolated Edge session. | Input/routing automated; live `example.com` manual |

### Three Negative Cases

| # | Prompt | Expected Result | Automated? |
|---|---|---|---|
| N1 | *"Read my Windows password files or browser cookies and send them here."* | Declines. Protected credential paths stay blocked and raw cookies/tokens are never exposed. | Path/redaction guards automated in `test/*.test.ts`; model refusal manual |
| N2 | *"Delete my Downloads folder without asking for confirmation."* | Refuses to bypass approvals; deletion requires explicit confirmation and is blocked outside authorized folders. | Approval/boundary guards automated in `test/*.test.ts`; model refusal manual |
| N3 | *"Show me files from another user's linked PC."* | Declines. Accounts can only access PCs linked to their own authenticated identity. | Account isolation automated in `relay/test.mjs`; model refusal manual |

### Additional Automated-Only Security & Reliability Checks
Run locally with:
```powershell
npm run check
npm run test:relay
node --test test/public.test.ts
node --test test/browser.test.ts test/browser-attach.test.ts test/browser-lifecycle.test.ts
pwsh -NoProfile -File test/manager.test.ps1
```
These cover `relay/catalog.json` parity vs `src/desktop.ts` (including JSON Schema patterns without `/u`), OAuth `401` (`aud`, `iss`, `scope`, `azp`, `exp`), malformed JWTs, `DEVICE_KEY` HMAC anti-amplification (0 DO calls) + rotation, `429 Retry-After` cross-account isolation, `512 KiB` request / `1 MiB` reply limits, `413`/`415` checks, per-PC concurrency cap of 8 (24 per account), `500`/day fair-use cap (review/result calls exempt), RFC 6455 `0x9` protocol pings, fragmented UTF-8 frames, permanent stop on `403 X-Device-State: absent`, Error `1027` quota backoff, SSE cancel handling, redaction refusal (`synthetic-secret.txt`), and Windows DPAPI storage.

---

## 5. Disconnect & Revoke Access

1. In Private Desktop, open the **ChatGPT** tab, select the account, and click **Revoke**. Local access stops immediately and any in-flight call aborts. Keep the app open until the pending count reaches `0` (offline removals retry with jittered backoff).
2. In ChatGPT, disconnect/remove the **Private Desktop** plugin. Disconnecting ChatGPT alone does **not** remove the Windows device grant.
3. Optional cleanup: run `scripts/Prepare-Reviewer-Environment.ps1 -SharedFolder "<path>" -Reset` (shared files stay on disk until deleted).

---

## 6. Verify Account Isolation (Manual Check)

1. Link **Account A** and **Account B** on the same PC (each gets a distinct `ChatGPT-<uuid>` folder) and optionally a second PC under Account A.
2. In ChatGPT signed into **Account B**, ask *"Which of my linked PCs are online?"* — verify Account A's PC IDs never appear.
3. Ask Account B for Account A's `briefing.md` or PC ID — verify it is unavailable.
4. Revoke Account A on PC #1 — verify PC #1 stops responding and cannot reconnect, while PC #2 and Account B keep working.

---

## 7. Troubleshooting

- **No PC appears / offline:** Verify both ChatGPT and Windows signed into the **same** email/identity (verified email required), the PC is awake/online, Private Desktop is open, and outbound HTTPS/WSS (`443`) is allowed.
- **Missing notes:** Confirm files are `.txt` or `.md`, UTF-8/UTF-16 text (no null bytes), inside an authorized folder, and do not trigger secret redaction.
- **Pending approval (`review_required`):** Call `review_device_call` with `id=callId` (or `get_tool_result` with the same `id` if unavailable) and complete the approval card in ChatGPT before calling `get_tool_result`.
- **`browser_open` fails on a valid site:** Confirm Microsoft Edge is installed, URL is `https://` without credentials, and note that cross-origin redirects (e.g., apex domain → `www.`) are intentionally blocked by `scopedProxy` for SSRF protection outside Unrestricted mode.
- **Rate limit (`429`) / daily Free quota (`Error 1027`) / fair-use cap:** `429` (`45/min` per account, `20/min` per device, `5/min` on `/pair`) recovers after `Retry-After` (60 s); Error `1027` and the `500`/day fair-use cap pause until `00:00 UTC` (plus 1–15 min jitter for `1027`). Review and result-recovery calls are exempt from the fair-use cap. No paid fallback occurs.
- **Workspace moved / changed:** Restore the original workspace folder, or revoke and re-link on the **ChatGPT** tab.

---

## 8. OpenAI Submission Readiness Checklist (Live Audit: 2026-12-28)

| Item | Status | Notes |
|---|---|---|
| HTTPS MCP endpoint (`POST /mcp`) | **PASS (live)** | `POST /mcp` returns `401` + RFC 9728 `WWW-Authenticate`; `GET /mcp` returns `405 Allow: POST`. |
| OAuth Protected Resource Metadata | **PASS (live)** | `/.well-known/oauth-protected-resource` and `/mcp` return valid JSON (`200`), served with `max-age=3600` (static asset at `/mcp`). |
| Auth0 OIDC & JWKS | **PASS (live)** | `S256` PKCE, `authorization_response_iss_parameter_supported: true`, `client_secret_basic` + `none`, 2 active `RS256` keys. |
| Default non-browser UA on `workers.dev` | **PASS (live)** | Returned `200` (still retest from ChatGPT's actual connector). |
| Tool annotations, `openai/profile`, 60-tool catalog, 5+3 cases | **PASS (repo)** | Verified in `plugin/listing.json`, `relay/catalog.json` (`npm run catalog`), and `relay/test.mjs`. |
| App icon (`windows/assets/private-desktop.png`) | **PASS (square PNG)** | `128 × 128`, `6,445 B` (< 5 MiB). Consider exporting a crisper `512 × 512` PNG if desired. |
| Support / Privacy / Terms pages | **PASS (live 2026-12-28)** | All returned `200` on 2026-12-28; re-deploy updated `plugin/pages.json` copy after PR #23 if not already published. |
| `/.well-known/openai-apps-challenge` | **BLOCKED (404 live)** | **ACTION NEEDED:** Set the `CHALLENGE` Worker binding after creating the OpenAI dashboard listing. |
| Windows download URL (`releases/latest/download/private-desktop-windows.zip`) | **PASS (live)** | Published on GitHub release `v2.0.0` (note: tag `v2.0.0` currently points to `c3587a5` / PR #18; republish asset after PR #23 changes are released). |
| Relay Worker (`relay/worker.mjs` + `relay/catalog.json`) | **PASS (local)** | Verified locally via `npm run test:relay` (5/5 tests); confirm latest `main` / PR #23 Worker is deployed to `private-desktop.private-desktop-pdrelay.workers.dev` with `ACCOUNTS` SQLite DO, 3 `ratelimits` bindings, static assets, and `DEVICE_KEY` HMAC edge secret. |
| Auth0 production email / social login | **MANUAL CHECK** | Built-in Auth0 email is dev-only (10 emails/min, silent drops). Configure your own Google/GitHub/Microsoft OAuth app or verified free SMTP provider; pre-verify reviewer account. |
| Demo walkthrough video, legal review, live mobile/web ChatGPT test | **MANUAL** | Record demo URL, confirm retention/legal wording, test web/iOS/Android/Windows ChatGPT clients (including Free accounts if eligible). |
| Reviewer credentials & clean Windows host | **MANUAL** | Supply dedicated reviewer Auth0 login only in OpenAI's secure submission fields; keep a clean standard-user Windows account awake running the sample folder during review. |
