# Private Desktop for Windows

<img src="windows/assets/private-desktop.png" width="64" height="64" alt="Private Desktop icon">

Private Desktop is a local Windows MCP server connected to a private OpenAI tunnel. It manages authorized files, documents, archives, terminal sessions, system diagnostics, isolated Edge sessions and explicitly authorized existing Edge/Chrome/Brave tabs.

## Version 1.3.0

- Refresh the plugin after updating. Four consolidations and a new read-only `browser_wait` bring the model-visible catalog from 62 to 59 tools. Existing callers need to migrate to the new names and arguments.
- Browser actions report observed state, distinguish uncertain outcomes and prevent replay of a used reference after a timeout.
- Unused references survive same-page edits. Snapshots prioritize dialogs and menus, and dropdown selection checks the full option list.
- Native attachment detects a refreshed debugging endpoint during startup and distinguishes inactive endpoints from permission failures.
- Review cards distinguish permanent deletion from the Recycle Bin, list deletion and transfer targets and verify pending approvals before showing decision buttons.
- File reads preserve Unicode characters across pages. Large-file and search tails honor limits and return continuation cursors. Batched line reads honor `include_sha256`.
- Terminal waits distinguish old tail text from new output. Recent tool history skips its own lookups and pages backward with `offset`.

### Migrating to 1.3.0

Refresh **Plugins → Private Desktop → Tools** in ChatGPT and update any saved calls. The previous names have been removed.

| Previous call | Current call |
| --- | --- |
| `browser_click` | `browser_action` with an explicit `action` such as `click`, or an `actions` array for a batch |
| `browser_fill` | `browser_action` with `action=fill` and `value`. An empty value clears the field. |
| `system_info` | `list_devices` with `local_only=true`. Read `devices[0]`. Remote calls require this flag to prevent peer enumeration. |
| `process_info` | `list_processes` with `pid` alone. The result includes the identity and start time required by `kill_process`. |
| `get_capabilities` | `get_config` with `include_capabilities=true`. Read `capabilities` for supported features. Version, mode, folders and edit limits are on the main response. |

## Version 1.2.3

- **Windows UI:** Correct wrapped button-row measurement to eliminate excess card whitespace across all four tabs; rename the update button to Check for updates.
- **Terminal output:** Preserve complete Unicode characters in tail reads within the maximum output page size.
- **Maintenance:** Remove unused line-ending detection and redundant comments; refresh transitive npm dependencies and GitHub Actions.

## Version 1.2.2

- **Compact Windows UI:** Content-sized cards and header, tighter navigation and resource limits, and notification footer hidden when empty.
- **Tab rendering:** Composite native child painting, defer repaint until layout completes, and restore redraw even if layout fails.
- **Terminal output:** Preserve prompt-like text on intermediate output pages; separate update controls from advanced diagnostics and strengthen existing test assertions.

## Version 1.2.1

- **Faster startup & instant tab switching (Windows app):** Deferred layout across `PrivateDesktopManager` construction (holding `CardPanel`/`BufferedTable`/`BufferedTabPage`, updating wrap widths and mode visibility before releasing layout, and keeping inactive tabs `Settings`/`Advanced`/`Devices` suspended until first visit), cached GDI `Font` objects (`FontKey` cache), pre-clamped initial window height before `Show()`, overlapped `pwsh.exe` controller warmup during `OnLoad` on visible launches, and guarded `PillLabel.SetStyle` / `UpdateWrapWidths` against no-op work. Warm constructor + `Show` dropped from **3,432 ms → 781 ms** (**4.4× faster**; constructor alone **2,649 ms → 210 ms**, **12.6× faster**).
- **Faster server & console commands:** Removed `zod`, `local.ts`, `env.ts`, and duplicate `reg.exe query` from `src/pty-worker.ts` (reusing parent `process.env` and resolved shell path; cold worker imports **123.2 ms → 11.6 ms**, saving **~177 ms** per native ConPTY launch); hoisted `blockedTermsLower`, `execFileAsync`, and `knownRpcMethods`; replaced `sessions.list()` active-count allocations and multi-pass `get_usage_stats()` scans with direct loops; cached `results` byte lengths; capped prompt-wait tail slicing to 2,048 chars; skipped `JSON.stringify` under 15,000 chars; and replaced O(K×E) `readEnvCI()` fallbacks with a single lowercase lookup map in `getBaseSystemEnv()`. Server `--local` startup dropped **584 ms → 448 ms**.
- **UI height & rendering fixes:** Lowered default window size (`ClientSize 820×680`, clamped to ≤80% screen work-area height / ≤90% width via `ClampToScreenWorkArea()` → `836×644` on `1536×816` at 125% DPI) and eliminated tab-switch partial-render tearing via opaque card children, `BufferedTabPage`/`BufferedTable` double-buffering, `WM_SETREDRAW`, synchronous `RedrawWindow`, and per-tab layout-width caching (warm click switches: **16 ms** Settings, **28 ms** Advanced, **22 ms** Devices, **34 ms** Connection).

### Version 1.2.0

- **Modern Windows UI:** Fluent-inspired `Private Desktop.exe` manager with DWM rounded corners/caption blending, `Segoe UI Variable`/`Cascadia Mono` typography (with fallbacks), card layout, owner-drawn tabs with dirty dot, rounded focus-ring inputs, compact 4-column `Resource limits` grid, haloed status dot, version pill, modernized `DataGridView`, `Export report` button, High-Contrast fallback, and refreshed `terminal-review.html`.
- **Performance & reliability:** Single-handle BOM detection in `readText`, banded Myers diff trace, parallelized cross-directory `diffFiles`, SIMD `indexOf(10)` 256 KiB chunk seeking in `findLineStartBytes`, overlapped `file_info` batches, coalesced `Searches` notifications with timer cleanup, 1 MiB `trimSlack`, fast `redact()` pre-check, guarded helper/format-worker `stdin.write`, `runtime-config.ts` single-source paths/hashes, and `formats.py` / `public-url.py` hardening.
- **Audit upgrades (PD vs RDC):** Consolidated `read_image`/`render_pdf_page` into `read_file` (`render_page`, `page`) and `write_spreadsheet` into `write_file` and added `diff_files`, `archive_files`, `replace_in_files`, `remove_directory`, `read_sqlite`, and Recycle Bin support on `delete_file` (62 → 64 tools); added UTF-16LE/BE BOM text read/edit, fast O(tail) reverse seeking on large files, Myers `diff_files`, unified diff previews on `edit_files`, smarter `nearMatch()` diagnostics, water-filling `read_files` budget, `file_info` text `lineCount` and PDF/DOCX/Excel `formatInfo`, Office content search + `skipReasons` + negative search offset + `early_termination`, `.tar`/`.tar.gz`/`.tgz` + directory archiving (up to 1,000 files / 128 MiB), Excel `Sheet1!A1:C10`/row pagination/sub-range writes/auto-create sheets, DOCX outline/pretty XML/header-footer auto-edit, `public-url.py` gzip/deflate/PDF/image previews, `browser_click` `hover`/`press`, `browser_navigate` `history`, PNG/`full_page` screenshots, fixed `"Forgot password?"` link false-positives, per-stream terminal tails + `clean_output` + tightened `detectPrompt()`, `peer-direct.ts` pre-send failover + serialized `saveControllers` + IPv6 ULA/GUA detection + `routine` peer mode + 5-min peer capability cache, single-review `device_call`, `list_remote_tool_calls` filters, `--report` local redacted diagnostic ZIP, `src/runtime-config.ts`, and Windows GitHub Actions CI.

### Version 1.1.0

- **Browser automation:** Single-pass light + open Shadow DOM snapshots with `query`/`role`/`tag`/`editable` filters, live control values/states (passwords always masked), surrounding row/section context, duplicate-label disambiguation, and redacted body text outside Unrestricted mode.
- **Batching & recovery:** Ordered 1–20 step `browser_click` `actions` batches (`click`/`fill`/`select`/`check`/`uncheck`) with one approval card, exact-destination auto ref refresh, handle cleanup, full-length `fill`/`select` verification, optional `include_snapshot`, adaptive SPA navigation settling, sliding 20-minute idle / 4-hour max lifetime, and attached-tab auto-recovery without mutating replay.
- **Review & safety:** Updated review card previews (including batch browser steps, `hover`/`press`, `read_file` image/PDF previews, file writes/edits/moves, spreadsheets, and `.zip`/`.tar`/`.tar.gz`/`.tgz` archives), `.pyc`/`.pyd`/`.pyz`/`.class` executable binary exclusions, and accurate Unrestricted `get_config.shells` reporting.

See [CHANGELOG.md](docs/CHANGELOG.md) for previous releases.

Setup and launch entry points are in the repository root; operational scripts are in `scripts/`, documentation in `docs/`, server code in `src/`, and the Windows app in `windows/`.

## Usage notes

### Activity display

Detailed mode shows commands and operation results locally. Potentially sensitive commands are suppressed on a best-effort basis; long commands are truncated and interactive input is hidden. Uncheck **Settings → Activity display → Detailed activity messages** for compact logs. The change applies within a few seconds without reconnecting. Both modes save metadata only.

### Saving while connected

**Save settings** works on the Settings and Advanced tabs during a connection. Changes are validated and saved to disk immediately. Reconnect to load them. The app keeps the active session intact and rejects an outdated form if another process already changed the settings. Checking a box alone does not save it.

### Approvals in ChatGPT

Private Desktop requests decisions in ChatGPT. The Windows manager still controls the local security policy and connection. It has no approval destination setting. **Routine**, **Review**, **Unrestricted** and one-session **Trust** retain their separate policies.

After updating, open **Plugins → Private Desktop → Tools** in ChatGPT on the web and [refresh the existing plugin](https://developers.openai.com/plugins/deploy/connect-chatgpt). Verify that `review_device_call` and `cancel_review` appear in the tool list. Restarting the PC server alone can leave ChatGPT using older tool definitions. Start a new chat with Private Desktop selected. Keep the same plugin, tunnel and permissions.

1. When an operation needs a decision, the server holds the validated request and returns `review_required` with a `callId`. ChatGPT calls `review_device_call` with this ID to show the exact request. Finish one review before opening another.
2. Choose **Run once** or **Deny**. For deletions, check the listed targets and the button label, **Delete permanently** or **Move to Recycle Bin**. If status verification fails, **Check review status** checks the original request without running it. A decision applies to the displayed operation only. The server rechecks the target and runs an approved operation itself. A message saying “yes” cannot authorize execution.
3. When policy requires separate output consent, choose **Share once** or **Deny**. That review shows the originating action, result type and size. The bytes stay on the PC until approval. Declining sharing leaves the operation's effects intact.
4. The component asks ChatGPT to call `get_tool_result` with the original ID. You can request this lookup again after a connection interruption. Approved results remain in memory for up to 30 minutes, or five minutes for sensitive deliveries including browser results, URL content, images and binary data. Capacity limits may evict them sooner. Restarting the desktop host clears pending reviews and results.

If `review_device_call` is unavailable, ask ChatGPT to call `get_tool_result` once with the **same ID**. It can show the same pending review. If both tools lack controls, refresh the existing plugin and reopen the ID in a new chat. Use `cancel_review` to withdraw an unanswered review. A review expires five minutes after it was issued, even if the client never renders it. Expiration, cancellation and denial cannot start a request. Inspect the original ID before considering another operation.

**Keep the tunnel private.** Only use a trusted client that protects [component metadata](https://developers.openai.com/plugins/build/mcp-server). A client with access to the private result metadata can submit a decision. ChatGPT may independently require confirmation under its own policies. Attaching an existing browser tab still requires the browser's own permission.

### Verified file deletion

**Settings → Allow verified file deletions without asking (Routine mode)** is a separate, local opt-in. Anyone with access to this connection can obtain hashes and delete up to 32 authorized writable files per call. **Deletion is permanent by default.** Set `mode=recycle` to request the Windows Recycle Bin. Each SHA-256 check guards against changed contents. A batch stops at the first error and earlier deletions still apply. Protected paths and links remain blocked. Directory removal requires separate approval in Routine mode. Review mode always asks.

### Terminal shortcuts

**Routine** runs basic local diagnostics automatically. These include CMD `ver`, `cd`, `chdir` and short literal `echo` messages, plus PowerShell `Get-Location`, `pwd`, `Get-Date`, `$PWD.Path` and `$PSVersionTable.PSVersion`. Use the default pipe terminal. Extra operators, redirection, command chaining, SSH, interactive input and requests for separate output review do not qualify. Disabled shells and blocked terms still apply.

**Settings → Allow GitHub changes without asking (Routine mode)** is a separate local opt-in, off by default. It authorizes supported single, noninteractive `gh` mutations using the signed-in CLI account, including repository deletion, PR creation/edit/merge, issue edits/deletion, releases, labels, and explicit `gh api -X POST|PUT|PATCH|DELETE` requests against supported repository resources (including contents and Git refs). Anyone with tunnel access can perform these actions. No automatic credential/security changes, local-file uploads, arbitrary shell chains, local Git mutations, GitHub CLI extensions, or GraphQL calls. Review mode is unchanged. Select the option, save and reconnect to activate; uncheck it and reconnect to revoke. The separate ChatGPT GitHub connector may independently require approval.

To allow a recurring action, open **Advanced**, and enter a line under **Always allow these exact workspace commands in Routine mode**. For example, `powershell Write-Output 'Build check'` approves that single command and its subsequent text. Save and reconnect. Use the matching shell and command with no `cwd` override. You can save up to 32 exact commands. Delete a line and save to revoke it. No renewal is required. This authorizes anyone using the tunnel to run that command and receive its output. Avoid secrets, interpreters reading instructions from files, scripts that others can change and destructive commands. The saved strings live in your local settings. Remote configuration tools cannot edit these rules.

Routine PowerShell diagnostics also include exact `Get-Uptime`, `Get-TimeZone`, `Get-Culture`, `Get-UICulture`, simple quoted literal `Write-Output` checks (for example, `Write-Output 'PD-191'`), recognized safe read-only GitHub CLI (`gh`) and Git inspection commands (for example, `gh auth status`, `gh repo view`, `gh pr view`, `gh pr diff`, `gh pr checks`, read-only `gh api` `GET` calls against non-sensitive REST endpoints such as `gh api user --jq .login`, `git status`, `git branch --show-current`, summary-only `git diff`/`git show`, `git grep` without external helpers, and direct committed blob reads (`git show HEAD:path` or `git cat-file -p HEAD:path`)), and safe compound chains of those commands (such as `;` or `&&` in PowerShell, `&` or `&&` in CMD, safe PowerShell output-formatting pipes including simple `Where-Object`, and trailing `2>&1`). Auto-approved commands run with `NoDefaultCurrentDirectoryInExePath=1` and non-interactive/no-fsmonitor defaults. Write actions, mutating or sensitive `gh api` calls (`-f`/`-F`/`--input`, non-`GET`, `graphql`, secrets/keys/tokens/hooks/billing), `--web`, `--watch`, `--show-token`, file redirection, command substitution, obfuscation and arbitrary scripts still require review.

In REVIEW mode, one explicit approval covers a requested read-only file/image/PDF/browser preview and its resulting preview sharing; raw binary output still has a separate review. Public HTTPS text fetches and registered peer status checks can also combine the exact request and sharing in either mode (set `share_text_output=false` for separate review).

## File, search and terminal workflows

`list_devices` returns `local` for this PC alongside paired or registered remote PCs (`direct` or `ssh`). `device_status` accepts `local` alone or alongside registered IDs (up to 32). Use `all=true` to check every registered device, and `include_tools=false` for a compact connectivity summary. Local status uses no remote connection and needs no Routine approval. Call local tools directly on this PC. `device_call` targets remote peers only.

Open **Devices** to connect another Windows PC:

- **Direct Pairing (recommended — no SSH setup):** On the other PC, open **Devices** and click **Start sharing** (or run [Start-Private-PC-Peer.cmd](scripts/launchers/Start-Private-PC-Peer.cmd)). Copy the single-use `pd1:...` pairing code (valid for 10 minutes), paste it into **Devices** on this PC, and click **Pair**. Device names and IDs are populated automatically; no SSH alias, OpenSSH Server, or installation folder path is needed. Connections use TLS 1.3 with exact SHA-256 certificate pinning and a DPAPI-encrypted per-controller bearer token stored outside `peers.json`. Use **New code** to pair another PC, **Revoke all** to disconnect paired controllers, or **Stop sharing** to turn off the listener. Private networks or VPNs (such as Tailscale) only; if Windows Firewall prompts, allow Private networks only.
- **SSH (optional — no manual alias or folder required):** Expand **Use SSH instead** and enter a hostname, IP address, `user@host`, `[ipv6]`, optional `:port`, or an existing `~/.ssh/config` alias (suggestions are loaded automatically when present). Leave **Name** blank to auto-suggest it (updated from the remote hostname when reachable) and leave **Remote installation folder** blank to auto-detect it on the remote PC. Click **Add & test** to verify connectivity and save immediately; if the remote SSH host key is not yet trusted, you will be asked once to trust it (changed host keys are always refused). If the PC is currently offline, you can click **Save anyway**.

Existing registered devices in `peers.json` remain compatible without modification. Use **Check status** to test devices and inspect version, latency, or actionable troubleshooting messages. Edit names or SSH fields inline and click **Save changes** (no extra confirmation prompt), or select a device and click **Remove**. Each remote PC enforces its own approval policy; if a peer requires a decision, the same chat shows the peer’s own review while keeping the remote decision token private.

| Task | Suggested call |
| --- | --- |
| Collect a command result | Use `start_process` with a local pipe command; it waits for exit by default. Set `wait_ms` up to 60000 or explicitly override `wait_for`. Terminal output defaults to 12000 characters; increase `max_chars` or reuse `next` for more. If the process is still running, pass its session and `next` cursor to `read_process_output`. |
| Work in a REPL | Use `terminal=native` with `wait_for=prompt` or `wait_for=idle` and optional `idle_ms`. A quiet interval starts after new output. Only exit confirms process completion. `plain_text=true` removes terminal formatting. Reuse `next` even when displayed text is shorter. |
| Inspect a project | Use `file_info` for up to 64 paths, `read_files` for up to 32 text files (`continue_on_error=true` for partial batches), and `create_directory` with `recursive=true` for parent folders. Reuse `stamp` as `known_stamp` on a single read. Edits still require the current hash. |
| Transfer several files | Specify `path` and `destination` plus up to 31 `additional` pairs in `copy_file` or `move_file`. Targets must be distinct. The first failure stops the batch and reports the completed items. Completed items stay in place. |
| Search a large tree | Use `start_search` with `depth`, `globs`, `exclude_globs`, `exclude_directories` or `name_only`. Use `wait_for=page` or `done`, then pass `search` and `next` to `get_more_search_results`. Pages reuse saved results. |
| Recover after an interruption | Check `list_remote_tool_calls` with `recent=true`, then `get_tool_result` with the call ID. Inspect the session, search or changed files before retrying. Eligible results stay in memory for up to 30 minutes and can be evicted sooner. A host restart clears them. |

`get_usage_stats` reports requests, completed and failed calls, reviews issued and approvals received, successful response payload bytes, active work, cache usage and recent latency percentiles. The statistics call counts as pending until it returns. Counters cover one host process, exclude ChatGPT confirmations and impose no monthly limit.

The server supports eight simultaneous reviews. Tunnel interruptions preserve pending requests; commands are never replayed.

After updating, refresh the tools in ChatGPT if they still show an older schema. Verify the running version with `get_config`.

## Windows app

Open **Private Desktop** from your desktop or Start menu and choose **Connect**. The window closes when the local tunnel reports ready. The connection keeps running. Open the app again to disconnect or change settings. A failed connection, a wait longer than a minute, or unsaved edits keep the window open.

If Windows cannot load the connection status at startup, choose **Try again**. This reloads the manager without starting a connection. If a status check fails while connecting, the manager continues checking the existing attempt for up to a minute. It never repeats a tool call during recovery.

The **Connection** tab groups connection and startup controls on one row when space permits. **Auto-connect** saves immediately and connects on app launch; hold **Shift** to skip it once. Disconnecting does not trigger another automatic connection. **Enable startup** / **Disable startup** controls future Windows sign-ins without stopping the current session. Disconnect before changing connection access settings.

To rotate a key, create a restricted replacement in [OpenAI Platform](https://platform.openai.com/api-keys), paste it into the app locally, and choose **Save & connect**. This stops active work, updates the DPAPI-encrypted profile and reconnects. Never paste the key into chat. The manager checks the active local tunnel's readiness endpoint. To verify end-to-end connectivity, use a tool such as `get_config` in ChatGPT. TRUST always requires a separate manual, time-limited grant.

For an existing source installation, run [scripts/Build-Private-Desktop-App.ps1](scripts/Build-Private-Desktop-App.ps1) in PowerShell 7 with `-CreateShortcuts`. The app is one executable with embedded controller/validator; backend dependencies remain in the installation directory. A copy of the executable can discover an existing managed installation via its startup task, or you can select its folder. It is not a standalone replacement for the Node/Python server.

## Connect via command line

1. Close the running launcher or press Ctrl+C. If using the saved startup task, use [Manage-Private-Desktop.cmd](scripts/startup/Manage-Private-Desktop.cmd) to stop it before starting another session.
2. Open [Start-Private-PC.cmd](Start-Private-PC.cmd) as your normal, non-elevated Windows user.
3. Wait for “Tunnel client reports ready.” A saved connection profile supplies the restricted runtime key and approval preference. Otherwise, follow the local prompts.
4. Create or select a private custom MCP plugin in ChatGPT using your dedicated OpenAI tunnel, then refresh its tools. Select the plugin in a chat to use it.

For a new installation:

1. Follow the [official Secure MCP Tunnel guide](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) to create your own dedicated tunnel and associate it with your ChatGPT workspace. Create a restricted runtime key with Tunnels Read and Use permissions, not an administrator key.
2. Start the local launcher and enter your own tunnel ID and runtime key locally.
3. In ChatGPT on the web, open Plugins, select +, choose Add custom MCP server, and select Tunnel under Connection. Select your tunnel or enter its ID. See the [custom MCP server guide](https://developers.openai.com/api/docs/guides/custom-mcp-server).
4. For saved startup, configure your tunnel ID locally in `.runtime/tunnel.id` before running the unattended setup.

Custom MCP and tunnel access depend on OpenAI account and workspace permissions. The public source repository does not provide a shared tunnel, hosted relay, API key, or automatic ChatGPT account provisioning.

Keep the tunnel private. Never publish the server, share its key or expose its loopback listener. Closing the launcher disconnects the client; account-side revocation additionally requires revoking the dedicated key and removing the connection.

## Local configuration

The local `settings.json` (created from [settings.example.json](docs/examples/settings.example.json)) controls the default workspace, ordinary authorized drives, additional named folders, allowed shells, optional extra absolute terminal executable directories (terminalPath), write access, resource limits and terminal output review. Local terminal sessions automatically resolve and refresh Windows Machine/User `PATH`, `PATHEXT` (repaired if incomplete), standard tool install directories, WinGet/WindowsApps execution aliases, and Private Desktop's bundled `ripgrep` fallback (without exposing tokens, proxy overrides or hooks, and keeping the bridge/helpers on a restricted `PATH`). Extra directories in `terminalPath` apply only to local terminal processes. The recommended first-run setup detects ready fixed local drives and offers to authorize ordinary file access across them with one explicit local choice. Choose WORKSPACE instead for workspace-only access. Existing settings are never overwritten by setup. To change scope later, edit ordinaryDrives locally (an empty array means workspace-only; use uppercase drive letters without colons). Use a dedicated local workspace. Absolute paths on configured drives, workspace-relative paths, home-relative paths and named folder aliases are accepted. Common project configuration dotfiles and recognized metadata directories (.github, .vscode, .devcontainer, .well-known, .changeset, .storybook and .husky) are accessible on authorized drives. The Windows Public shared folder is also accessible on an authorized system drive. Linked and protected paths, other private user profiles, credential stores and installation internals remain restricted. These rules are not a shell sandbox.

[Enable-Private-PC-Unattended.ps1](scripts/startup/Enable-Private-PC-Unattended.ps1) creates a DPAPI-encrypted connection profile for the current Windows account and optionally registers a limited sign-in task. Run with `-ManualOnly` to save the profile without a task. [Disable-Private-PC-Unattended.ps1](scripts/startup/Disable-Private-PC-Unattended.ps1) disables that setup. The saved profile supports ROUTINE or REVIEW, not unattended TRUST. Use [Manage-Private-Desktop.cmd](scripts/startup/Manage-Private-Desktop.cmd) for status, start, stop, restart or enabling startup from an existing saved profile without entering its key again. Resource limits can be changed through ChatGPT-reviewed set_config_value, including sessionMinutes, and take effect after restart. Keep the runtime key out of chat, source control and screenshots. Software running under the same Windows account may be able to decrypt the profile.

## Approval modes

| Mode | Behavior |
| --- | --- |
| ROUTINE | Authorized file reads and edits (including `read_binary`, non-executable `write_binary`, and hash-checked XLSX/XLS/XLSM edits), image/PDF previews, diagnostics, search, owned-session controls, unauthenticated public HTTPS `read_url` fetches, registered peer `device_status` checks, isolated `browser_open` sessions, `browser_attach` with `list_tabs=true`, expanded read-only Git/GitHub/system diagnostics, and owner-saved exact workspace commands run without prompts. Dangerous, destructive, authenticated-session, and arbitrary shell operations (`delete_file` unless opted in, `kill_process`, `set_config_value`, `shutdown`, executable binary writes, arbitrary `start_process`/`send_input`/`ssh`, `device_call`, attaching to signed-in tabs, `browser_resume`, and `browser_action` unless opted in) still require review. |
| REVIEW | Requests require approval, with separate output review where applicable. Pure system metadata (`list_devices`, `list_local_drives`) and safe owned-session teardown controls (`browser_close`, `stop_search`, `stop_process`, `resize_terminal`) run without prompts. |
| TRUST | Manually granted for one time-limited session; many operations including shell commands can run without review, but mandatory sensitive-operation reviews remain. Not recommended for a shared tunnel. |
| UNRESTRICTED | Selectable in the Windows app **Approval mode** dropdown (shows a one-time warning and hides all approval/restriction checkboxes on Settings) or launched manually via `scripts/launchers/Start-Private-PC-Unrestricted.cmd`. Disables all approval prompts, output reviews, file path/hidden/protected/symlink/hardlink blocks, `writable` gate, `blockedTerms`, output redaction, shell/SSH allowlists, process name blocklist, and browser/URL origin/IP/download/credential-field restrictions. Loopback bridge authentication and DPAPI profile encryption stay active. |

For a low-friction manual session with a previously saved key, stop the saved startup task or running launcher and double-click [Start-Private-PC-Trusted.cmd](scripts/launchers/Start-Private-PC-Trusted.cmd). Type TRUST at the local prompt to grant only this session. The saved approval preference is not changed and TRUST cannot be scheduled for unattended startup. Manual regular launches can also opt into ROUTINE without first saving a profile.

A local shell startup, command or terminal input can include consent to share its subsequent text output. In ROUTINE mode this combined consent is the default for local sessions, including an initial interactive shell. New input revokes the prior output grant; an explicit opt-out requests separate review. Public HTTPS `read_url` fetches and registered peer `device_status` checks run automatically in ROUTINE mode unless `share_text_output=false` is requested. Previously returned local results can be recovered without repeating approval where the policy permits. Terminal polls returning no text need no approval in ROUTINE mode; unapproved nonempty output requires review. Invalid terminal input, stale browser references and invalid browser-open arguments are rejected before prompting, and checked again before execution. Unrelated process termination, executable/script binary writes, arbitrary shell execution, remote `device_call`, signed-in tab attachment, `browser_resume`, browser clicks, form changes and security configuration changes retain review. Permanent deletion is reviewed unless the local owner enables verified deletion in Routine mode. ChatGPT may independently require confirmation. Denying an output review does not undo an executed action.

## Tools

- **Files:** metadata (including text `lineCount` < 2 MiB and PDF/DOCX/Excel `formatInfo`), paginated UTF-8 and UTF-16LE/BE BOM reads, single or batched line-range reads up to 256 MiB (with O(tail) reverse seek for negative offsets), hashes, atomic multi-file edits (`edit_files`, with unified diff preview and post-edit context), Myers unified diffs (`diff_files`), `.zip`/`.tar`/`.tar.gz`/`.tgz` archive list/create/extract (`archive_files`, supporting directories up to 1,000 files / 128 MiB), directory listing with up to 500 entries per page or compact indented tree summaries (`format=tree`), guarded moves, copies up to 1 GiB, and hash-verified single or batch file deletion (up to 32 files). Replacement and deletion use expected hashes where required. Multi-file edits preflight all changes; commits are atomic per file, not across the batch.
- **Search:** persistent cancellable literal and Rust-regex content searches (`start_search`, defaulting to `wait_for=page`); glob, extension, exclusion, context and result-limit filters. Native ripgrep batches validated bytes, not unrestricted filesystem paths. Searchable files are bounded to 64 MiB; skipped and incomplete results are reported.
- **Formats:** PDF, DOCX, XLSX, XLSM, XLS, ZIP and bounded JPEG or lossless PNG previews. Image reads automatically detect supported extensions (including ICO and AVIF where supported by Pillow), select animation or multi-page image frames, and offer a larger configurable preview dimension. The image payload stays bounded. Routine mode can automatically share authorized previews when enabled locally. `read_file` detects document and spreadsheet formats. Structured document edits and rendering have size limits. PDF creation supports headings, bold and italic emphasis, lists, Markdown tables, horizontal rules, Letter/A4/Legal, landscape, margins, font size, page numbers, document title and explicit page breaks with a line containing ---page---. Existing PDFs support hash-checked deletion, rotation, insertion of generated pages or selected pages from another authorized PDF, and saving an edited copy to a new output_path to preserve the original. Each source PDF must have a current SHA-256. The worker receives validated bytes. Operations use zero-based current page indices. Deleting PDF pages does not securely redact sensitive content. Annotations, forms, signatures and other complex features may change during editing. PDF reading and rendering support files up to at least 32 MiB, independently of the smaller edit limit. Scanned pages may require separate OCR. `edit_spreadsheet` handles XLSX, legacy XLS via installed Excel, and existing XLSM files while retaining VBA where supported without executing macros. Routine mode allows hash-checked edits to all three formats when file edits are enabled. Complex formatting fidelity is not guaranteed.
- **Terminal:** PowerShell and CMD support piped sessions and Windows ConPTY; SSH uses configured hosts and existing authentication. Set `wait_for=exit` for a one-shot command, `terminal=native` for an interactive Windows terminal, and use returned output cursors. Only owned process trees are stopped without arbitrary-PID review. Native output contains terminal control sequences. Prompt detection recognizes common shells, REPLs, database and confirmation prompts after a short quiet interval; it remains heuristic, and sensitive-input prompts must never be answered with credentials. If terminal input delivery fails, stalls or is cancelled, termination of the owned session is requested and further input is refused rather than retrying ambiguous queued input. A resize request confirms delivery to the worker, not a visual change.
- **Diagnostics:** storage, OS/process metadata, session status, tool-call stages and bounded result recovery. Call logs contain metadata, not arguments or returned payloads. Result recovery is in memory, bounded to 80 entries, 8 MiB and 30 minutes, and excludes browser content, raw images and binary data, and URL results.
- **Peers:** locally paired or registered Windows PCs via TLS 1.3 Direct Pairing (recommended, no SSH setup) or SSH using [peers.example.json](docs/examples/peers.example.json) as a template (no manual alias or install folder required). Each peer enforces its own policy; no public internet listener is created. Use `device_status` with one device, `all=true`, or a list of up to 32 registered devices. In ROUTINE mode a single explicit consent can cover the connectivity status check and its results.

## Browser

### Existing signed-in tabs (no extension)

Use Edge, Chrome, or Brave 144+ with native remote debugging enabled locally at `edge://inspect/#remote-debugging`, `chrome://inspect/#remote-debugging`, or `brave://inspect/#remote-debugging`. Request `browser_attach` with the browser engine and either `list_tabs=true` (returns only open HTTPS tab origins and redacted titles and disconnects immediately) or the existing tab's HTTPS address (omit query and fragment); approve the request in ChatGPT and the browser's own permission prompt. Private Desktop checks only the selected browser’s default profile and connects again only if the browser publishes a replacement debugging marker during discovery. If attachment reports `native_debugging_endpoint_inactive`, the browser's saved debugging endpoint is not listening. In the existing browser's inspect page, turn native remote debugging off and back on, leave the intended tab open, and request attachment again. A missing or invalid endpoint is reported separately from a refused or timed-out browser permission prompt. Exactly one matching tab is required. If no tab is open, the diagnostic is `no_matching_tab`; if more than one matches, it is `multiple_matching_tabs`. To attach to a redirected page without knowing its path, explicitly approve `match=origin` with a bare HTTPS origin. It still requires exactly one matching tab and never authorizes unrelated origins. The existing login and tab are preserved. In ROUTINE mode, visible reads (including optional `include_diagnostics=true` on `browser_snapshot` for bounded redacted console/network errors), scrolling and same-origin navigation are permitted after the initial approval; clicks and text-field edits require review in ChatGPT. Set `share_screenshots=true` only when the initial attachment approval should also cover screenshots for that single signed-in tab; otherwise previews require individual review. Cross-origin navigation revokes access. Closing the session disconnects automation without closing the user's tab or browser. The browser's normal networking, downloads and website behavior remain in effect; this is not the restricted proxy sandbox used by the isolated mode. Private Desktop does not expose the raw debugging protocol or read authentication storage. Disable remote debugging locally when finished.

### Working with controls

Use `browser_snapshot` with `query`, `role`, `tag` or `editable` for a smaller response. Filters omit page text by default. A snapshot gives you the browser ID, snapshot ID, page URL and each control’s reference and label. **Unused references stay valid on the same page** until navigation, reconnection or a new snapshot. Private Desktop checks each target again before input. A replacement must match the original control unambiguously, including its label, context and destination.

Use `browser_action` with `action=check` or `uncheck` to request a specific state. For native dropdowns use `action=select` with an exact value or unique label. For a custom menu, open it with `include_snapshot=true` and choose an option from the returned references. Use `actions` for up to 20 ordered steps from one snapshot, including repeated input on the same control. A dispatched reference cannot authorize another input call. Navigation or uncertainty always stops the batch. Set `stop_on_error=false` to continue after a definite failure.

Check `status`, `verified` and the returned control state. A verified UI change such as a closed dialog does not prove that a server saved the change. A key press can complete without a visible change. If a result is `uncertain`, inspect the current state before taking further action. Never replay a completed or uncertain batch. A requested follow-up snapshot can be unavailable even when the action completed.

For a delayed result, call `browser_wait` with the browser ID and one condition. Use `text` with `state=visible` (the default) or `hidden` for a case-insensitive phrase in rendered page text. For a control use its current `ref` with `enabled`, `disabled`, `checked`, `unchecked`, `expanded`, `collapsed`, `selected` or `unselected`. A used ref is still readable on the same snapshot. The wait preserves unused refs and never sends input. It waits up to 3 seconds by default (`wait_ms` from 100 to 15000). Only `matched` confirms the condition. A timeout or unavailable observation leaves it unconfirmed.

### Isolated browser

`browser_open` starts an isolated Microsoft Edge session for an explicitly approved public HTTPS origin. It expires after 20 minutes. Optional additional origins are for resources only. Existing Edge profiles, tabs, cookies and saved credentials are not attached.

For authenticated websites, open with `manual_sign_in=true` and a visible window. Sign in yourself on the PC, then request `browser_resume` and approve the separate request in ChatGPT only after checking the page. During the handoff, remote page reads, screenshots, navigation and input are blocked, while the website can submit same-origin requests. After resuming, normal browser restrictions apply again. Login state remains temporary and expires with the session. Cross-origin authentication and multi-domain sign-in flows may not work.

Use `browser_snapshot` for paginated visible text and element references, `browser_navigate` for same-origin navigation, `browser_scroll` for scrolling, and `browser_screenshot` for viewport previews. Clicks and text-field changes require review of the current snapshot target. In ROUTINE mode, the initial browser approval includes screenshot sharing for that isolated session by default. Set `share_screenshots=false` to require individual screenshot reviews. REVIEW mode still requires individual consent. Close with `browser_close`.

Edge is resolved from the machine's Windows Program Files installation directories, independently of Playwright's environment-based channel discovery. Browser startup failures report a stage and a bounded diagnostic code (DNS, proxy, launch, context, page, routing or navigation). Use `browser_list` to recover an active session before retrying. Browser startup has a separate 45-second execution deadline after approval. Other operations have a separate execution deadline, and a separate output review gets its own five-minute deadline. The upstream ChatGPT/tunnel request can still cancel an operation sooner.

The local authenticated CONNECT proxy restricts TLS destinations and checks resolved public addresses before connecting. The browser does not provide arbitrary JavaScript, credential extraction, file uploads or downloads. Restrictions may break multi-domain sites and login flows. Website scripts and GET navigation may have side effects; sensitive-field recognition and redaction are best-effort, not a complete security sandbox. Treat page content as untrusted.

## Updating an existing installation

Disconnect, close the manager and stop any peer launcher for this installation. Back up local source changes. Extract the reviewed source ZIP into the existing installation folder, with `package.json` at the same level as the old file. Run `Setup-Private-Desktop.cmd` and reopen the app. Refresh the existing ChatGPT plugin. The ZIP excludes personal settings, peer registrations, saved profiles, workspaces and installed dependencies. Setup preserves existing configuration, verifies the pinned executables and reuses Node dependencies when the recorded lockfile and installed package versions match. Pass `-Repair` to the PowerShell setup script for a clean Node dependency reinstall or `-NoShortcuts` to leave shortcuts alone. Run `node src/start.ts --report` (with the runtime Node binary) to generate a local-only redacted diagnostic ZIP (`~/private-desktop-report-*.zip`) with zero upload.

## Installation and checks

Use x64 Windows, PowerShell 7, x64 Python 3.11 or newer with venv support, and Microsoft Edge for browser tools. Setup installs a checksum-verified private Node.js 26 runtime automatically; no system Node.js installation is required. The CMD setup offers to install missing PowerShell/Python with Windows Package Manager; installations require your explicit consent. Existing registered or per-user Python installations are discovered even without PATH. For guided Python installation from PowerShell, add `-OfferPythonInstall`. Install Excel only if you need native legacy XLS editing.

Tool names and routine summaries use plain text. The console marks tunnel readiness with ✅, approval requests with 🔐 and failures with ⚠️. ChatGPT may also show a marker when a deletion, process termination, browser sign-in handoff or disconnect starts. The session log keeps detailed stage events up to its existing event limit.

Clone or download the repository into a dedicated folder, stop any running Private Desktop instance in that folder, and double-click [Setup-Private-Desktop.cmd](Setup-Private-Desktop.cmd), or run from PowerShell 7 as a non-elevated user:

~~~powershell
.\scripts\Setup-Private-Desktop.ps1
~~~

Choose ENABLE for the recommended fixed-drive scope, ALL for currently connected fixed and removable drive letters (authorization follows the letters, including future devices using them), or WORKSPACE for a narrower scope. Setup installs pinned dependencies, creates local settings and the workspace, builds the helpers and runs local checks. To explicitly select the scope from your own terminal, use `-Scope FixedDrives`, `-Scope AllLocalDrives` or `-Scope Workspace`; `-ConfigureOnly` prepares local settings without installing dependencies. Add `-FullTests` to run regression tests (requires Edge; native Excel test is skipped if Excel is not registered). Existing settings are preserved on reruns. New installs default to a 240-minute session, 16 terminal sessions, 4 MiB terminal-output buffer and 32 MiB edit limit; existing installations can change the numerical resource limits locally or through set_config_value approved in ChatGPT, followed by restart.

Then open the Windows app or follow the command-line connection instructions above. You need your own eligible OpenAI account and tunnel; this is self-hosted source, not a packaged consumer installer.

Stop Private Desktop before rebuilding helpers. The installer scripts verify pinned executable hashes. The verification script checks PowerShell and Python source syntax, TypeScript, pinned dependencies, Python requirements, the optional npm advisory audit and optional tests. Tests use disposable data and an authenticated local bridge; no real tunnel key is needed. The live tunnel, headed browser windows and ChatGPT controls require interactive verification.

For source attribution and the transport architecture, see [Architecture and dependencies](docs/architecture.md) and [third-party notices](src/vendor/desktop-commander/NOTICE.md). The connection-only diagnostic remains available through [Start-Probe.cmd](scripts/launchers/Start-Probe.cmd); it does not enable desktop tools.
