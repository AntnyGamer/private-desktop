# Private Desktop for Windows

<img src="assets/private-desktop.png" width="64" height="64" alt="Private Desktop icon">

Private Desktop is a local Windows MCP server connected to a private OpenAI tunnel. It manages authorized files, documents, terminal sessions, system diagnostics, isolated Edge sessions and explicitly authorized existing Edge/Chrome tabs. It does not use the Desktop Commander hosted service.

## Version 2.0.0

Pooled persistent directory-guard and Python document workers, light-DOM batched `browser_snapshot` with high-DPI screenshot downscaling, parallel directory reads in content search, safe metadata-only upstream tunnel HTTP status logging (`429`/`401`/`403`/`5xx`), optional `include_sha256` on `file_info`, leaner tool schemas, and Windows manager UI polish (status indicator dot, wrapping footer notice, unsaved-tab indicators, `View log`, API key show/hide toggle, and `F5` refresh).

### Saving while connected

**Save settings** works on the Settings and Advanced tabs during a connection. Changes are validated and saved to disk immediately. Reconnect to load them. The app keeps the active session intact and rejects an outdated form if another process already changed the settings. Checking a box alone does not save it.

### Approvals in ChatGPT

Private Desktop requests decisions in ChatGPT. The Windows manager still controls the local security policy and connection. It has no approval destination setting. **Routine**, **Review** and one-session **Trust** retain their separate policies.

After updating, open **Plugins → Private Desktop → Tools** in ChatGPT on the web and [refresh the existing plugin](https://developers.openai.com/plugins/deploy/connect-chatgpt). Verify that `review_device_call` and `cancel_review` appear in the tool list. Restarting the PC server alone can leave ChatGPT using older tool definitions. Start a new chat with Private Desktop selected. Keep the same plugin, tunnel and permissions.

1. When an operation needs a decision, the server holds the validated request and returns `review_required` with a `callId`. ChatGPT calls `review_device_call` with this ID to show the exact request. Finish one review before opening another.
2. Choose **Run once** or **Deny**. A deletion uses **Delete permanently**. A decision applies to the displayed operation only. The server rechecks the target and runs an approved operation itself. A message saying “yes” cannot authorize execution.
3. When policy requires separate output consent, choose **Share once** or **Deny**. That review shows the originating action, result type and size. The bytes stay on the PC until approval. Declining sharing leaves the operation's effects intact.
4. The component asks ChatGPT to call `get_tool_result` with the original ID. You can request this lookup again after a connection interruption. Approved results remain in memory for up to 30 minutes, or five minutes for sensitive deliveries including browser results, URL content, images and binary data. Capacity limits may evict them sooner. Restarting the desktop host clears pending reviews and results.

If `review_device_call` is unavailable, ask ChatGPT to call `get_tool_result` once with the **same ID**. It can show the same pending review. If both tools lack controls, refresh the existing plugin and reopen the ID in a new chat. Use `cancel_review` to withdraw an unanswered review. A review expires five minutes after it was issued, even if the client never renders it. Expiration, cancellation and denial cannot start a request. Inspect the original ID before considering another operation.

**Keep the tunnel private.** Only use a trusted client that protects [component metadata](https://developers.openai.com/plugins/build/mcp-server). A client with access to the private result metadata can submit a decision. ChatGPT may independently require confirmation under its own policies. Attaching an existing browser tab still requires the browser's own permission.

### Verified file deletion

**Settings → Allow verified file deletions without asking (Routine mode)** is a separate, local opt-in. It permanently deletes a single writable, authorized regular file given its current SHA-256. There is no Recycle Bin or undo. Anyone with access to this connection can obtain an ordinary file's hash and delete it. The hash only guards against changed contents. Directories, links, protected paths, write restrictions and the edit size limit still apply. Review mode always asks. This preference does not authorize arbitrary shell commands.

### Terminal shortcuts

**Routine** runs basic local diagnostics automatically. These include CMD `ver`, `cd`, `chdir` and short literal `echo` messages, plus PowerShell `Get-Location`, `pwd`, `Get-Date`, `$PWD.Path` and `$PSVersionTable.PSVersion`. Use the default pipe terminal. Extra operators, redirection, command chaining, SSH, interactive input and requests for separate output review do not qualify. Disabled shells and blocked terms still apply.

To allow a recurring action, open **Advanced**, and enter a line under **Always allow these exact workspace commands in Routine mode**. For example, `powershell Write-Output 'Build check'` approves that single command and its subsequent text. Save and reconnect. Use the matching shell and command with no `cwd` override. You can save up to 32 exact commands. Delete a line and save to revoke it. No renewal is required. This authorizes anyone using the tunnel to run that command and receive its output. Avoid secrets, interpreters reading instructions from files, scripts that others can change and destructive commands. The saved strings live in your local settings. Remote configuration tools cannot edit these rules.

Routine PowerShell diagnostics also include exact `Get-Uptime`, `Get-TimeZone`, `Get-Culture`, `Get-UICulture` and simple quoted literal `Write-Output` checks (for example, `Write-Output 'PD-191'`). Compound commands, arbitrary input and commands with expansion still require review.

In REVIEW mode, one explicit approval covers a requested read-only file/image/PDF/browser preview and its resulting preview sharing; raw binary output still has a separate review. Public HTTPS text fetches and registered peer status checks can also combine the exact request and sharing in either mode (set `share_text_output=false` for separate review).

## File, search and terminal workflows

`list_devices` returns `local` for this PC. `device_status` accepts `local` alone or alongside registered SSH IDs. Local status uses no SSH connection and needs no Routine approval. Call local tools directly on this PC. `device_call` targets SSH peers only.

Open **Devices** to register Windows peers. Enter a unique device ID, a friendly name, an existing OpenSSH alias and the absolute installation folder on that machine. Edit a name in place or select a row and press Delete to remove it. Choose **Save devices** to apply changes to the next call. Keep SSH keys out of this table. Each remote PC needs an updated peer launcher with ChatGPT review support and an already trusted SSH host key. Status checks return a version and response time for available devices. Review the SSH transfer before sending the request. If the peer requires a decision, the same chat shows the peer’s own review. The relay keeps the remote decision token private.

| Task | Suggested call |
| --- | --- |
| Collect a command result | Use `start_process` with `wait_for=exit` and `wait_ms` up to 60000. If the process is still running, pass its session and `next` cursor to `read_process_output`. |
| Work in a REPL | Use `terminal=native` with `wait_for=prompt` or `wait_for=idle` and optional `idle_ms`. A quiet interval starts after new output. Only exit confirms process completion. `plain_text=true` removes terminal formatting. Reuse `next` even when displayed text is shorter. |
| Inspect a project | Use `file_info` for up to 64 paths, `read_files` or `read_multiple_files` for up to 32 text files, and `create_directory` with `recursive=true` for parent folders. Reuse `stamp` as `known_stamp` on a single read. Edits still require the current hash. |
| Transfer several files | Specify `path` and `destination` plus up to 31 `additional` pairs in `copy_file` or `move_file`. Targets must be distinct. The first failure stops the batch and reports the completed items. Completed items stay in place. |
| Search a large tree | Use `start_search` with `depth`, `globs`, `exclude_globs`, `exclude_directories` or `name_only`. Use `wait_for=page` or `done`, then pass `search` and `next` to `get_more_search_results`. Pages reuse saved results. |
| Recover after an interruption | Check `get_recent_tool_calls`, then `get_tool_result` with the call ID. Inspect the session, search or changed files before retrying. Eligible results stay in memory for up to 30 minutes and can be evicted sooner. A host restart clears them. |

`get_usage_stats` reports requests, completed and failed calls, reviews issued and approvals received, successful response payload bytes, active work, cache usage and recent latency percentiles. The statistics call counts as pending until it returns. Counters cover one host process, exclude ChatGPT confirmations and impose no monthly limit.

The server can hold eight simultaneous reviews. An interruption of the tunnel client leaves the desktop host and its pending requests in place. The supervisor never replays commands.

After updating, refresh the custom MCP server’s tools in ChatGPT if a client still shows an older schema. Verify the running version with `get_capabilities`.

## Windows app

Open **Private Desktop** from your desktop or Start menu and choose **Connect**. The window closes when the local tunnel reports ready. The connection keeps running. Open the app again to disconnect or change settings. A failed connection, a wait longer than a minute, or unsaved edits keep the window open.

If Windows cannot load the connection status at startup, choose **Try again**. This reloads the manager without starting a connection. If a status check fails while connecting, the manager continues checking the existing attempt for up to a minute. It never repeats a tool call during recovery.

On the **Connection** tab, check **Connect when I open Private Desktop** to use your saved profile automatically on future launches. This option starts off unchecked and saves immediately for this Windows account and installation. Hold **Shift** while opening the app to skip it once. Automatic connection runs only on launch, so choosing **Disconnect** keeps you disconnected. The separate **Enable Windows startup** button controls connection at Windows sign-in. Windows startup can be enabled or disabled while the connection is running; the change affects future Windows sign-ins and does not intentionally stop the current session. Disconnect before changing connection access settings.

To rotate a key, create a restricted replacement in [OpenAI Platform](https://platform.openai.com/api-keys), paste it into the app locally, and choose **Save & connect**. This stops active work, updates the DPAPI-encrypted profile and reconnects. Never paste the key into chat. The manager checks the active local tunnel's readiness endpoint. To verify end-to-end connectivity, use a tool such as `get_capabilities` in ChatGPT. TRUST always requires a separate manual, time-limited grant.

For an existing source installation, run [Build-Private-Desktop-App.ps1](Build-Private-Desktop-App.ps1) in PowerShell 7 with `-CreateShortcuts`. The app is one executable with embedded controller/validator; backend dependencies remain in the installation directory. A copy of the executable can discover an existing managed installation via its startup task, or you can select its folder. It is not a standalone replacement for the Node/Python server.

## Connect via command line

1. Close the running launcher or press Ctrl+C. If using the saved startup task, use [Manage-Private-Desktop.cmd](Manage-Private-Desktop.cmd) to stop it before starting another session.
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

The local `settings.json` (created from [settings.example.json](settings.example.json)) controls the default workspace, ordinary authorized drives, additional named folders, allowed shells, optional extra absolute terminal executable directories (terminalPath), write access, resource limits and terminal output review. Extra directories apply only to local terminal processes; the bridge retains its restricted PATH. Changes take effect after restarting. The recommended first-run setup detects ready fixed local drives and offers to authorize ordinary file access across them with one explicit local choice. Choose WORKSPACE instead for workspace-only access. Existing settings are never overwritten by setup. To change scope later, edit ordinaryDrives locally (an empty array means workspace-only; use uppercase drive letters without colons). Use a dedicated local workspace. Absolute paths on configured drives, workspace-relative paths, home-relative paths and named folder aliases are accepted. Common project configuration dotfiles and recognized metadata directories (.github, .vscode, .devcontainer, .well-known, .changeset, .storybook and .husky) are accessible on authorized drives. The Windows Public shared folder is also accessible on an authorized system drive. Linked and protected paths, other private user profiles, credential stores and installation internals remain restricted. These rules are not a shell sandbox.

[Enable-Private-PC-Unattended.ps1](Enable-Private-PC-Unattended.ps1) creates a DPAPI-encrypted connection profile for the current Windows account and optionally registers a limited sign-in task. Run with `-ManualOnly` to save the profile without a task. [Disable-Private-PC-Unattended.ps1](Disable-Private-PC-Unattended.ps1) disables that setup. The saved profile supports ROUTINE or REVIEW, not unattended TRUST. Use [Manage-Private-Desktop.cmd](Manage-Private-Desktop.cmd) for status, start, stop, restart or enabling startup from an existing saved profile without entering its key again. Resource limits can be changed through ChatGPT-reviewed set_config_value, including sessionMinutes, and take effect after restart. Keep the runtime key out of chat, source control and screenshots. Software running under the same Windows account may be able to decrypt the profile.

## Approval modes

| Mode | Behavior |
| --- | --- |
| ROUTINE | Ordinary authorized file reads and edits, diagnostics, search and owned-session controls do not require repeated prompts. Basic local diagnostics and exact owner-saved workspace commands run automatically. Other commands and sensitive operations are reviewed, with a local opt-in for verified single-file deletions. |
| REVIEW | Requests require approval, with separate output review where applicable. |
| TRUST | Manually granted for one time-limited session; many operations including shell commands can run without review, but mandatory sensitive-operation reviews remain. Not recommended for a shared tunnel. |

For a low-friction manual session with a previously saved key, stop the saved startup task or running launcher and double-click [Start-Private-PC-Trusted.cmd](Start-Private-PC-Trusted.cmd). Type TRUST at the local prompt to grant only this session. The saved approval preference is not changed and TRUST cannot be scheduled for unattended startup. Manual regular launches can also opt into ROUTINE without first saving a profile.

A local shell startup, command or terminal input can include consent to share its subsequent text output. In ROUTINE mode this combined consent is the default for local sessions, including an initial interactive shell. New input revokes the prior output grant; an explicit opt-out requests separate review. A public HTTPS fetch can combine request and output consent in ROUTINE mode. Previously returned local results can be recovered without repeating approval where the policy permits. Terminal polls returning no text need no approval in ROUTINE mode; unapproved nonempty output requires review. Invalid terminal input, stale browser references and invalid browser-open arguments are rejected before prompting, and checked again before execution. Binary sharing, unrelated process termination, browser clicks, form changes and security configuration changes retain review. Permanent deletion is reviewed unless the local owner enables verified deletion in Routine mode. ChatGPT may independently require confirmation. Denying an output review does not undo an executed action.

## Tools

- **Files:** metadata, paginated UTF-8 reads, line-range reads up to 256 MiB, hashes, exact block and multi-file edits, directory listing with up to 500 entries per bounded page, guarded moves, copies up to 1 GiB, and reviewed single-file deletion. Replacement and deletion use expected hashes where required. Multi-file edits preflight all changes; commits are atomic per file, not across the batch.
- **Search:** persistent cancellable literal and Rust-regex content searches; glob, extension, exclusion, context and result-limit filters. Native ripgrep batches validated bytes, not unrestricted filesystem paths. Searchable files are bounded to 64 MiB; skipped and incomplete results are reported.
- **Formats:** PDF, DOCX, XLSX, XLSM, XLS and bounded JPEG or lossless PNG previews. Image reads automatically detect supported extensions (including ICO and AVIF where supported by Pillow), select animation or multi-page image frames, and offer a larger configurable preview dimension. The image payload stays bounded and requires output consent in ChatGPT. `read_file` detects document and spreadsheet formats. Structured document edits and rendering have size limits. PDF creation supports headings, bold and italic emphasis, lists, Markdown tables, horizontal rules, Letter/A4/Legal, landscape, margins, font size, page numbers, document title and explicit page breaks with a line containing ---page---. Existing PDFs support hash-checked deletion, rotation, insertion of generated pages or selected pages from another authorized PDF, and saving an edited copy to a new output_path to preserve the original. Each source PDF must have a current SHA-256; the worker receives validated bytes rather than arbitrary filesystem paths. Operations use zero-based current page indices. Page deletion is not secure redaction; annotations, forms, signatures and other complex features may not survive editing unchanged. PDF reading and rendering support files up to at least 32 MiB, independently of the smaller edit limit. PDF text extraction is not OCR. Legacy Excel editing uses installed Excel with explicit approval; existing XLSM edits retain VBA where supported without executing macros. Complex formatting fidelity is not guaranteed.
- **Terminal:** PowerShell and CMD support piped sessions and Windows ConPTY; SSH uses configured hosts and existing authentication. Set `wait_for=exit` for a one-shot command, `terminal=native` for an interactive Windows terminal, and use returned output cursors. Only owned process trees are stopped without arbitrary-PID review. Native output contains terminal control sequences. Prompt detection recognizes common shells, REPLs, database and confirmation prompts after a short quiet interval; it remains heuristic, and sensitive-input prompts must never be answered with credentials. If terminal input delivery fails, stalls or is cancelled, termination of the owned session is requested and further input is refused rather than retrying ambiguous queued input. A resize request confirms delivery to the worker, not a visual change.
- **Diagnostics:** storage, OS/process metadata, session status, tool-call stages and bounded result recovery. Call logs contain metadata, not arguments or returned payloads. Result recovery is in memory, bounded to 80 entries, 8 MiB and 30 minutes, and excludes browser content, raw images and binary data, and URL results.
- **Peers:** optional locally configured Windows SSH peers using [peers.example.json](peers.example.json) as a template. Peer access requires the existing authenticated peer launcher and its own policy; no second public listener is created. Use device_status with one device or a list of up to 12 registered devices. In ROUTINE mode a single explicit consent can cover the connectivity status check and its results.

## Browser

### Existing signed-in tabs (no extension)

Use Edge or Chrome 144+ with native remote debugging enabled locally at `edge://inspect/#remote-debugging` or `chrome://inspect/#remote-debugging`. Request `browser_attach` with the browser engine and the existing tab's HTTPS address (omit query and fragment); approve the request in ChatGPT and the browser's own permission prompt. If attachment reports `native_debugging_endpoint_inactive`, the browser's saved debugging endpoint is not listening. In the existing browser's inspect page, turn native remote debugging off and back on, leave the intended tab open, and request attachment again. A missing or invalid endpoint is reported separately from a refused or timed-out browser permission prompt. Exactly one matching tab is required. If no tab is open, the diagnostic is `no_matching_tab`; if more than one matches, it is `multiple_matching_tabs`. To attach to a redirected page without knowing its path, explicitly approve `match=origin` with a bare HTTPS origin. It still requires exactly one matching tab and never authorizes unrelated origins. The existing login and tab are preserved. In ROUTINE mode, visible reads, scrolling and same-origin navigation are permitted after the initial approval; clicks and text-field edits require review in ChatGPT. Set `share_screenshots=true` only when the initial attachment approval should also cover screenshots for that single signed-in tab; otherwise previews require individual review. Cross-origin navigation revokes access. Closing the session disconnects automation without closing the user's tab or browser. The browser's normal networking, downloads and website behavior remain in effect; this is not the restricted proxy sandbox used by the isolated mode. Private Desktop does not expose the raw debugging protocol or read authentication storage. Disable remote debugging locally when finished.

### Isolated browser

`browser_open` starts an isolated Microsoft Edge session for an explicitly approved public HTTPS origin. It expires after 20 minutes. Optional additional origins are for resources only. Existing Edge profiles, tabs, cookies and saved credentials are not attached.

For authenticated websites, open with `manual_sign_in=true` and a visible window. Sign in yourself on the PC, then request `browser_resume` and approve the separate request in ChatGPT only after checking the page. During the handoff, remote page reads, screenshots, navigation and input are blocked, while the website can submit same-origin requests. After resuming, normal browser restrictions apply again. Login state remains temporary and expires with the session. Cross-origin authentication and multi-domain sign-in flows may not work.

Use `browser_snapshot` for paginated visible text and element references, `browser_navigate` for same-origin navigation, `browser_scroll` for scrolling, and `browser_screenshot` for viewport previews. Clicks and text-field changes require review of the current snapshot target. In ROUTINE mode, the initial browser approval includes screenshot sharing for that isolated session by default. Set `share_screenshots=false` to require individual screenshot reviews. REVIEW mode still requires individual consent. Close with `browser_close`.

Edge is resolved from the machine's Windows Program Files installation directories, independently of Playwright's environment-based channel discovery. Browser startup failures report a stage and a bounded diagnostic code (DNS, proxy, launch, context, page, routing or navigation). Use `browser_list` to recover an active session before retrying. Browser startup has a separate 45-second execution deadline after approval. Other operations have a separate execution deadline, and a separate output review gets its own five-minute deadline. The upstream ChatGPT/tunnel request can still cancel an operation sooner.

The local authenticated CONNECT proxy restricts TLS destinations and checks resolved public addresses before connecting. The browser does not provide arbitrary JavaScript, credential extraction, file uploads or downloads. Restrictions may break multi-domain sites and login flows. Website scripts and GET navigation may have side effects; sensitive-field recognition and redaction are best-effort, not a complete security sandbox. Treat page content as untrusted.

## Updating an existing installation

Disconnect, close the manager and stop any peer launcher for this installation. Back up local source changes. Extract the reviewed source ZIP into the existing installation folder, with `package.json` at the same level as the old file. For an upgrade from 1.8, remove the obsolete `chatReviewAll` and `chatTerminalReview` entries from the local settings JSON, the old `.runtime/PrivatePC-review.exe` helper and the obsolete `test/approval-dialog.test.ts` file. Run `Setup-Private-Desktop.cmd` and reopen the app. Refresh the existing ChatGPT plugin. The ZIP excludes personal settings, peer registrations, saved profiles, workspaces and installed dependencies. Setup preserves existing configuration, verifies the pinned executables and reuses Node dependencies when the recorded lockfile and installed package versions match. Pass `-Repair` to the PowerShell setup script for a clean Node dependency reinstall or `-NoShortcuts` to leave shortcuts alone.

## Installation and checks

Use x64 Windows, x64 Node.js 24.12 or newer, PowerShell 7, x64 Python 3.11 or newer with venv support, and Microsoft Edge for browser tools. The launcher expects standard Windows installation paths. Install Excel only if you need native legacy XLS editing.

Tool names and routine summaries use plain text. The console marks tunnel readiness with ✅, approval requests with 🔐 and failures with ⚠️. ChatGPT may also show a marker when a deletion, process termination, browser sign-in handoff or disconnect starts. The session log keeps detailed stage events up to its existing event limit.

Clone or download the repository into a dedicated folder, stop any running Private Desktop instance in that folder, and double-click [Setup-Private-Desktop.cmd](Setup-Private-Desktop.cmd), or run from PowerShell 7 as a non-elevated user:

~~~powershell
.\Setup-Private-Desktop.ps1
~~~

Choose ENABLE for the recommended fixed-drive scope, ALL for currently connected fixed and removable drive letters (authorization follows the letters, including future devices using them), or WORKSPACE for a narrower scope. Setup installs pinned dependencies, creates local settings and the workspace, builds the helpers and runs local checks. To explicitly select the scope from your own terminal, use `-Scope FixedDrives`, `-Scope AllLocalDrives` or `-Scope Workspace`; `-ConfigureOnly` prepares local settings without installing dependencies. Add `-FullTests` to run regression tests (requires Edge; native Excel test is skipped if Excel is not registered). Existing settings are preserved on reruns. New installs default to a 240-minute session, 16 terminal sessions, 4 MiB terminal-output buffer and 32 MiB edit limit; existing installations can change the numerical resource limits locally or through set_config_value approved in ChatGPT, followed by restart.

Then open the Windows app or follow the command-line connection instructions above. You need your own eligible OpenAI account and tunnel; this is self-hosted source, not a packaged consumer installer.

Stop Private Desktop before rebuilding helpers. The installer scripts verify pinned executable hashes. The verification script checks PowerShell and Python source syntax, TypeScript, pinned dependencies, Python requirements, the optional npm advisory audit and optional tests. Tests use disposable data and an authenticated local bridge; no real tunnel key is needed. The live tunnel, headed browser windows and ChatGPT controls require interactive verification.

For source attribution and the transport architecture, see [REVIEW.md](REVIEW.md) and [third-party notices](vendor/desktop-commander/NOTICE.md). The connection-only diagnostic remains available through [Start-Probe.cmd](Start-Probe.cmd); it does not enable desktop tools.
