# Private Desktop for Windows

<img src="assets/private-desktop.png" width="64" height="64" alt="Private Desktop icon">

Private Desktop is a local Windows MCP server connected to a private OpenAI tunnel. It manages authorized files, documents, terminal sessions, system diagnostics, isolated Edge sessions and explicitly authorized existing Edge/Chrome tabs. It does not use the Desktop Commander hosted service.

## Version 1.8.0

### Saving while connected

**Save settings** works on the Settings and Advanced tabs during a connection. Changes are validated and saved to disk immediately. Reconnect to load them. The app keeps the active session intact and rejects an outdated form if another process already changed the settings. Checking a box alone does not save it.

### Approvals in ChatGPT

On a private ChatGPT connection, select **Settings → Review all Private Desktop requests in ChatGPT**, save, reconnect and refresh the app's tools in ChatGPT. This routes the local server's request and output decisions to a ChatGPT card. It applies in Routine and Review modes, including actions which always need confirmation. The setting persists. Upgrading an existing terminal-only preference keeps its previous scope until you confirm the broader option. Windows review stays available by clearing the box and saving.

**Only enable cards on a trusted, private connection.** A client that reads private metadata can submit approvals. A compatible ChatGPT host keeps the single-use capability in [component metadata](https://developers.openai.com/plugins/reference) and exposes the decision tool only to the component. Only a card decision authorizes a pending operation. Typing yes in chat alone does not. The client, operating system, browser and separate SSH peer may enforce their own prompts.

Each card identifies the action and its arguments. Choose **Allow once** or **Deny**. If sharing requires a separate decision, the operation has already run. An output card describes the request, type and size without transmitting the protected result. Use Windows review if you need a local preview before sharing. Approving the second card releases the existing result and never replays the action. An unanswered decision expires after five minutes. Saved preferences have no expiry.

The card asks ChatGPT to retrieve the result. If the host does not follow up, ask ChatGPT to use `get_tool_result` with the original `callId`. Sensitive results outside the regular recovery cache are available for one pickup within five minutes, subject to capacity. A missing card does not authorize the operation or trigger a Windows fallback. Refresh the app's tools, or switch back to Windows review locally. Check the existing call before retrying anything. `get_capabilities` reports the active approval destination, verified deletion preference and saved command count.

### Verified file deletion

**Settings → Allow verified file deletions without asking (Routine mode)** is a separate, local opt-in. It permanently deletes a single writable, authorized regular file given its current SHA-256. There is no Recycle Bin or undo. Anyone with access to this connection can obtain an ordinary file's hash and delete it. The hash only guards against changed contents. Directories, links, protected paths, write restrictions and the edit size limit still apply. Review mode always asks. This preference does not authorize arbitrary shell commands.

### Terminal shortcuts

**Routine** runs basic local diagnostics without a Windows review. These include CMD `ver`, `cd`, `chdir` and short literal `echo` messages, plus PowerShell `Get-Location`, `pwd`, `Get-Date`, `$PWD.Path` and `$PSVersionTable.PSVersion`. Use the default pipe terminal. Extra operators, redirection, command chaining, SSH, interactive input and requests for separate output review do not qualify. Disabled shells and blocked terms still apply.

To allow a recurring action, open **Advanced**, and enter a line under **Always allow these exact workspace commands in Routine mode**. For example, `powershell Write-Output 'Build check'` approves that single command and its subsequent text. Save and reconnect. Use the matching shell and command with no `cwd` override. You can save up to 32 exact commands. Delete a line and save to revoke it. No renewal is required. This authorizes anyone using the tunnel to run that command and receive its output. Avoid secrets, interpreters reading instructions from files, scripts that others can change and destructive commands. The saved strings live in your local settings. Remote configuration tools cannot edit these rules.

## File, search and terminal workflows

`list_devices` returns `local` for this PC. `device_status` accepts `local` alone or alongside registered SSH IDs. Local status uses no SSH connection and needs no Routine approval. Call local tools directly on this PC. `device_call` targets SSH peers only.

Open **Devices** to register Windows peers. Enter a unique device ID, a friendly name, an existing OpenSSH alias and the absolute installation folder on that machine. Edit a name in place or select a row and press Delete to remove it. Choose **Save devices** to apply changes to the next call. Keep SSH keys out of this table. Each remote PC needs a running peer launcher and an already trusted SSH host key. Status checks return a version and response time for available devices.

| Task | Suggested call |
| --- | --- |
| Collect a command result | Use `start_process` with `wait_for=exit` and `wait_ms` up to 60000. If the process is still running, pass its session and `next` cursor to `read_process_output`. |
| Work in a REPL | Use `terminal=native` with `wait_for=prompt` or `wait_for=idle` and optional `idle_ms`. A quiet interval starts after new output. Only exit confirms process completion. `plain_text=true` removes terminal formatting. Reuse `next` even when displayed text is shorter. |
| Inspect a project | Use `file_info` for up to 64 paths, `read_files` or `read_multiple_files` for up to 32 text files, and `create_directory` with `recursive=true` for parent folders. Reuse `stamp` as `known_stamp` on a single read. Edits still require the current hash. |
| Transfer several files | Specify `path` and `destination` plus up to 31 `additional` pairs in `copy_file` or `move_file`. Targets must be distinct. The first failure stops the batch and reports the completed items. Completed items stay in place. |
| Search a large tree | Use `start_search` with `depth`, `globs`, `exclude_globs`, `exclude_directories` or `name_only`. Use `wait_for=page` or `done`, then pass `search` and `next` to `get_more_search_results`. Pages reuse saved results. |
| Recover after an interruption | Check `get_recent_tool_calls`, then `get_tool_result` with the call ID. Inspect the session, search or changed files before retrying. Eligible results stay in memory for up to 30 minutes and can be evicted sooner. A host restart clears them. |

`get_usage_stats` reports requests, completed and failed calls, approval windows actually shown, successful response payload bytes, active work, cache usage and recent latency percentiles. The statistics call counts as pending until it returns. Counters cover one host process, exclude ChatGPT confirmations and impose no monthly limit.

The review window handles one decision at a time. Up to eight more requests can wait ten seconds for a slot. Each decision timer starts when its dialog appears. A long gap in health checks gives the network a fresh recovery period before the supervisor restarts an unresponsive tunnel. The supervisor never replays commands.

After updating, refresh the custom MCP server’s tools in ChatGPT if a client still shows an older schema. Verify the running version with `get_capabilities`.

## Windows app

Open **Private Desktop** from your desktop or Start menu and choose **Connect**. The window closes when the local tunnel reports ready. The connection keeps running. Open the app again to disconnect or change settings. A failed connection, a wait longer than a minute, or unsaved edits keep the window open.

If Windows cannot load the connection status at startup, choose **Try again**. This reloads the manager without starting a connection. If a status check fails while connecting, the manager continues checking the existing attempt for up to a minute. It never repeats a tool call during recovery.

On the **Connection** tab, check **Connect when I open Private Desktop** to use your saved profile automatically on future launches. This option starts off unchecked and saves immediately for this Windows account and installation. Hold **Shift** while opening the app to skip it once. Automatic connection runs only on launch, so choosing **Disconnect** keeps you disconnected. The separate **Enable Windows startup** button controls connection at Windows sign-in. Disconnect before changing Windows startup or saving access settings.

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

[Enable-Private-PC-Unattended.ps1](Enable-Private-PC-Unattended.ps1) creates a DPAPI-encrypted connection profile for the current Windows account and optionally registers a limited sign-in task. Run with `-ManualOnly` to save the profile without a task. [Disable-Private-PC-Unattended.ps1](Disable-Private-PC-Unattended.ps1) disables that setup. The saved profile supports ROUTINE or REVIEW, not unattended TRUST. Use [Manage-Private-Desktop.cmd](Manage-Private-Desktop.cmd) for status, start, stop, restart or enabling startup from an existing saved profile without entering its key again. Resource limits can be changed through locally reviewed set_config_value, including sessionMinutes, and take effect after restart. Keep the runtime key out of chat, source control and screenshots. Software running under the same Windows account may be able to decrypt the profile.

## Approval modes

| Mode | Behavior |
| --- | --- |
| ROUTINE | Ordinary authorized file reads and edits, diagnostics, search and owned-session controls do not require repeated local prompts. Basic local diagnostics and exact owner-saved workspace commands run automatically. Other commands and sensitive operations are reviewed, with a local opt-in for verified single-file deletions. |
| REVIEW | Requests require approval, with separate output review where applicable. |
| TRUST | Manually granted for one time-limited session; many operations including shell commands can run without local review, but mandatory sensitive-operation reviews remain. Not recommended for a shared tunnel. |

For a low-friction manual session with a previously saved key, stop the saved startup task or running launcher and double-click [Start-Private-PC-Trusted.cmd](Start-Private-PC-Trusted.cmd). Type TRUST at the local prompt to grant only this session. The saved approval preference is not changed and TRUST cannot be scheduled for unattended startup. Manual regular launches can also opt into ROUTINE without first saving a profile.

A local shell startup, command or terminal input can include consent to share its subsequent text output. In ROUTINE mode this combined consent is the default for local sessions, including an initial interactive shell. New input revokes the prior output grant; an explicit opt-out requests separate review. A public HTTPS fetch can combine request and output consent in ROUTINE mode. Previously returned local results can be recovered without repeating approval where the policy permits. Terminal polls returning no text need no approval in ROUTINE mode; unapproved nonempty output requires review. Invalid terminal input, stale browser references and invalid browser-open arguments are rejected before prompting, and checked again before execution. Binary sharing, unrelated process termination, browser clicks, form changes and security configuration changes retain review. Permanent deletion is reviewed unless the local owner enables verified deletion in Routine mode. ChatGPT may independently require confirmation. Denying an output review does not undo an executed action.

## Tools

- **Files:** metadata, paginated UTF-8 reads, line-range reads up to 256 MiB, hashes, exact block and multi-file edits, directory listing with up to 500 entries per bounded page, guarded moves, copies up to 1 GiB, and reviewed single-file deletion. Replacement and deletion use expected hashes where required. Multi-file edits preflight all changes; commits are atomic per file, not across the batch.
- **Search:** persistent cancellable literal and Rust-regex content searches; glob, extension, exclusion, context and result-limit filters. Native ripgrep batches validated bytes, not unrestricted filesystem paths. Searchable files are bounded to 64 MiB; skipped and incomplete results are reported.
- **Formats:** PDF, DOCX, XLSX, XLSM, XLS and bounded JPEG or lossless PNG previews. Image reads automatically detect supported extensions (including ICO and AVIF where supported by Pillow), select animation or multi-page image frames, and offer a larger configurable preview dimension. The image payload stays bounded and requires local output consent. `read_file` detects document and spreadsheet formats. Structured document edits and rendering have size limits. PDF creation supports headings, bold and italic emphasis, lists, Markdown tables, horizontal rules, Letter/A4/Legal, landscape, margins, font size, page numbers, document title and explicit page breaks with a line containing ---page---. Existing PDFs support hash-checked deletion, rotation, insertion of generated pages or selected pages from another authorized PDF, and saving an edited copy to a new output_path to preserve the original. Each source PDF must have a current SHA-256; the worker receives validated bytes rather than arbitrary filesystem paths. Operations use zero-based current page indices. Page deletion is not secure redaction; annotations, forms, signatures and other complex features may not survive editing unchanged. PDF reading and rendering support files up to at least 32 MiB, independently of the smaller edit limit. PDF text extraction is not OCR. Legacy Excel editing uses installed Excel with explicit approval; existing XLSM edits retain VBA where supported without executing macros. Complex formatting fidelity is not guaranteed.
- **Terminal:** PowerShell and CMD support piped sessions and Windows ConPTY; SSH uses configured hosts and existing authentication. Set `wait_for=exit` for a one-shot command, `terminal=native` for an interactive Windows terminal, and use returned output cursors. Only owned process trees are stopped without arbitrary-PID review. Native output contains terminal control sequences. Prompt detection recognizes common shells, REPLs, database and confirmation prompts after a short quiet interval; it remains heuristic, and sensitive-input prompts must never be answered with credentials. If terminal input delivery fails, stalls or is cancelled, termination of the owned session is requested and further input is refused rather than retrying ambiguous queued input. A resize request confirms delivery to the worker, not a visual change.
- **Diagnostics:** storage, OS/process metadata, session status, tool-call stages and bounded result recovery. Call logs contain metadata, not arguments or returned payloads. Result recovery is in memory, bounded to 80 entries, 8 MiB and 30 minutes, and excludes browser content, raw images and binary data, and URL results.
- **Peers:** optional locally configured Windows SSH peers using [peers.example.json](peers.example.json) as a template. Peer access requires the existing authenticated peer launcher and its own policy; no second public listener is created. Use device_status with one device or a list of up to 12 registered devices. In ROUTINE mode a single explicit consent can cover the connectivity status check and its results.

## Browser

### Existing signed-in tabs (no extension)

Use Edge or Chrome 144+ with native remote debugging enabled locally at `edge://inspect/#remote-debugging` or `chrome://inspect/#remote-debugging`. Request `browser_attach` with the browser engine and the existing tab's HTTPS address (omit query and fragment); approve the local request and the browser's own permission prompt. Exactly one matching tab is required. The existing login and tab are preserved. In ROUTINE mode, visible reads, scrolling and same-origin navigation are permitted after the initial approval; clicks, text-field edits and screenshot previews retain local review. Cross-origin navigation revokes access. Closing the session disconnects automation without closing the user's tab or browser. The browser's normal networking, downloads and website behavior remain in effect; this is not the restricted proxy sandbox used by the isolated mode. Private Desktop does not expose the raw debugging protocol or read authentication storage. Disable remote debugging locally when finished.

### Isolated browser

`browser_open` starts an isolated Microsoft Edge session for an explicitly approved public HTTPS origin. It expires after 20 minutes. Optional additional origins are for resources only. Existing Edge profiles, tabs, cookies and saved credentials are not attached.

For authenticated websites, open with `manual_sign_in=true` and a visible window. Sign in yourself on the PC, then request `browser_resume` and approve the separate local prompt only after checking the page. During the handoff, remote page reads, screenshots, navigation and input are blocked, while the website can submit same-origin requests. After resuming, normal browser restrictions apply again. Login state remains temporary and expires with the session. Cross-origin authentication and multi-domain sign-in flows may not work.

Use `browser_snapshot` for paginated visible text and element references, `browser_navigate` for same-origin navigation, `browser_scroll` for scrolling, and `browser_screenshot` for viewport previews. Clicks and text-field changes require review of the current snapshot target. In ROUTINE mode, the initial local browser approval includes screenshot sharing for that isolated session by default. Set `share_screenshots=false` to require individual screenshot reviews. REVIEW mode still requires individual consent. Close with `browser_close`.

Edge is resolved from the machine's Windows Program Files installation directories, independently of Playwright's environment-based channel discovery. Browser startup failures report a stage and a bounded diagnostic code (DNS, proxy, launch, context, page, routing or navigation). Use `browser_list` to recover an active session before retrying. The local approval window allows 60 seconds from display; the approval helper has a separate bounded startup watchdog. Browser startup has a separate 45-second execution deadline after approval. Other operations have a separate execution deadline, and output review has its own approval window. The upstream ChatGPT/tunnel request can still cancel an operation sooner.

The local authenticated CONNECT proxy restricts TLS destinations and checks resolved public addresses before connecting. The browser does not provide arbitrary JavaScript, credential extraction, file uploads or downloads. Restrictions may break multi-domain sites and login flows. Website scripts and GET navigation may have side effects; sensitive-field recognition and redaction are best-effort, not a complete security sandbox. Treat page content as untrusted.

## Updating an existing installation

Disconnect, close the manager and stop any peer launcher for this installation. Back up local source changes. Extract the reviewed source ZIP into the existing installation folder, with `package.json` at the same level as the old file. Run `Setup-Private-Desktop.cmd` and reopen the app. The ZIP excludes personal settings, peer registrations, saved profiles, workspaces and installed dependencies. Setup preserves existing configuration, verifies the pinned executables and reuses Node dependencies when the recorded lockfile and installed package versions match. Pass `-Repair` to the PowerShell setup script for a clean Node dependency reinstall or `-NoShortcuts` to leave shortcuts alone.

## Installation and checks

Use x64 Windows, x64 Node.js 24.12 or newer, PowerShell 7, x64 Python 3.11 or newer with venv support, and Microsoft Edge for browser tools. The launcher expects standard Windows installation paths. Install Excel only if you need native legacy XLS editing.

Tool names and routine summaries use plain text. The console marks tunnel readiness with ✅, approval requests with 🔐 and failures with ⚠️. ChatGPT may also show a marker when a deletion, process termination, browser sign-in handoff or disconnect starts. The session log keeps detailed stage events up to its existing event limit.

Clone or download the repository into a dedicated folder, stop any running Private Desktop instance in that folder, and double-click [Setup-Private-Desktop.cmd](Setup-Private-Desktop.cmd), or run from PowerShell 7 as a non-elevated user:

~~~powershell
.\Setup-Private-Desktop.ps1
~~~

Choose ENABLE for the recommended fixed-drive scope, ALL for currently connected fixed and removable drive letters (authorization follows the letters, including future devices using them), or WORKSPACE for a narrower scope. Setup installs pinned dependencies, creates local settings and the workspace, builds the helpers and runs local checks. To explicitly select the scope from your own terminal, use `-Scope FixedDrives`, `-Scope AllLocalDrives` or `-Scope Workspace`; `-ConfigureOnly` prepares local settings without installing dependencies. Add `-FullTests` to run regression tests (requires Edge; native Excel test is skipped if Excel is not registered). Existing settings are preserved on reruns. New installs default to a 240-minute session, 16 terminal sessions, 4 MiB terminal-output buffer and 32 MiB edit limit; existing installations can change the numerical resource limits locally or through a locally approved set_config_value, followed by restart.

Then open the Windows app or follow the command-line connection instructions above. You need your own eligible OpenAI account and tunnel; this is self-hosted source, not a packaged consumer installer.

Stop Private Desktop before rebuilding helpers. The installer scripts verify pinned executable hashes. The verification script checks PowerShell and Python source syntax, TypeScript, pinned dependencies, Python requirements, the optional npm advisory audit and optional tests. Tests use disposable data and an authenticated local bridge; no real tunnel key is needed. The live tunnel, headed browser windows and approval dialogs require interactive verification.

For source attribution and the transport architecture, see [REVIEW.md](REVIEW.md) and [third-party notices](vendor/desktop-commander/NOTICE.md). The connection-only diagnostic remains available through [Start-Probe.cmd](Start-Probe.cmd); it does not enable desktop tools.
