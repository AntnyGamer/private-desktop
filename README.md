# Private Desktop for Windows

Private Desktop is a local Windows MCP server connected to a private OpenAI tunnel. It manages authorized files, documents, terminal sessions, system diagnostics and isolated Edge browser sessions. It does not use the Desktop Commander hosted service.

## Connect

1. Close the running launcher or press Ctrl+C.
2. Open [Start-Private-PC.cmd](Start-Private-PC.cmd) as your normal, non-elevated Windows user.
3. Wait for `tunnel.ready`. A saved connection profile supplies the restricted runtime key and approval preference. Otherwise, follow the local prompts.
4. Create or select a private custom MCP plugin in ChatGPT using your dedicated OpenAI tunnel, then refresh its tools. Select the plugin in a chat to use it.

For a new installation, create a dedicated tunnel through [OpenAI Platform](https://platform.openai.com/settings/organization/tunnels), associate it with your personal ChatGPT workspace, and use a restricted runtime key with Tunnels Read and Use. Enter the tunnel ID and key only in the local launcher. Do not grant an administrator key. For saved startup, configure the tunnel ID locally in .runtime/tunnel.id before running the unattended setup.

Keep the tunnel private. Never publish the server, share its key or expose its loopback listener. Closing the launcher disconnects the client; account-side revocation additionally requires revoking the dedicated key and removing the connection.

## Local configuration

The local `settings.json` (created from [settings.example.json](settings.example.json)) controls the default workspace, ordinary authorized drives, additional named folders, allowed shells, write access, resource limits and terminal output review. Changes take effect after restarting. Use a dedicated local workspace. Absolute paths on configured drives, workspace-relative paths, home-relative paths and named folder aliases are accepted. Linked and protected paths, other user profiles, credentials and installation internals remain restricted. These rules are not a shell sandbox.

[Enable-Private-PC-Unattended.ps1](Enable-Private-PC-Unattended.ps1) creates a DPAPI-encrypted connection profile for the current Windows account and optionally registers a limited sign-in task. Run with `-ManualOnly` to save the profile without a task. [Disable-Private-PC-Unattended.ps1](Disable-Private-PC-Unattended.ps1) disables that setup. The saved profile supports ROUTINE or REVIEW, not unattended TRUST. Keep the runtime key out of chat, source control and screenshots. Software running under the same Windows account may be able to decrypt the profile.

## Approval modes

| Mode | Behavior |
| --- | --- |
| ROUTINE | Ordinary authorized file reads and edits, diagnostics, search and owned-session controls do not require repeated local prompts. Commands and sensitive operations are reviewed. |
| REVIEW | Local approval is required for requests, with separate output review where applicable. |
| TRUST | Manually granted for one session; many operations can run without local review, but mandatory sensitive-operation reviews remain. Not recommended for a shared tunnel. |

An approved local command or terminal input can include consent to share its subsequent text output. New input revokes the prior output grant; an explicit opt-out requests separate review. A public HTTPS fetch can combine request and output consent in ROUTINE mode. Previously returned local results can be recovered without repeating approval where the policy permits. Binary sharing, permanent deletion, unrelated process termination, browser clicks and form changes, and security configuration changes retain local review as applicable. ChatGPT may independently require confirmation. Denying an output review does not undo an executed action.

## Tools

- **Files:** metadata, paginated UTF-8 reads, line-range reads up to 256 MiB, hashes, exact block and multi-file edits, directory listing, guarded moves, copies up to 1 GiB, and reviewed single-file deletion. Replacement and deletion use expected hashes where required. Multi-file edits preflight all changes; commits are atomic per file, not across the batch.
- **Search:** persistent cancellable literal and Rust-regex content searches; glob, extension, exclusion, context and result-limit filters. Native ripgrep batches validated bytes, not unrestricted filesystem paths. Searchable files are bounded to 64 MiB; skipped and incomplete results are reported.
- **Formats:** PDF, DOCX, XLSX, XLSM, XLS and bounded JPEG previews. `read_file` detects document and spreadsheet formats. Structured document edits and rendering have size limits. PDF text extraction is not OCR. Legacy Excel editing uses installed Excel with explicit approval; existing XLSM edits retain VBA where supported without executing macros. Complex formatting fidelity is not guaranteed.
- **Terminal:** PowerShell and CMD support piped sessions and Windows ConPTY; SSH uses configured hosts and existing authentication. Set `wait_for=exit` for a one-shot command, `terminal=native` for an interactive Windows terminal, and use returned output cursors. Only owned process trees are stopped without arbitrary-PID review. Native output contains terminal control sequences.
- **Diagnostics:** storage, OS/process metadata, session status, tool-call stages and bounded result recovery. Call logs contain metadata, not arguments or returned payloads. Result recovery is in memory, bounded to 80 entries, 8 MiB and 30 minutes, and excludes browser content, raw images and binary data, and URL results.
- **Peers:** optional locally configured Windows SSH peers using [peers.example.json](peers.example.json) as a template. Peer access requires the existing authenticated peer launcher and its own policy; no second public listener is created.

## Browser

`browser_open` starts an isolated Microsoft Edge session for an explicitly approved public HTTPS origin. It expires after 20 minutes. Optional additional origins are for resources only. Existing Edge profiles, tabs, cookies and saved credentials are not attached.

Use `browser_snapshot` for paginated visible text and element references, `browser_navigate` for same-origin navigation, `browser_scroll` for scrolling, and `browser_screenshot` for viewport previews. Clicks and text-field changes require review of the current snapshot target. In ROUTINE mode, an explicit `share_screenshots=true` at session creation may authorize screenshots for that isolated session only. Otherwise each screenshot requires local sharing approval. Close with `browser_close`.

The local authenticated CONNECT proxy restricts TLS destinations and checks resolved public addresses before connecting. The browser does not provide arbitrary JavaScript, credential extraction, file uploads or downloads. Restrictions may break multi-domain sites and login flows. Website scripts and GET navigation may have side effects; sensitive-field recognition and redaction are best-effort, not a complete security sandbox. Treat page content as untrusted.

## Installation and checks

Use 64-bit Windows, Node.js 24.12 or newer, PowerShell 7, Python with venv support, and Microsoft Edge. The launcher expects standard Windows installation paths. For legacy XLS edits, install Excel. From the project directory in PowerShell 7:

~~~powershell
if (-not (Test-Path -LiteralPath settings.json)) { Copy-Item settings.example.json settings.json }
New-Item -ItemType Directory -Path Workspace -Force | Out-Null
npm ci --ignore-scripts --no-fund --no-audit
.\Install-TunnelClient.ps1
.\Install-Private-Desktop-Search.ps1
python -m venv .runtime\formats-env
.\.runtime\formats-env\Scripts\python.exe -m pip install -r formats-requirements.txt
.\Build-Private-PC-Helpers.ps1
.\Check-Private-Desktop.ps1 -FullTests -Audit
~~~

Stop Private Desktop before rebuilding helpers. The installer scripts verify pinned executable hashes. The verification script checks PowerShell and Python source syntax, TypeScript, pinned dependencies, Python requirements, the optional npm advisory audit and optional tests. Tests use disposable data and an authenticated local bridge; no real tunnel key is needed. The live tunnel, headed browser windows and approval dialogs require interactive verification.

For source attribution and the transport architecture, see [REVIEW.md](REVIEW.md) and [third-party notices](vendor/desktop-commander/NOTICE.md). The connection-only diagnostic remains available through [Start-Probe.cmd](Start-Probe.cmd); it does not enable desktop tools.
