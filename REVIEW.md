# Architecture and dependencies

Private Desktop runs an authenticated MCP bridge on a random loopback port. The pinned OpenAI tunnel client polls outbound over HTTPS; no public listener or inbound firewall rule is configured. The local header secret is generated per bridge. Tunnel authentication does not independently verify the identity of each caller, so use a private, unshared tunnel. The runtime key is restricted to the intended tunnel permissions and is supplied locally. Local approval, guarded file operations and job-owned process trees provide defense in depth; shells run with the Windows user's normal privileges.

## Source and release provenance

- OpenAI [tunnel-client v0.0.23](https://github.com/openai/tunnel-client/releases/tag/v0.0.23). The installer verifies the pinned archive and executable; upstream notices are retained in the installed release directory.
- [DesktopCommanderMCP at 6c779d8](https://github.com/wonderwhy-er/DesktopCommanderMCP/tree/6c779d821e9b1180c189f3a7f4c1d2a9ccef3f26). The extracted timeout, newline, exact-match and process-wait utilities retain their [MIT license](vendor/desktop-commander/LICENSE) and [attribution](vendor/desktop-commander/NOTICE.md). The RDC hosted relay and telemetry are not used.
- Native search uses [ripgrep 16.0.0](https://github.com/BurntSushi/ripgrep/releases/tag/16.0.0), verified by [Install-Private-Desktop-Search.ps1](Install-Private-Desktop-Search.ps1).
- Native Windows terminal: node-pty. Browser: playwright-core and the installed Edge browser. MCP SDK, schema validation and exact JavaScript dependency versions are recorded in package.json and package-lock.json.
- Document processing uses the pinned Python packages in formats-requirements.txt. The Windows helper is compiled from windows/Helper.cs.

## Verification

Run Check-Private-Desktop.ps1 with -FullTests -Audit for local syntax, dependency, executable-integrity and automated behavioral checks. Test coverage includes authenticated local transport, file changes and path restrictions, approval scopes, search, document processing, process sessions, browser interactions and simulated tunnel recovery. Passing tests and a clean advisory audit do not prove absence of vulnerabilities. Live tunnel behavior, interactive consent, application compatibility, and Windows sign-in startup need separate verification on the intended machine.
