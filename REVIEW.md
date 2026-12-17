# Architecture and dependencies

Private Desktop runs an authenticated MCP bridge on a random loopback port. The pinned OpenAI tunnel client polls outbound over HTTPS; no public listener or inbound firewall rule is configured. The local header secret is generated per bridge. Tunnel authentication does not independently verify the identity of each caller, so use a private, unshared tunnel. The runtime key is restricted to the intended tunnel permissions and is supplied locally. ChatGPT review, guarded file operations and job-owned process trees provide defense in depth. Shells run with the Windows user's normal privileges.

## How a desktop review works

The exposed Remote Desktop Commander review tool separates presenting a request from running it. Private Desktop follows the [MCP Apps data and render tool pattern](https://developers.openai.com/plugins/build/chatgpt-ui) with a server-generated request ID. A blocked call that never reached this server has no stored ID and cannot be submitted via the review tool. The server does not accept replacement arguments at decision time.

The authenticated bridge creates a fresh MCP transport per POST. A pending decision lives in the desktop session, outside any one transport. This keeps human response time outside the [Secure MCP Tunnel request deadline](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels). This transport does not maintain a bidirectional channel for server-initiated elicitation. [Tool annotations](https://developers.openai.com/plugins/build/mcp-server) describe effects for host policy. They do not tell the desktop server that a person approved a particular invocation.

Only `review_device_call` advertises a versioned `text/html;profile=mcp-app` resource. The component initializes over the [MCP Apps host bridge](https://developers.openai.com/plugins/build/app-quickstart) and reads the tool-result notification. A private result field carries the exact preview, expiration time and a random 256-bit capability. The component checks its parent window and responds to a trusted button click. The app-only `terminal_review_decision` tool keeps its existing name and accepts only ID, capability and choice. It consumes the capability synchronously. An output decision has a fresh capability and releases already-held results. The server never trusts a tool name, a public ID, or an assistant-authored confirmation as evidence of the user's choice.

The request log records `approval.waiting`, `approval.review_requested`, resource requests and the actual decision or expiry. Resource reads may be cached. A pending record or a resource read does not establish successful rendering. Test with a person in a fresh ChatGPT conversation. Approve a benign PowerShell command and retrieve its output, decline another and check for zero execution events, then approve an isolated browser open and close it. Confirm that an ordinary `get_capabilities` call needs no Private Desktop review.

## Source and release provenance

- OpenAI [tunnel-client v0.0.23](https://github.com/openai/tunnel-client/releases/tag/v0.0.23). The installer verifies the pinned archive and executable; upstream notices are retained in the installed release directory.
- [DesktopCommanderMCP at 6c779d8](https://github.com/wonderwhy-er/DesktopCommanderMCP/tree/6c779d821e9b1180c189f3a7f4c1d2a9ccef3f26). The extracted timeout, newline, exact-match and process-wait utilities retain their [MIT license](vendor/desktop-commander/LICENSE) and [attribution](vendor/desktop-commander/NOTICE.md). The RDC hosted relay and telemetry are not used.
- Native search uses [ripgrep 16.0.0](https://github.com/BurntSushi/ripgrep/releases/tag/16.0.0), verified by [Install-Private-Desktop-Search.ps1](Install-Private-Desktop-Search.ps1).
- Native Windows terminal: node-pty. Browser: playwright-core and the installed Edge browser. MCP SDK, schema validation and exact JavaScript dependency versions are recorded in package.json and package-lock.json.
- Document processing uses the pinned Python packages in formats-requirements.txt. The Windows helper is compiled from windows/Helper.cs.

## Verification

Run Check-Private-Desktop.ps1 with -FullTests -Audit for local syntax, dependency, executable-integrity and automated behavioral checks. Test coverage includes authenticated local transport, file changes and path restrictions, approval scopes, search, document processing, process sessions, browser interactions and simulated tunnel recovery. Passing tests and a clean advisory audit do not prove absence of vulnerabilities. Live tunnel behavior, interactive consent, application compatibility, and Windows sign-in startup need separate verification on the intended machine.
