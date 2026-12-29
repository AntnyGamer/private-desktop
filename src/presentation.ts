// Human-readable MCP presentation and shared console logging; tool identifiers and result schemas stay stable.
import { lstatSync, readFileSync } from "node:fs";
import { isSensitiveCommand, isSensitiveField, isSensitivePath, isSensitiveText, redactConsoleText, sanitizeConsoleUrl, sensitivePromptRe } from "./redact.ts";

const icon = readFileSync(new URL("../windows/assets/private-desktop.png", import.meta.url)).toString("base64");
export const serverIcon = { src: "data:image/png;base64," + icon, mimeType: "image/png", sizes: ["128x128"] };

const presentation: Record<string, [string, string]> = {
  file_job: ["Background file job", "Checking background file job"],
  file_info: ["File information", "Inspecting file information"],
  read_files: ["Read files", "Reading files"],
  list_directory: ["List directory", "Listing directory"],
  write_file: ["Write file", "Writing file"],
  edit_files: ["Edit files", "Processing file edits"],
  replace_in_files: ["Replace in files", "Processing batch replacements"],
  diff_files: ["Diff files", "Comparing files"],
  archive_files: ["Archive files", "Processing archive"],
  read_sqlite: ["Read SQLite", "Inspecting SQLite database"],
  create_directory: ["Create directory", "Creating directory"],
  remove_directory: ["Remove directory", "Removing directory"],
  transfer_file: ["Transfer file", "Transferring file"],
  list_active: ["List active sessions", "Listing active sessions"],
  start_process: ["Start process", "Starting process"],
  read_process_output: ["Read terminal output", "Reading terminal output"],
  send_input: ["Send terminal input", "Sending terminal input"],
  resize_terminal: ["Resize terminal", "Resizing terminal"],
  list_processes: ["List processes", "Listing processes"],
  stop_process: ["Stop process", "Stopping process"],
  read_file: ["Read file", "Reading file"],
  read_file_lines: ["Read file lines", "Reading file lines"],
  delete_file: ["Delete file", "Processing deletion request"],
  read_binary: ["Read binary file", "Reading binary file"],
  write_binary: ["Write binary file", "Processing binary write"],
  read_docx_xml: ["Read DOCX XML", "Reading document XML"],
  edit_docx: ["Edit DOCX", "Editing document"],
  write_pdf: ["Write or edit PDF", "Processing PDF"],
  edit_spreadsheet: ["Edit spreadsheet", "Editing spreadsheet"],
  start_search: ["Start search", "Starting search"],
  get_more_search_results: ["Read search results", "Retrieving search results"],
  stop_search: ["Stop search", "Stopping search"],
  list_devices: ["List devices", "Listing devices"],
  device_status: ["Device status", "Checking device status"],
  device_call: ["Call peer device", "Calling peer device"],
  get_config: ["Configuration", "Reading configuration"],
  list_remote_tool_calls: ["Tool call history", "Listing tool calls"],
  get_tool_result: ["Recover tool result", "Retrieving tool result"],
  read_url: ["Read public URL", "Fetching public URL"],
  browser_open: ["Open browser", "Opening isolated browser"],
  browser_attach: ["Attach existing tab", "Connecting to existing browser"],
  browser_resume: ["Resume browser", "Requesting signed-in page access"],
  browser_navigate: ["Navigate browser", "Navigating browser"],
  browser_snapshot: ["Inspect webpage", "Reading webpage"],
  browser_action: ["Browser action", "Performing browser action"],
  browser_wait: ["Wait for browser state", "Checking browser state"],
  browser_scroll: ["Scroll browser", "Scrolling browser"],
  browser_screenshot: ["Browser screenshot", "Capturing browser screenshot"],
  browser_close: ["Close browser", "Closing isolated browser"],
  get_local_help: ["Help", "Reading help"],
  list_local_drives: ["List drives", "Checking drive capacity"],
  kill_process: ["Terminate process", "Processing process termination"],
  set_config_value: ["Update configuration", "Processing configuration change"],
  shutdown: ["Disconnect", "Processing disconnect request"]
};

// Highlight only the start of actions that merit extra attention.
const invocationMarker: Record<string, string> = {
  delete_file: "⚠️ ", remove_directory: "⚠️ ", kill_process: "⚠️ ", browser_resume: "🔐 ", shutdown: "🔌 "
};

export function toolPresentation(name: string) {
  const item = presentation[name];
  if (!item) throw new Error("Missing presentation for " + name);
  const [label, verb] = item;
  return { title: label, _meta: { "openai/toolInvocation/invoking": (invocationMarker[name] ?? "") + verb + "…", "openai/toolInvocation/invoked": label } };
}

// Activity summaries are intentionally metadata-only. Never include raw paths,
// commands, queries, input, URLs, identifiers supplied by the user, or contents.
const amount = (value: unknown) => typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
const countOf = (value: unknown) => Array.isArray(value) ? value.length : 0;
const quantity = (n: number, unit: string) => n + " " + (unit === "entry" && n !== 1 ? "entries" : unit + (n === 1 ? "" : "s"));
const shellLabel = (value: unknown) => value === "powershell" ? "PowerShell" : value === "cmd" ? "CMD" : value === "ssh" ? "SSH" : "terminal";
const safeWait = (value: unknown) => value === "exit" ? "exit" : value === "prompt" ? "prompt" : value === "idle" ? "idle" : "output";

function commandFamily(value: unknown) {
  if (typeof value !== "string") return "";
  const git = /^\s*git(?:\.exe)?\s+(status|diff|log|show|fetch|pull|push|commit|add|switch|branch|merge|rev-parse|ls-files|grep)\b/i.exec(value);
  if (git) return "starts with git " + git[1]!.toLowerCase();
  const gh = /^\s*gh(?:\.exe)?\s+(pr|issue|repo|release)\s+(view|list|create|edit|merge|checks|diff|close)\b/i.exec(value);
  if (gh) return "starts with gh " + gh[1]!.toLowerCase() + " " + gh[2]!.toLowerCase();
  const known = /^\s*(npm|node|python|pwsh|dotnet|tsc|Get-Content|Get-ChildItem|Get-Item|Get-FileHash|Select-String)\b/i.exec(value);
  return known ? "starts with " + known[1]!.toLowerCase() : "";
}

function fileKind(value: unknown) {
  if (typeof value !== "string") return "";
  const ext = /\.(ts|tsx|js|jsx|ps1|cs|py|json|md|txt|csv|pdf|docx|xlsx|xls|xlsm|html|css|cmd|bat|zip|tar|gz|tgz|yml|yaml|toml|xml|sql|go|rs|java|c|cpp|h|sh|png|jpg|jpeg|webp)$/i.exec(value)?.[1]?.toLowerCase();
  return ext ? ext.toUpperCase() : "";
}

function fileKinds(values: unknown[]) {
  const kinds = [...new Set(values.map(fileKind).filter(Boolean))];
  return kinds.length ? "; " + kinds.slice(0, 3).join(", ") + (kinds.length > 3 ? ", other types" : "") : "";
}

export function activityRequest(name: string, a: Record<string, unknown>): string {
  switch (name) {
    case "start_process": {
      const command = typeof a.command === "string" && a.command.length > 0;
      const wait = a.wait_for ?? (a.terminal === "native" || a.shell === "ssh" ? "prompt" : command ? "exit" : "output");
      return [shellLabel(a.shell) + (command ? " command" : " session"), a.terminal === "native" ? "native terminal" : "pipe", commandFamily(a.command), "wait for " + safeWait(wait)].filter(Boolean).join("; ");
    }
    case "read_process_output": return "existing terminal; wait for " + safeWait(a.wait_for);
    case "send_input": return "send input to existing terminal (input text hidden); wait for " + safeWait(a.wait_for);
    case "stop_process": return "stop an owned terminal session";
    case "resize_terminal": return "resize an owned terminal session";
    case "file_info": return quantity(countOf(a.paths), "path") + fileKinds(Array.isArray(a.paths) ? a.paths : []) + (a.include_sha256 === true ? "; include hashes" : "");
    case "read_files": return quantity(countOf(a.paths), "file") + fileKinds(Array.isArray(a.paths) ? a.paths : []);
    case "read_file": return "read file" + fileKinds([a.path]);
    case "read_file_lines": return quantity(Array.isArray(a.sections) ? a.sections.length : 1, "line range") + fileKinds(Array.isArray(a.sections) ? a.sections.map(v => v?.path) : [a.path]);
    case "edit_files": return (a.apply === true ? "apply edits to " : "preview edits for ") + quantity(countOf(a.files), "file") + fileKinds(Array.isArray(a.files) ? a.files.map(v => v?.path) : []) + "; " + quantity(Array.isArray(a.files) ? a.files.reduce((n, v) => n + countOf(v?.edits), 0) : 0, "replacement");
    case "replace_in_files": return (a.apply === true ? "apply batch replace to " : "preview batch replace in ") + quantity(Array.isArray(a.expected_files) ? a.expected_files.length : 1, "path") + (a.regex === true ? "; regex" : "; literal");
    case "read_sqlite": return "SQLite " + (a.action === "query" ? "query" : a.action === "schema" ? "schema" : "tables") + fileKinds([a.path]);
    case "remove_directory": return (a.recursive === true ? "recursive " : "empty ") + "directory (" + (a.mode === "permanent" ? "permanent" : "recycle") + ")";
    case "write_file": return (a.mode === "append" ? "append to file" : a.mode === "replace" ? "replace file" : "create file") + fileKinds([a.path]);
    case "list_directory": return (a.format === "tree" ? "directory tree" : "directory listing") + (a.recursive === true ? "; recursive" : "");
    case "diff_files": return "compare file" + fileKinds([a.path, a.other_path]);
    case "archive_files": return (a.action === "create" ? "create archive" : a.action === "extract" ? "extract archive" : "list archive") + fileKinds([a.path]);
    case "delete_file": return quantity(1 + countOf(a.additional), "file") + (a.mode === "recycle" ? " (recycle)" : " (permanent)");
    case "transfer_file": return (a.mode === "move" ? "move " : "copy ") + quantity(1 + countOf(a.additional), "item");
    case "start_search": return (a.in_content === true ? "file content" : "file name") + "; " + (a.regex === true ? "regex" : "literal") + " search" + (countOf(a.exclude_directories) ? "; " + quantity(countOf(a.exclude_directories), "directory exclusion") : "");
    case "get_more_search_results": return "next page of existing search";
    case "stop_search": return "cancel an owned search";
    case "device_status": return (a.all === true ? "all registered devices" : quantity(Array.isArray(a.devices) ? a.devices.length : 1, "device")) + (a.include_tools === false ? "; compact status" : "");
    case "device_call": return "registered remote PC";
    case "browser_attach": return a.list_tabs === true ? "list existing browser tabs" : "attach to existing browser tab";
    case "browser_open": return a.manual_sign_in === true ? "isolated browser; manual sign-in" : "isolated browser";
    case "read_url": return "public web request";
    default: return "";
  }
}

const activityResultTools = new Set(["start_process", "send_input", "read_process_output", "start_search", "get_more_search_results", "edit_files", "replace_in_files", "read_files", "read_file_lines", "file_info", "list_directory", "transfer_file", "delete_file", "read_sqlite", "device_status"]);

function activityResultData(name: string, d: any): string {
  if (!activityResultTools.has(name) || !d || typeof d !== "object") return "";
  if (name === "start_process" || name === "send_input" || name === "read_process_output") {
    const exit = typeof d.exit === "number" && Number.isSafeInteger(d.exit) ? d.exit : undefined;
    const state = d.done === true ? (exit === undefined ? "process ended" : "process exited " + exit) : d.possiblePrompt === true ? "prompt detected; process still running" : "process still running";
    return state + "; " + quantity(typeof d.output === "string" ? d.output.length : 0, "character") + (d.more === true ? "; more output available" : "");
  }
  if (name === "start_search" || name === "get_more_search_results") {
    const available = amount(d.available) ?? countOf(d.results);
    return quantity(available, "match") + (d.error ? "; search ended with an error" : d.done === true ? "; search finished" : "; search continuing") + (d.truncated === true ? "; results truncated" : "") + (amount(d.scanned) !== undefined ? "; " + quantity(amount(d.scanned)!, "entry") + " scanned" : "");
  }
  if (name === "edit_files") {
    if (Array.isArray(d.committed)) return quantity(d.committed.length, "file") + " saved" + (d.status === "partial_or_failed" ? "; incomplete batch" : "");
    return "edit preview returned";
  }
  if (name === "replace_in_files") {
    if (d.status === "preview") return quantity(amount(d.totalFiles) ?? 0, "file") + "; " + quantity(amount(d.totalReplacements) ?? 0, "replacement") + " previewed";
    if (Array.isArray(d.committed)) return quantity(d.committed.length, "file") + " updated" + (d.status === "partial_or_failed" ? "; incomplete batch" : "");
    return "batch replace completed";
  }
  if (name === "read_sqlite") {
    if (d.action === "tables") return quantity(amount(d.count) ?? 0, "table");
    if (d.action === "query") return quantity(amount(d.rowCount) ?? 0, "row") + (d.truncated === true ? "; truncated" : "");
    return "schema returned";
  }
  if (name === "read_file_lines") {
    const rows = Array.isArray(d) ? d : [d];
    const total = rows.reduce((n: number, v: any) => n + (amount(v?.lineCount) ?? 0), 0);
    return quantity(total, "line") + " returned" + (rows.some((v: any) => v && v.error !== undefined) ? "; some reads failed" : "");
  }
  if (name === "read_files" || name === "file_info") {
    const rows = Array.isArray(d) ? d : [d];
    return quantity(rows.length, "result") + (rows.some((v: any) => v && v.error !== undefined) ? "; some requests failed" : "");
  }
  if (name === "list_directory") return quantity(amount(d.entries) ?? countOf(d.results), "entry") + (d.complete === false || d.truncated === true ? "; more may be available" : "");
  if (name === "device_status") {
    const rows = Array.isArray(d.devices) ? d.devices : [d];
    return rows.filter((v: any) => v?.online === true).length + " of " + rows.length + " online";
  }
  if (Array.isArray(d.completed)) return quantity(d.completed.length, "item") + " completed" + (d.status === "partial_or_failed" ? "; incomplete batch" : "");
  return "";
}

export function activityResult(name: string, text: string): string {
  // Parse only already-returnable JSON. Pick fixed labels and numeric counts,
  // never an arbitrary message or string from a result.
  if (!activityResultTools.has(name)) return "";
  try { return activityResultData(name, JSON.parse(text)); } catch { return ""; }
}

// --- Shared console logging (used by both ChatGPT relay console and Private Tunnel console) ---

export type LogLevel = "standard" | "detailed";

export function parseLogLevel(raw: string | undefined | null): LogLevel | null {
  const value = (raw ?? "").trim();
  if (value === "detailed") return "detailed";
  // Map legacy "compact" and "off" values to concise "standard" output so the
  // two-state Console activity checkbox always reflects actual console behavior.
  if (value === "standard" || value === "compact" || value === "off") return "standard";
  return null;
}

export function readBoundedPreference<T extends string>(filePath: string, parse: (raw: string) => T | null, fallback: T): T {
  try {
    const info = lstatSync(filePath);
    if (!info.isFile() || info.isSymbolicLink() || info.size > 32) return fallback;
    return parse(readFileSync(filePath, "utf8")) ?? fallback;
  } catch {
    return fallback;
  }
}

export function readLogLevelPreference(filePath: string, fallback: LogLevel = "detailed"): LogLevel {
  return readBoundedPreference(filePath, parseLogLevel, fallback);
}

export function shouldUseColor(
  stream: { isTTY?: boolean; hasColors?: () => boolean } = process.stdout,
  env: NodeJS.ProcessEnv = process.env
): boolean {
  if (env.NO_COLOR) return false;
  if (env.TERM === "dumb") return false;
  if (env.FORCE_COLOR === "0") return false;
  if (env.FORCE_COLOR) return true;
  if (env.PRIVATE_PC_CONSOLE_COLOR === "1") return true;
  return typeof stream.hasColors === "function" ? stream.hasColors() : Boolean(stream.isTTY);
}

const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)/g;
const ANSI_STR_RE = /\x1b[P^_X][\s\S]*?(?:\x07|\x1b\\|$)/g;
const ANSI_CSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const ANSI_ESC_RE = /\x1b[@-Z\\-_]/g;
const BIDI_ZW_RE = /[\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g;
const CTRL_MULTILINE_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;
const CTRL_SINGLE_RE = /[\x00-\x1f\x7f-\x9f]/g;

/** Removes terminal escape sequences and control characters from untrusted text. */
export function sanitizeConsoleText(raw: string, multiline = true): string {
  let clean = raw
    .replace(ANSI_OSC_RE, "")
    .replace(ANSI_STR_RE, "")
    .replace(ANSI_CSI_RE, "")
    .replace(ANSI_ESC_RE, "")
    .replace(/\x1b/g, "")
    .replace(BIDI_ZW_RE, "");
  if (multiline) {
    clean = clean.replace(/\r\n/g, "\n").replace(/\r/g, "\n").replace(/\t/g, "  ").replace(CTRL_MULTILINE_RE, "");
  } else {
    clean = clean.replace(/\r\n|\r|\n/g, " ").replace(/\t/g, " ").replace(CTRL_SINGLE_RE, "");
  }
  return clean;
}

function safeSlice(value: string, maxChars: number): string {
  if (maxChars <= 0) return "";
  if (value.length <= maxChars) return value;
  const last = value.charCodeAt(maxChars - 1);
  return value.slice(0, last >= 0xD800 && last <= 0xDBFF ? maxChars - 1 : maxChars);
}

function truncateBlock(raw: string, maxChars: number, maxLines: number, redact = false): { lines: string[]; note?: string } {
  // For very large strings without a PEM header, redact only a bounded prefix extended to the next
  // whitespace/newline boundary so we don't scan up to 1 MiB only to show 12-30 lines.
  let source = raw;
  let clippedBeforeSanitize = false;
  let rawTotalLines: number | undefined;
  const rawTotalChars = raw.length;
  if (redact && raw.length > maxChars + 8192 && !/-----BEGIN /i.test(raw)) {
    let cut = maxChars + 4096;
    while (cut < raw.length && !/[\s]/.test(raw[cut]!)) cut++;
    source = redactConsoleText(raw.slice(0, cut));
    clippedBeforeSanitize = true;
    rawTotalLines = 1;
    for (let i = 0; i < raw.length; i++) if (raw.charCodeAt(i) === 10) rawTotalLines++;
  } else if (redact) {
    source = redactConsoleText(raw);
  }
  const normalized = sanitizeConsoleText(source, true).replace(/\n+$/g, "");
  if (!normalized) return { lines: [] };
  const totalChars = clippedBeforeSanitize ? rawTotalChars : normalized.length;
  const out: string[] = [];
  let usedChars = 0;
  let truncated = clippedBeforeSanitize;
  let totalLines = 0;
  let start = 0;
  while (start <= normalized.length) {
    const nl = normalized.indexOf("\n", start);
    const end = nl < 0 ? normalized.length : nl;
    totalLines++;
    if (out.length < maxLines && !truncated) {
      let line = normalized.slice(start, end);
      const sep = out.length > 0 ? 1 : 0;
      const remaining = maxChars - usedChars - sep;
      if (remaining <= 0) {
        truncated = true;
      } else {
        if (line.length > remaining) {
          line = safeSlice(line, remaining);
          truncated = true;
        }
        out.push(line);
        usedChars += sep + line.length;
      }
    } else if (out.length >= maxLines) {
      truncated = true;
    }
    if (nl < 0) break;
    start = nl + 1;
    if (clippedBeforeSanitize && out.length >= maxLines) break;
  }
  if (!truncated) return { lines: out };
  const hiddenLines = (rawTotalLines ?? totalLines) - out.length;
  const parts: string[] = [];
  if (usedChars < totalChars) parts.push(`${usedChars.toLocaleString("en-US")} of ${totalChars.toLocaleString("en-US")} chars shown`);
  if (hiddenLines > 0) parts.push(`+${hiddenLines.toLocaleString("en-US")} more line${hiddenLines === 1 ? "" : "s"}`);
  return { lines: out, note: `… [truncated: ${parts.join(", ")}]` };
}

function formatDuration(ms: number): string {
  const n = Math.max(0, Math.round(ms));
  if (n < 1000) return `${n} ms`;
  if (n < 60_000) return `${(n / 1000).toFixed(n < 10_000 ? 2 : 1)} s`;
  const mins = Math.floor(n / 60_000);
  const secs = Math.round((n % 60_000) / 1000);
  return `${mins}m ${secs}s`;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function modeLabel(mode: string): string {
  if (mode === "unrestricted") return "Unrestricted";
  if (mode === "routine") return "Routine";
  if (mode === "trusted") return "Trust";
  return "Review";
}

function toolDisplayName(tool: string, args?: Record<string, unknown>): string {
  if (tool === "start_process" && args?.shell) {
    const label = shellLabel(args.shell);
    return args.terminal === "native" ? `${label} (native)` : label;
  }
  return presentation[tool]?.[0] ?? tool;
}

function shortId(value: unknown): string {
  return typeof value === "string" && value.length > 8 ? value.slice(0, 8) : String(value ?? "");
}

function safeInline(value: string, maxLen = 260): string {
  const redacted = sanitizeConsoleText(redactConsoleText(value), false);
  return redacted.length > maxLen ? safeSlice(redacted, maxLen) + "…" : redacted;
}

function effectiveCall(tool: string, args: Record<string, unknown> | undefined): { tool: string; args?: Record<string, unknown> } {
  if (tool === "device_call" && typeof args?.tool === "string" && args.args && typeof args.args === "object" && !Array.isArray(args.args)) {
    return { tool: args.tool, args: args.args as Record<string, unknown> };
  }
  return { tool, args };
}

function hasSensitiveCommandOrInput(tool: string, args: Record<string, unknown> | undefined): boolean {
  const target = effectiveCall(tool, args);
  if (target.tool === "start_process" && typeof target.args?.command === "string" && isSensitiveCommand(target.args.command)) {
    return true;
  }
  if (target.tool === "send_input" && typeof target.args?.text === "string" && isSensitiveText(target.args.text)) {
    return true;
  }
  return false;
}

function collectArgPaths(args: Record<string, unknown> | undefined): string[] {
  if (!args) return [];
  const out: string[] = [];
  if (typeof args.path === "string") out.push(args.path);
  if (typeof args.other_path === "string") out.push(args.other_path);
  if (Array.isArray(args.paths)) {
    for (const p of args.paths) if (typeof p === "string") out.push(p);
  }
  if (Array.isArray(args.sections)) {
    for (const s of args.sections) if (typeof s?.path === "string") out.push(s.path);
  }
  if (Array.isArray(args.files)) {
    for (const f of args.files) if (typeof f?.path === "string") out.push(f.path);
  }
  return out;
}

function hasSensitiveTargetPath(tool: string, args: Record<string, unknown> | undefined, data: any): boolean {
  const target = effectiveCall(tool, args);
  const paths = collectArgPaths(target.args);
  if (paths.some(p => isSensitivePath(p))) return true;
  if (Array.isArray(data) && data.some((row: any) => typeof row?.path === "string" && isSensitivePath(row.path))) return true;
  return false;
}

function summarizeArgValue(key: string, value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (key === "proof" || key === "share_text_output") return undefined;
  if (key === "base64") return typeof value === "string" ? `(${Math.floor(value.length * 0.75).toLocaleString("en-US")} bytes)` : undefined;
  if (key === "content") {
    if (typeof value !== "string") return undefined;
    const lines = value ? value.split(/\r?\n/).length : 0;
    return `(${value.length.toLocaleString("en-US")} chars, ${quantity(lines, "line")})`;
  }
  if (key === "text") {
    return typeof value === "string" ? `[hidden: ${value.length.toLocaleString("en-US")} chars]` : undefined;
  }
  if (key === "rows" && Array.isArray(value)) return `(${quantity(value.length, "row")})`;
  if (key === "session" || key === "browser" || key === "search" || key === "job" || key === "id" || key === "snapshot") {
    return shortId(value);
  }
  if ((key === "url" || key === "page_url") && typeof value === "string") {
    return sanitizeConsoleText(sanitizeConsoleUrl(value), false).slice(0, 260);
  }
  if (key === "additional_origins" && Array.isArray(value)) {
    const shown = value.slice(0, 3).map(v => typeof v === "string" ? sanitizeConsoleText(sanitizeConsoleUrl(v), false).slice(0, 120) : "?");
    return shown.join(", ") + (value.length > 3 ? ` (+${value.length - 3} more)` : "");
  }
  if ((key === "query" || key === "replacement" || key === "host" || key === "filter" || key === "option_query") && typeof value === "string") {
    return isSensitiveText(value) ? "[hidden: possible sensitive value]" : safeInline(value, 180);
  }
  if (typeof value === "string") return safeInline(value, 220);
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) {
    if (!value.length) return undefined;
    if (key === "additional") return quantity(value.length, "extra item");
    if (value.every(v => typeof v === "string" || typeof v === "number")) {
      const checkSensitive = key === "alternatives";
      const shown = value.slice(0, 5).map(v =>
        typeof v === "string"
          ? (checkSensitive && isSensitiveText(v) ? "[hidden]" : safeInline(v, 100))
          : String(v)
      );
      return shown.join(", ") + (value.length > 5 ? ` (+${value.length - 5} more)` : "");
    }
    return `(${quantity(value.length, "item")})`;
  }
  return undefined;
}

function formatDetailedArgs(tool: string, args: Record<string, unknown> | undefined): { commandLines?: string[]; commandHidden?: boolean; fields: string[] } {
  if (!args) return { fields: [] };
  const fields: string[] = [];

  if (tool === "start_process") {
    if (typeof args.host === "string" && args.host) fields.push(`host: ${isSensitiveText(args.host) ? "[hidden]" : safeInline(args.host, 120)}`);
    if (typeof args.cwd === "string" && args.cwd) fields.push(`cwd: ${safeInline(args.cwd, 180)}`);
    if (typeof args.command === "string" && args.command.length > 0) {
      if (isSensitiveCommand(args.command)) {
        return { commandLines: ["[command hidden: possible sensitive value]"], commandHidden: true, fields };
      }
      const clipped = truncateBlock(redactConsoleText(args.command), 2000, 20);
      const commandLines = clipped.note ? [...clipped.lines, clipped.note] : clipped.lines;
      return { commandLines, fields };
    }
    fields.push(`session: interactive ${shellLabel(args.shell)}`);
    return { fields };
  }

  if (tool === "send_input") {
    fields.push(`session: ${shortId(args.session)}`);
    const len = typeof args.text === "string" ? args.text.length : 0;
    fields.push(`input: [hidden: ${len.toLocaleString("en-US")} chars]`);
    if (args.close_input === true) fields.push("close_input: true");
    if (args.wait_for) fields.push(`wait_for: ${safeWait(args.wait_for)}`);
    return { fields };
  }

  if (tool === "edit_files" && Array.isArray(args.files)) {
    const names = args.files.slice(0, 5).map((f: any) => safeInline(String(f?.path ?? "?"), 120));
    const edits = args.files.reduce((n: number, f: any) => n + countOf(f?.edits), 0);
    fields.push(`${args.apply === true ? "apply" : "preview"}: ${quantity(args.files.length, "file")} (${names.join(", ")}${args.files.length > 5 ? ` +${args.files.length - 5} more` : ""}), ${quantity(edits, "replacement")}`);
    return { fields };
  }

  if (tool === "browser_action") {
    if (Array.isArray(args.actions)) {
      const shown = args.actions.slice(0, 5).map((s: any) => formatBrowserStep(s));
      fields.push(`batch (${quantity(args.actions.length, "step")}): ${shown.join("; ")}${args.actions.length > 5 ? ` (+${args.actions.length - 5} more)` : ""}`);
    } else {
      fields.push(formatBrowserStep(args));
    }
    if (typeof args.page_url === "string") fields.push(`page: ${sanitizeConsoleText(sanitizeConsoleUrl(args.page_url), false).slice(0, 180)}`);
    return { fields };
  }

  if (tool === "read_file_lines" && Array.isArray(args.sections)) {
    const shown = args.sections.slice(0, 4).map((s: any) => `${safeInline(String(s?.path ?? "?"), 100)}:${s?.line_offset ?? 0}+${s?.line_limit ?? 100}`);
    fields.push(`sections: ${shown.join(", ")}${args.sections.length > 4 ? ` (+${args.sections.length - 4} more)` : ""}`);
    return { fields };
  }

  if (tool === "device_call") {
    fields.push(`device: ${safeInline(String(args.device ?? ""), 64)}`);
    fields.push(`tool: ${safeInline(String(args.tool ?? ""), 64)}`);
    if (args.args && typeof args.args === "object") {
      const nested = formatDetailedArgs(String(args.tool ?? ""), args.args as Record<string, unknown>);
      for (const f of nested.fields.slice(0, 4)) fields.push(f);
      if (nested.commandLines?.length) return { commandLines: nested.commandLines, commandHidden: nested.commandHidden, fields };
    }
    return { fields };
  }

  for (const [key, value] of Object.entries(args)) {
    if (fields.length >= 6) { fields.push("…"); break; }
    const formatted = summarizeArgValue(key, value);
    if (formatted !== undefined) fields.push(`${key}: ${formatted}`);
  }
  return { fields };
}

function formatBrowserStep(step: any): string {
  const action = safeInline(String(step?.action ?? "action"), 24);
  const label = step?.label ? `"${safeInline(String(step.label), 60)}"` : "";
  if (action === "fill") {
    const hidden = isSensitiveField(step?.label, step?.context, step?.role) || (typeof step?.value === "string" && isSensitiveText(step.value));
    const shown = hidden ? "[input hidden]" : `"${safeInline(String(step?.value ?? ""), 60)}"`;
    return `fill ${label} = ${shown}`.trim();
  }
  if (action === "select" && step?.option !== undefined) {
    const hidden = isSensitiveField(step?.label, step?.context, step?.role) || (typeof step?.option === "string" && isSensitiveText(step.option));
    const shown = hidden ? "[input hidden]" : `"${safeInline(String(step.option), 60)}"`;
    return `select ${label} -> ${shown}`.trim();
  }
  if (action === "press" && step?.key !== undefined) return `press ${safeInline(String(step.key), 24)}`.trim();
  return `${action} ${label}`.trim();
}

function hasSensitivePromptTail(text: string): boolean {
  const last = sanitizeConsoleText(text.slice(-1024), true).split("\n").at(-1)?.trim() ?? "";
  return sensitivePromptRe.test(last);
}

type ProcessOutcome = {
  exitCode?: number;
  running: boolean;
  terminated: boolean;
  launchFailed: boolean;
  stopReason?: string;
  sessionId?: string;
  more: boolean;
  possiblePrompt: boolean;
};

function parseProcessOutcomeData(tool: string, data: any): ProcessOutcome | undefined {
  if ((tool !== "start_process" && tool !== "send_input" && tool !== "read_process_output") || !data || typeof data !== "object" || typeof data.done !== "boolean") {
    return undefined;
  }
  const exitCode = typeof data.exit === "number" && Number.isSafeInteger(data.exit) ? data.exit : undefined;
  const done = data.done;
  const launchFailed = data.state === "launch_failed";
  const stopReason = typeof data.stopReason === "string" && data.stopReason ? safeInline(data.stopReason, 40) : undefined;
  const terminated = done && !launchFailed && (data.state === "terminated" || stopReason !== undefined || exitCode === undefined);
  return {
    exitCode,
    running: !done,
    terminated,
    launchFailed,
    stopReason,
    sessionId: typeof data.session === "string" ? data.session : undefined,
    more: data.more === true,
    possiblePrompt: data.possiblePrompt === true
  };
}

function parseProcessOutcome(tool: string, text: string | undefined): ProcessOutcome | undefined {
  if (!text || (tool !== "start_process" && tool !== "send_input" && tool !== "read_process_output")) return undefined;
  try { return parseProcessOutcomeData(tool, JSON.parse(text)); } catch { return undefined; }
}

type ResultOutcome = "ok" | "running" | "warning" | "error";

function formatResultDetails(
  tool: string,
  text: string | undefined,
  args: Record<string, unknown> | undefined,
  hasImage: boolean,
  responseBytes: number,
  suppressSensitiveOutput: boolean,
  preParsed?: any
): { lines: string[]; note?: string; outcome?: ResultOutcome; exitCode?: number; sessionId?: string; sensitivePrompt?: boolean; running?: boolean; terminated?: boolean; launchFailed?: boolean; stopReason?: string; more?: boolean; possiblePrompt?: boolean } {
  if (hasImage) {
    let meta = "";
    try {
      const parsed = JSON.parse(text ?? "{}");
      if (parsed && typeof parsed === "object") {
        const parts: string[] = [];
        if (parsed.mimeType) parts.push(String(parsed.mimeType));
        if (parsed.width && parsed.height) parts.push(`${parsed.width}×${parsed.height}`);
        if (parsed.page !== undefined) parts.push(`page ${parsed.page}`);
        meta = parts.join(", ");
      }
    } catch {}
    return { lines: [`[image${meta ? " " + meta : ""}: ${formatBytes(responseBytes)}]`], outcome: "ok" };
  }
  if (!text && preParsed === undefined) return { lines: [], outcome: "ok" };

  let data: any = preParsed;
  if (data === undefined && text) {
    try { data = JSON.parse(text); } catch { data = undefined; }
  }

  const target = effectiveCall(tool, args);
  if (tool === "device_call") {
    const isProcessTarget = target.tool === "start_process" || target.tool === "send_input" || target.tool === "read_process_output";
    if (!isProcessTarget && (suppressSensitiveOutput || hasSensitiveTargetPath(tool, args, data))) {
      return { lines: ["[output hidden: possible sensitive value]"], outcome: "ok" };
    }
    if (data && typeof data === "object" && target.tool !== "device_call") {
      return formatResultDetails(target.tool, undefined, target.args, false, responseBytes, suppressSensitiveOutput, data);
    }
  }

  if (tool === "start_process" || tool === "send_input" || tool === "read_process_output") {
    const proc = parseProcessOutcomeData(tool, data);
    if (!proc) return { lines: [] };
    const outcome: ResultOutcome = proc.launchFailed ? "error"
      : proc.running ? "running"
      : proc.terminated || (proc.exitCode !== undefined && proc.exitCode !== 0) ? "warning"
      : "ok";
    const rawOut = typeof data.output === "string" ? data.output : "";
    const sensitivePrompt = hasSensitivePromptTail(rawOut);
    if (suppressSensitiveOutput || sensitivePrompt) {
      return {
        lines: [sensitivePrompt ? "[output hidden: sensitive prompt detected]" : "[output hidden: possible sensitive value]"],
        outcome, sensitivePrompt, ...proc
      };
    }
    if (!rawOut.trim()) {
      const hint = proc.running ? `session ${shortId(proc.sessionId)} still running` : "no output";
      return { lines: [hint], outcome, ...proc };
    }
    const clipped = truncateBlock(rawOut, 2000, 30, true);
    return { lines: clipped.lines, note: clipped.note, outcome, ...proc };
  }

  if (tool === "read_binary") {
    const returned = typeof data?.base64 === "string" ? Math.floor(data.base64.length * 0.75) : 0;
    const parts = [`${formatBytes(returned)} returned`];
    if (typeof data?.size === "number") parts.push(`of ${formatBytes(data.size)}`);
    if (data?.next !== null && data?.next !== undefined) parts.push(`next: ${data.next}`);
    return { lines: [parts.join(" ")] };
  }

  if (tool === "list_directory" && data && typeof data === "object") {
    const items: any[] = Array.isArray(data.results) ? data.results : Array.isArray(data.entries) ? data.entries : [];
    const total = amount(data.entries) ?? items.length;
    if (typeof data.tree === "string") {
      const clipped = truncateBlock(data.tree, 1200, 20, true);
      return { lines: clipped.lines, note: clipped.note };
    }
    const names = items.slice(0, 12).map((item: any) => {
      if (typeof item === "string") return safeInline(item, 100);
      const name = safeInline(String(item?.name ?? item?.path ?? "?"), 100);
      return item?.type === "directory" ? name + "/" : name;
    });
    const extra = items.length > names.length ? ` (+${items.length - names.length} more on page)` : "";
    const status = `${quantity(total, "entry")}${data.complete === false || data.truncated === true ? " (more available)" : ""}`;
    return { lines: names.length ? [status, names.join(", ") + extra] : [status] };
  }

  if ((tool === "start_search" || tool === "get_more_search_results") && data && typeof data === "object") {
    const matches: any[] = Array.isArray(data.results) ? data.results : [];
    const header = activityResultData(tool, data) || quantity(matches.length, "match");
    const lines = [header];
    for (const m of matches.slice(0, 8)) {
      if (typeof m === "string") {
        lines.push(isSensitivePath(m) ? "[path match hidden: possible sensitive file]" : safeInline(m, 160));
      } else if (m && typeof m === "object") {
        const rawPath = String(m.path ?? "");
        const loc = safeInline(rawPath, 120) + (m.line !== undefined ? `:${m.line}` : "");
        const snip = typeof m.text === "string"
          ? (isSensitivePath(rawPath) ? "  [snippet hidden: possible sensitive file]" : "  " + safeInline(m.text.trim(), 90))
          : "";
        lines.push(loc + snip);
      }
    }
    const outcome: ResultOutcome = data.error ? "warning" : "ok";
    if (matches.length > 8) return { lines, outcome, note: `… (+${matches.length - 8} more matches on page)` };
    return { lines, outcome };
  }

  if (tool === "read_file" || tool === "read_file_lines" || tool === "read_files" || tool === "read_docx_xml") {
    const hasErrors = Array.isArray(data) && data.some((row: any) => row && row.error !== undefined);
    const outcome: ResultOutcome = hasErrors ? "warning" : "ok";
    if (hasSensitiveTargetPath(tool, args, data)) {
      return { lines: ["[content hidden: possible sensitive file]"], outcome };
    }
    if (data && typeof data === "object" && !Array.isArray(data)) {
      if (typeof data.content === "string") {
        const meta: string[] = [];
        if (typeof data.bytes === "number") meta.push(formatBytes(data.bytes));
        if (typeof data.lineCount === "number") meta.push(quantity(data.lineCount, "line"));
        if (data.next !== null && data.next !== undefined) meta.push(`next: ${data.next}`);
        const clipped = truncateBlock(data.content, 900, 14, true);
        return { lines: meta.length ? [meta.join(", "), ...clipped.lines] : clipped.lines, note: clipped.note, outcome };
      }
      if (typeof data.xml === "string") {
        const clipped = truncateBlock(data.xml, 900, 14, true);
        return { lines: clipped.lines, note: clipped.note, outcome };
      }
    }
    const summary = activityResultData(tool, data);
    if (hasErrors && summary) return { lines: [summary], outcome };
  }

  if ((tool === "diff_files" || tool === "edit_files") && data && typeof data === "object") {
    const outcome: ResultOutcome = data.status === "partial_or_failed" ? "warning" : "ok";
    if (hasSensitiveTargetPath(tool, args, data)) {
      return { lines: ["[diff hidden: possible sensitive file]"], outcome };
    }
    const diffText = typeof data.diff === "string" ? data.diff
      : Array.isArray(data.previews) ? data.previews.map((p: any) => typeof p?.diff === "string" ? p.diff : "").filter(Boolean).join("\n")
      : "";
    if (diffText) {
      const clipped = truncateBlock(diffText, 1500, 24, true);
      const summary = activityResultData(tool, data);
      return { lines: summary ? [summary, ...clipped.lines] : clipped.lines, note: clipped.note, outcome };
    }
    if (outcome === "warning") return { lines: [activityResultData(tool, data) || "incomplete batch"], outcome };
  }

  if (tool === "file_info" && Array.isArray(data)) {
    const hasErrors = data.some((row: any) => row && row.error !== undefined);
    const summary = activityResultData(tool, data);
    if (summary) return { lines: [summary], outcome: hasErrors ? "warning" : "ok" };
  }

  if ((tool === "replace_in_files" || tool === "transfer_file" || tool === "delete_file") && data && typeof data === "object") {
    const outcome: ResultOutcome = data.status === "partial_or_failed" ? "warning" : "ok";
    const summary = activityResultData(tool, data);
    if (summary) return { lines: [summary], outcome };
  }

  if (tool === "read_sqlite" && data && typeof data === "object") {
    const summary = activityResultData(tool, data);
    if (Array.isArray(data.tables)) {
      const names = data.tables.slice(0, 12).map((t: any) => safeInline(String(t?.name ?? t), 80)).join(", ");
      return { lines: [summary, names + (data.tables.length > 12 ? ` (+${data.tables.length - 12} more)` : "")].filter(Boolean) };
    }
    if (Array.isArray(data.rows)) {
      const clipped = truncateBlock(redactConsoleText(JSON.stringify(data.rows.slice(0, 8), null, 2)), 1000, 16);
      return { lines: [summary, ...clipped.lines].filter(Boolean), note: clipped.note };
    }
  }

  if (tool === "list_processes" && data && typeof data === "object") {
    const procs: any[] = Array.isArray(data.processes) ? data.processes : Array.isArray(data) ? data : [];
    const lines = procs.slice(0, 10).map((p: any) => `${p.pid}  ${safeInline(String(p.name ?? ""), 48)}${p.memoryMiB !== undefined ? `  ${p.memoryMiB} MiB` : ""}`);
    if (procs.length > 10) return { lines, note: `… (+${procs.length - 10} more processes on page)` };
    return { lines: lines.length ? lines : [formatBytes(responseBytes)] };
  }

  if (tool.startsWith("browser_") && data && typeof data === "object") {
    const parts: string[] = [];
    if (typeof data.url === "string") parts.push(sanitizeConsoleText(sanitizeConsoleUrl(data.url), false).slice(0, 160));
    if (typeof data.title === "string" && data.title) parts.push(`"${safeInline(data.title, 80)}"`);
    if (typeof data.status === "string") parts.push(`status: ${safeInline(data.status, 40)}`);
    if (typeof data.matched === "boolean") parts.push(`matched: ${data.matched}`);
    if (Array.isArray(data.elements)) parts.push(quantity(data.elements.length, "element"));
    if (Array.isArray(data.tabs)) parts.push(quantity(data.tabs.length, "tab"));
    if (typeof data.text === "string" && data.text) parts.push(`${data.text.length.toLocaleString("en-US")} text chars`);
    return { lines: parts.length ? [parts.join(", ")] : [formatBytes(responseBytes)] };
  }

  if (tool === "read_url" && data && typeof data === "object") {
    const parts: string[] = [];
    if (typeof data.status === "number") parts.push(`HTTP ${data.status}`);
    if (typeof data.contentType === "string") parts.push(safeInline(data.contentType, 60));
    if (typeof data.url === "string") parts.push(sanitizeConsoleText(sanitizeConsoleUrl(data.url), false).slice(0, 160));
    const lines = parts.length ? [parts.join(" | ")] : [];
    if (typeof data.text === "string" && data.text.trim()) {
      const clipped = truncateBlock(data.text, 800, 12, true);
      return { lines: [...lines, ...clipped.lines], note: clipped.note };
    }
    return { lines: lines.length ? lines : [formatBytes(responseBytes)] };
  }

  if (tool === "get_tool_result" && data && typeof data === "object") {
    const inner = data.result;
    const innerTool = typeof data.tool === "string" ? data.tool : "";
    const parts: string[] = [];
    if (innerTool) parts.push(`tool: ${toolDisplayName(innerTool)}`);
    if (typeof data.status === "string") parts.push(`status: ${safeInline(data.status, 40)}`);
    if (typeof data.resultAvailable === "boolean") parts.push(`resultAvailable: ${data.resultAvailable}`);
    if (inner && typeof inner === "object") {
      const innerStr = JSON.stringify(inner, (k, v) => {
        if (k === "proof" || k === "base64" || (k === "data" && innerTool === "browser_screenshot")) return "[omitted]";
        if ((k === "content" || k === "output" || k === "text" || k === "xml" || k === "diff") && typeof v === "string") return `[hidden: ${v.length.toLocaleString("en-US")} chars]`;
        return typeof v === "string" ? redactConsoleText(v.slice(0, 200)) : v;
      }, 2);
      if (innerStr) {
        const clipped = truncateBlock(innerStr, 700, 12);
        return { lines: parts.length ? [parts.join(", "), ...clipped.lines] : clipped.lines, note: clipped.note };
      }
    }
    return { lines: parts.length ? [parts.join(", ")] : [formatBytes(responseBytes)] };
  }

  const summary = activityResultData(tool, data);
  if (summary) return { lines: [summary] };

  if (data && typeof data === "object") {
    const sanitized = JSON.stringify(data, (k, v) => {
      if (k === "proof" || k === "base64" || k === "data" && tool === "browser_screenshot") return "[omitted]";
      if (typeof v === "string") return v.length > 300 ? redactConsoleText(v.slice(0, 300)) + "…" : redactConsoleText(v);
      return v;
    }, 2);
    if (sanitized && sanitized.length <= 4000) {
      const clipped = truncateBlock(sanitized, 1000, 16);
      return { lines: clipped.lines, note: clipped.note };
    }
  }
  return { lines: [formatBytes(responseBytes)] };
}

export type ToolActivityEvent =
  | {
      type: "approval_waiting";
      callId: string;
      tool: string;
      mode: string;
      phase: "request" | "output";
      summary?: string;
      args?: Record<string, unknown>;
      elapsedMs?: number;
      responseBytes?: number;
    }
  | {
      type: "approval_decided";
      callId: string;
      tool: string;
      mode: string;
      phase: "request" | "output";
      decision: "allow";
      source: "chatgpt" | "peer";
      summary?: string;
      args?: Record<string, unknown>;
    }
  | {
      type: "started";
      callId: string;
      tool: string;
      mode: string;
      approvalLabel?: string;
      summary?: string;
      args?: Record<string, unknown>;
    }
  | {
      type: "completed";
      callId: string;
      tool: string;
      mode: string;
      elapsedMs: number;
      responseBytes: number;
      hasImage?: boolean;
      summary?: string;
      args?: Record<string, unknown>;
      text?: string;
      fromOutputReview?: boolean;
    }
  | {
      type: "failed";
      callId: string;
      tool: string;
      mode: string;
      stage: string;
      failureCode: string;
      operationMayHaveRun: boolean;
      elapsedMs: number;
      errorMessage: string;
      summary?: string;
      args?: Record<string, unknown>;
    };

export interface ConsoleLoggerOptions {
  level?: LogLevel;
  write?: (line: string) => void;
  color?: boolean;
  now?: () => Date;
}

type CallTrack = {
  tag: number;
  tool: string;
  label: string;
  sensitiveCommand?: boolean;
  pendingApproval?: { phase: "request" | "output"; source: "chatgpt" | "peer" };
};

const failureDescriptions: Record<string, string> = {
  local_refusal: "refused by local validation or policy",
  approval_declined: "declined in ChatGPT",
  approval_cancelled: "approval cancelled",
  approval_expired: "approval expired",
  request_cancelled: "request cancelled",
  request_cancelled_or_timed_out: "cancelled or timed out",
  execution_timeout: "operation timed out",
  ENOENT: "file or directory not found",
  EACCES: "access denied",
  EPERM: "Windows refused the operation",
  EEXIST: "destination already exists",
  ENOSPC: "insufficient disk space",
  EBUSY: "resource busy"
};

const consoleFailureHeadlines: Record<string, string> = {
  approval_declined: "Denied in ChatGPT",
  approval_cancelled: "Approval cancelled",
  approval_expired: "Approval expired",
  request_cancelled: "Cancelled",
  request_cancelled_or_timed_out: "Cancelled or timed out"
};

function describeFailure(code: string, capitalize = false): string {
  const desc = failureDescriptions[code];
  if (!desc) return capitalize ? code : "operation failed";
  return capitalize ? desc[0]!.toUpperCase() + desc.slice(1) : desc;
}

export function createConsoleLogger(options: ConsoleLoggerOptions = {}) {
  let level: LogLevel = options.level ?? "detailed";
  const write = options.write ?? ((line: string) => process.stdout.write(line + "\n"));
  const useColor = options.color ?? shouldUseColor();
  const now = options.now ?? (() => new Date());

  const paint = (code: string, text: string) => useColor ? `\x1b[${code}m${text}\x1b[0m` : text;
  const dim = (t: string) => paint("2", t);
  const green = (t: string) => paint("32", t);
  const yellow = (t: string) => paint("33", t);
  const red = (t: string) => paint("31", t);
  const cyan = (t: string) => paint("36", t);
  const sep = () => dim(" | ");

  const stamp = () => dim(now().toISOString().slice(11, 19) + " UTC");
  const acctPrefix = (account?: string) => account ? cyan(`[${sanitizeConsoleText(account, false)}]`) + " " : "";
  const emit = (line: string) => { write(line); };

  let nextTag = 1;
  let lastBlockCallId: string | undefined;
  let wroteDetailedStart = false;
  const calls = new Map<string, CallTrack>();
  const sensitiveSessions = new Set<string>();

  function track(callId: string, tool: string, args?: Record<string, unknown>): CallTrack {
    let entry = calls.get(callId);
    if (!entry) {
      entry = { tag: nextTag++, tool, label: toolDisplayName(tool, args) };
      calls.set(callId, entry);
      if (calls.size > 256) {
        const oldest = calls.keys().next().value;
        if (oldest) calls.delete(oldest);
      }
    }
    return entry;
  }

  function rememberSession(sessionId: string | undefined, sensitive: boolean) {
    if (!sessionId || !sensitive) return;
    sensitiveSessions.add(sessionId);
    if (sensitiveSessions.size > 256) {
      const oldest = sensitiveSessions.values().next().value;
      if (oldest) sensitiveSessions.delete(oldest);
    }
  }

  function printDetailedArgs(tool: string, args: Record<string, unknown> | undefined) {
    const formatted = formatDetailedArgs(tool, args);
    if (formatted.commandLines?.length) {
      const marker = formatted.commandHidden ? yellow("!") : cyan(">");
      emit(`  ${marker} ${formatted.commandHidden ? yellow(formatted.commandLines[0]!) : formatted.commandLines[0]!}`);
      for (const line of formatted.commandLines.slice(1)) emit(`    ${line}`);
    }
    for (const f of formatted.fields) emit(`  ${dim(f)}`);
  }

  function modeBadge(mode: string, approvalLabel?: string): string {
    const base = mode === "unrestricted" ? yellow("Unrestricted") : modeLabel(mode);
    return approvalLabel ? `${base}${sep()}${green(approvalLabel)}` : base;
  }

  function tagSuffix(tag: number): string {
    return `  ${dim("#" + tag)}`;
  }

  function noteOtherLine() {
    lastBlockCallId = undefined;
    wroteDetailedStart = false;
  }

  return {
    getLevel: () => level,
    setLevel: (next: LogLevel) => { level = next; },

    status(message: string, account?: string) {
      noteOtherLine();
      const safe = sanitizeConsoleText(redactConsoleText(message), false);
      const colored = /\bonline\b|\bready\b/i.test(safe) ? green(safe)
        : /\bdisconnected\b/i.test(safe) ? yellow(safe)
        : safe;
      emit(`${stamp()}  ${acctPrefix(account)}${colored}`);
    },

    warn(message: string, account?: string) {
      noteOtherLine();
      emit(`${stamp()}  ${acctPrefix(account)}${yellow(sanitizeConsoleText(redactConsoleText(message), false))}`);
    },

    error(message: string, account?: string) {
      noteOtherLine();
      emit(`${stamp()}  ${acctPrefix(account)}${red(sanitizeConsoleText(redactConsoleText(message), false))}`);
    },

    audit(event: string, account?: string, description?: string) {
      // Structured tool lifecycle and approval decisions are emitted via activity().
      if (event.startsWith("tool.") || event === "approval.review_requested" ||
          event.startsWith("approval.waiting") || event.startsWith("approval.granted") ||
          event.startsWith("approval.not_required")) return;
      const msg = consoleMessage(event, description);
      if (!msg) return;
      noteOtherLine();
      const safe = sanitizeConsoleText(redactConsoleText(msg), false);
      const isErr = /^(?:tunnel\.(?:restart_limit|integrity_failed|stop_timeout|exited)|doctor\.failed|request\.failed)(?:\s|$)/.test(event);
      const isWarn = safe.startsWith("⚠️") || /HTTP [45][0-9]{2}/.test(safe);
      const isOk = event === "tunnel.ready";
      emit(`${stamp()}  ${acctPrefix(account)}${isErr ? red(safe) : isWarn ? yellow(safe) : isOk ? green(safe) : safe}`);
    },

    activity(event: ToolActivityEvent, account?: string) {
      if (event.type === "approval_waiting") {
        const t = track(event.callId, event.tool, event.args);
        if (hasSensitiveCommandOrInput(event.tool, event.args)) t.sensitiveCommand = true;
        const phaseText = event.phase === "output" ? "Output approval pending" : "Approval pending";
        const summary = level === "standard" && event.summary ? `${sep()}${dim(sanitizeConsoleText(event.summary, false))}` : "";
        const extra = event.phase === "output" && event.responseBytes !== undefined ? `${sep()}${dim(formatBytes(event.responseBytes))}` : "";
        emit(`${stamp()}  ${acctPrefix(account)}${yellow(phaseText)}${sep()}${t.label}${sep()}${modeBadge(event.mode)}${extra}${summary}${tagSuffix(t.tag)}`);
        if (level === "detailed" && event.phase === "request") printDetailedArgs(event.tool, event.args);
        noteOtherLine();
        return;
      }

      if (event.type === "approval_decided") {
        const t = track(event.callId, event.tool, event.args);
        t.pendingApproval = { phase: event.phase, source: event.source };
        return;
      }

      if (event.type === "started") {
        const t = track(event.callId, event.tool, event.args);
        const target = effectiveCall(event.tool, event.args);
        if (hasSensitiveCommandOrInput(event.tool, event.args)) {
          t.sensitiveCommand = true;
          if (target.tool === "send_input") {
            rememberSession(typeof target.args?.session === "string" ? target.args.session : undefined, true);
          }
        }
        const approvalLabel = t.pendingApproval?.phase === "request"
          ? (t.pendingApproval.source === "peer" ? "Peer approved" : "Approved in ChatGPT")
          : event.approvalLabel;
        t.pendingApproval = undefined;

        if (level === "detailed") {
          emit(`${stamp()}  ${acctPrefix(account)}${t.label}${sep()}${modeBadge(event.mode, approvalLabel)}${tagSuffix(t.tag)}`);
          printDetailedArgs(event.tool, event.args);
          lastBlockCallId = event.callId;
          wroteDetailedStart = true;
        } else {
          const summary = event.summary ? `${sep()}${dim(sanitizeConsoleText(event.summary, false))}` : "";
          emit(`${stamp()}  ${acctPrefix(account)}Running ${t.label}${sep()}${modeBadge(event.mode, approvalLabel)}${summary}${tagSuffix(t.tag)}`);
          lastBlockCallId = event.callId;
          wroteDetailedStart = false;
        }
        return;
      }

      if (event.type === "completed") {
        const t = track(event.callId, event.tool, event.args);
        const approvalNote = t.pendingApproval?.phase === "output"
          ? (t.pendingApproval.source === "peer" ? "Output approved (peer)" : "Output approved in ChatGPT")
          : undefined;
        t.pendingApproval = undefined;
        calls.delete(event.callId);

        const target = effectiveCall(event.tool, event.args);
        const sessionArg = typeof target.args?.session === "string" ? target.args.session : undefined;
        const suppressOutput = Boolean(t.sensitiveCommand || (sessionArg && sensitiveSessions.has(sessionArg)));
        const details = level === "detailed"
          ? formatResultDetails(event.tool, event.text, event.args, Boolean(event.hasImage), event.responseBytes, suppressOutput)
          : undefined;

        if (details) {
          rememberSession(details.sessionId, Boolean(t.sensitiveCommand || details.sensitivePrompt));
          const interleaved = !(lastBlockCallId === event.callId && wroteDetailedStart);
          if (interleaved) {
            emit(`${stamp()}  ${acctPrefix(account)}${t.label}${tagSuffix(t.tag)}`);
          } else if (details.lines.length) {
            emit("");
          }
          for (const line of details.lines) emit(`  ${line}`);
          if (details.note) emit(`  ${dim(details.note)}`);
          if (details.lines.length) emit("");
          const parts: string[] = [];
          const hasNonZeroExit = details.exitCode !== undefined && details.exitCode !== 0;
          if (details.launchFailed) {
            parts.push(red("Launch failed"));
          } else if (details.terminated) {
            parts.push(yellow(details.stopReason ? `Terminated (${details.stopReason})` : "Terminated"));
          } else if (details.exitCode !== undefined) {
            parts.push(hasNonZeroExit ? yellow(`Exited with code ${details.exitCode}`) : green("Completed successfully"));
          } else if (details.running) {
            parts.push(cyan(`Running (session ${shortId(details.sessionId)})`));
          } else if (details.outcome === "warning") {
            parts.push(yellow("Completed with errors"));
          } else {
            parts.push(green("Completed successfully"));
          }
          parts.push(formatDuration(event.elapsedMs));
          if (details.exitCode !== undefined) parts.push(hasNonZeroExit ? yellow(`Exit ${details.exitCode}`) : `Exit ${details.exitCode}`);
          if (details.more) parts.push(dim("more output available"));
          if (details.possiblePrompt) parts.push(yellow("prompt detected"));
          if (approvalNote) parts.push(green(approvalNote));
          const footerTag = interleaved ? tagSuffix(t.tag) : "";
          emit(`${stamp()}  ${interleaved ? acctPrefix(account) : ""}${parts.join(sep())}${footerTag}`);
          noteOtherLine();
          return;
        }

        // Standard mode: concise single outcome line
        const proc = parseProcessOutcome(event.tool, event.text);
        if (proc?.sessionId && t.sensitiveCommand) rememberSession(proc.sessionId, true);
        let statusText: string;
        if (proc?.launchFailed) {
          statusText = red(`${t.label} launch failed`);
        } else if (proc?.terminated) {
          statusText = yellow(proc.stopReason ? `${t.label} terminated (${proc.stopReason})` : `${t.label} terminated`);
        } else if (proc?.exitCode !== undefined && proc.exitCode !== 0) {
          statusText = yellow(`${t.label} exited ${proc.exitCode}`);
        } else if (proc?.running) {
          statusText = cyan(`${t.label} returned (still running)`);
        } else {
          statusText = green(`${t.label} completed`);
        }
        const parts = [statusText, formatDuration(event.elapsedMs)];
        if (proc?.exitCode !== undefined) parts.push(proc.exitCode !== 0 ? yellow(`Exit ${proc.exitCode}`) : `Exit ${proc.exitCode}`);
        if (approvalNote) parts.push(green(approvalNote));
        else if (event.summary) parts.push(dim(sanitizeConsoleText(event.summary, false)));
        emit(`${stamp()}  ${acctPrefix(account)}${parts.join(sep())}${tagSuffix(t.tag)}`);
        noteOtherLine();
        return;
      }

      if (event.type === "failed") {
        const t = track(event.callId, event.tool, event.args);
        calls.delete(event.callId);
        const isUserCancelOrDeny = event.failureCode === "approval_declined" || event.failureCode === "approval_cancelled" || event.failureCode === "approval_expired";
        const isCancelled = event.failureCode === "request_cancelled" || event.failureCode === "request_cancelled_or_timed_out";
        const headlineText = isUserCancelOrDeny && event.operationMayHaveRun
          ? (event.failureCode === "approval_declined" ? "Output sharing denied" : event.failureCode === "approval_expired" ? "Output approval expired" : "Output approval cancelled")
          : consoleFailureHeadlines[event.failureCode];
        const headline = headlineText ? yellow(headlineText) : red("Failed");
        const reason = level === "detailed"
          ? sanitizeConsoleText(redactConsoleText(event.errorMessage || describeFailure(event.failureCode, true)), false)
          : sanitizeConsoleText(describeFailure(event.failureCode, false), false);
        const parts = [headline, t.label, formatDuration(event.elapsedMs)];
        if (!isUserCancelOrDeny && !isCancelled) parts.push(reason);
        if (event.operationMayHaveRun) parts.push(yellow("may have already run"));
        emit(`${stamp()}  ${acctPrefix(account)}${parts.join(sep())}${tagSuffix(t.tag)}`);
        noteOtherLine();
      }
    }
  };
}

// The audit file retains every stage. Keep the console focused on decisions,
// outcomes and tunnel health, even when a client initializes on every call.
export function consoleMessage(event: string, description?: string): string | undefined {
  if (event === "initialize" || event === "server/discover" || event === "tools/list" || event.startsWith("resources/") || event.startsWith("client.")) return;
  if (event.startsWith("approval.controls_mounted ")) return "Private Desktop review controls loaded in ChatGPT.";
  if (event.startsWith("tool.")) return;
  const message = description ?? event;
  if (event === "tunnel.ready") return "✅ " + message;
  if (event.startsWith("tunnel.local_bridge_status | ")) {
    const status = /\bstatus=([45][0-9]{2})\b/.exec(event)?.[1] ?? "error";
    const area = /\barea=([a-z_]+)\b/.exec(event)?.[1];
    const method = /\bmethod=([a-z0-9_/]+)\b/.exec(event)?.[1];
    const kind = /\berror_kind=([a-z0-9_]+)\b/.exec(event)?.[1];
    if (status === "400" && method === "server/discover") return "Local bridge rejected server/discover (HTTP 400); client falls back to initialize automatically.";
    if (status === "405" && area === "session_termination") return "Local bridge returned HTTP 405 for session termination (expected on stateless bridge); no action needed.";
    const detail = [area, method, kind].filter(Boolean).join(", ");
    return "⚠️ Local bridge returned HTTP " + status + (detail ? " (" + detail + ")" : "") + "; the request did not complete.";
  }
  if (event.startsWith("tunnel.upstream_status | ")) {
    const status = /\bstatus=([45][0-9]{2})\b/.exec(event)?.[1];
    const area = /\barea=(poll|response|mcp|health|connect|session_termination|oauth_discovery)\b/.exec(event)?.[1];
    const code = /\berror_code=([a-z0-9_]+)\b/.exec(event)?.[1];
    const suffix = area ? " (" + area + (code ? ", " + code : "") + ")" : code ? " (" + code + ")" : "";
    if (status === "429") return "⚠️ Upstream control plane returned HTTP 429" + suffix + " (rate limited); tunnel client retries automatically.";
    if (status === "401" || status === "403") return "⚠️ Upstream control plane returned HTTP " + status + suffix + " (authentication rejected); not retried. Check runtime key and tunnel association.";
    if (status === "404") return "Upstream control plane returned HTTP 404" + suffix + " (request already fulfilled or expired); no retry needed.";
    if (status === "413") return "⚠️ Upstream control plane returned HTTP 413" + suffix + " (payload exceeded tunnel limit); not retried. Request a smaller page.";
    if (status === "400") return "⚠️ Upstream control plane rejected " + (area ?? "request") + " (HTTP 400" + (code ? ", " + code : "") + "); not retried automatically. Check protocol or payload compatibility.";
    if (status && status.startsWith("5")) return "⚠️ Upstream control plane returned HTTP " + status + suffix + " (service error); tunnel client retries automatically.";
    return "⚠️ Upstream control plane returned HTTP " + (status ?? "error") + suffix + "; check service status.";
  }
  if (event.startsWith("tunnel.readiness_transient | ")) return;
  if (event.startsWith("tunnel.readiness_reason | ")) {
    const reason = /\breason=([a-z0-9_]+)(?=\s|$)/.exec(event)?.[1] ?? "unknown";
    return "Readiness probe failed (" + reason + "); waiting for tunnel client to recover.";
  }
  if (event.startsWith("tunnel.poll_error | ")) return "⚠️ Tunnel polling error reported by tunnel client; retrying.";
  if (event.startsWith("tunnel.mcp_error | ")) return "⚠️ Tunnel MCP error reported by tunnel client.";
  if (event.startsWith("tunnel.connect_error | ")) return "⚠️ Tunnel connection error reported by tunnel client; retrying.";
  if (/^(?:tunnel\.(?:restart_limit|integrity_failed|stop_timeout)|doctor\.failed|request\.failed)(?:\s|$)/.test(event))
    return "⚠️ " + message;
  return message;
}
