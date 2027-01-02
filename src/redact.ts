// Pure, side-effect-free redaction and sensitive-data detection helpers.
// Sensitive-data detection is intentionally best-effort.

const nonSecretCodeTokens = new Set([
  "string", "number", "boolean", "null", "undefined", "unknown", "any", "void", "never", "object",
  "true", "false", "this", "self", "none", "optional", "required", "readonly", "const", "let", "var",
  "await", "async", "new", "return", "typeof", "yield",
  "redacted", "[redacted]"
]);

const redactTrigger = /[:=]|sk-|gh[pousr]_|github_pat_|AKIA|ASIA|AIza|xox[baprs]-|Bearer\s|Basic\s|BEGIN /i;

export function redactText(value: string): string {
  if (!redactTrigger.test(value)) return value;
  return value.replace(/-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)/gi, "[private key removed]")
    .replace(/\b(?:sk-|gh[pousr]_|github_pat_|AKIA|ASIA|AIza|xox[baprs]-)[A-Za-z0-9_-]{10,}/g, "[redacted]")
    .replace(/(\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}/gi, "$1[redacted]")
    .replace(/(\b(?:set-)?cookie["']?\s*:\s*)[^\r\n]+/gi, "$1[redacted]")
    .replace(/((?:authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|token|password|passwd|secret)["']?\s*[:=]\s*)(?!(?:Bearer|Basic)\s+\[redacted\])(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s,;}"'()[\]{}]+))/gi,
      (full, prefix: string, dq: string | undefined, sq: string | undefined, bare: string | undefined, offset: number, source: string) => {
        const raw = dq ?? sq ?? bare ?? "";
        if (!raw) return full;
        // Preserve ordinary source-code type annotations, keywords, member lookups, and calls.
        if (bare !== undefined) {
          const lower = bare.toLowerCase();
          if (nonSecretCodeTokens.has(lower)) return full;
          if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(bare) && source[offset + full.length] === "(") return full;
          if (/^(?:[A-Za-z_$][A-Za-z0-9_$]*\.)+[A-Za-z_$][A-Za-z0-9_$]*$/.test(bare) && !/^[A-Za-z0-9_-]{20,}$/.test(bare)) return full;
          if (/^(?:process\.env|import\.meta|z\.|this\.|args\.|req\.|ctx\.|env\.|options\.|config\.|policy\.)/i.test(bare)) return full;
          if (lower === "password" || lower === "token" || lower === "secret") return full;
          if (bare.length < 6 && !/password|passwd/i.test(prefix)) return full;
          if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(bare) && bare.length < 16 && !/\d/.test(bare) && prefix.includes(":") && !/password|passwd/i.test(prefix)) return full;
        }
        if ((dq !== undefined || sq !== undefined) && raw.length < 6 && !/password|passwd/i.test(prefix)) return full;
        return prefix + "[redacted]";
      });
}

const sensitiveTextRe = /(?:password|passwd|passphrase|secret|token|api[_ -]?key|authorization|cookie|credential|private[_ -]?key|client[_ -]?secret|connection[_ -]?string|access[_ -]?key|securestring|asplaintext|encodedcommand|sshpass|auth\s+token|oauth2[-_]?bearer|net\s+use|\b(?:sk-|gh[pousr]_|github_pat_|AKIA|ASIA|AIza|xox[baprs]-)[A-Za-z0-9_-]{8,}|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}|https?:\/\/[^/\s]+:[^@\s]+@)/i;
const curlCmdRe = /\b(?:curl|wget)\b/i;
const sshpassCmdRe = /\bsshpass\b/i;
const curlFlagCheckRe = /\s(?:-u|--user\b)/i;
const sshpassFlagCheckRe = /\s(?:-p|--password\b)/i;

function hasLineFlagAfter(value: string, cmdRe: RegExp, flagRe: RegExp): boolean {
  if (!cmdRe.test(value)) return false;
  for (const line of value.split("\n")) {
    const match = cmdRe.exec(line);
    if (match && flagRe.test(line.slice(match.index + match[0].length))) return true;
  }
  return false;
}

export const sensitivePromptRe = /(?:password|passphrase|verification code|security code|recovery code|one.time (?:code|password)|enter pin|authenticator code|api key|access token)(?: for [^:\r\n]{1,200})?\s*:\s*$/i;

export function isSensitiveText(value: string): boolean {
  return sensitiveTextRe.test(value) || hasLineFlagAfter(value, curlCmdRe, curlFlagCheckRe);
}

const sensitivePathTokenRe = /(?:^|[\s"'\\/])(?:\.env(?!\.(?:example|sample|template|dist)\b)(?:\.[A-Za-z0-9_-]+)?|id_rsa|id_ed25519|id_ecdsa|id_dsa|\.netrc|\.git-credentials|\.npmrc|login data|web data|wallet\.dat|auth\.json|credentials\.json|token[A-Za-z0-9._-]*\.json)(?=$|[\s"'\\/])|\.(?:pem|key|pfx|p12|dpapi)(?=$|[\s"'\\/])/i;

export function isSensitivePath(value: string): boolean {
  return sensitivePathTokenRe.test(value);
}

export function isSensitiveCommand(command: string): boolean {
  return isSensitiveText(command) || sensitivePathTokenRe.test(command);
}

const sensitiveFieldRe = /(?:password|passwd|passphrase|pin|otp|2fa|mfa|totp|verification|security.?code|recovery|secret|api[_ -]?key|access[_ -]?token|refresh[_ -]?token|auth|bearer|token|cvv|cvc|ssn|routing|card.?number|credit.?card|debit.?card|credential|cookie|session)/i;

export function isSensitiveField(label?: string, context?: string, role?: string): boolean {
  return sensitiveFieldRe.test([label, context, role].filter(Boolean).join(" "));
}

const consoleTriggerRe = /[:=]|https?:\/\/|\beyJ|--?(?:password|passwd|passphrase|token|api[-_]?key|access[-_]?token|refresh[-_]?token|client[-_]?secret|secret|bearer|oauth2[-_]?bearer)|\b(?:curl|wget|sshpass)\b/i;
const consoleExtraKvRe = /((?:connection[_-]?string|private[_-]?key|access[_-]?key|passphrase|session[_-]?token|auth[_-]?token|bearer[_-]?token|id[_-]?token|proof)["']?\s*[:=]\s*)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s,;}"'()[\]{}]+))/gi;
const cliSecretFlagRe = /((?:^|\s)--?(?:password|passwd|passphrase|token|api[-_]?key|access[-_]?token|refresh[-_]?token|client[-_]?secret|secret|bearer|oauth2[-_]?bearer)(?:=|\s+))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"';&|)]+)/gi;
const urlUserInfoRe = /(https?:\/\/)[^/\s@:]+:[^/\s@]+@/gi;
const jwtRe = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}/g;
const curlUserFlagRe = /(\b(?:curl|wget)\b[^\r\n]*?\s(?:-u\s*|--user(?:=|\s+)))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"';&|)]+)/gi;
const sshpassFlagRe = /(\bsshpass\b[^\r\n]*?\s(?:-p\s*|--password(?:=|\s+)))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"';&|)]+)/gi;

function replaceLineFlagAfter(value: string, cmdRe: RegExp, flagCheckRe: RegExp, flagReplaceRe: RegExp): string {
  if (!cmdRe.test(value)) return value;
  return value.split("\n").map(line => {
    const match = cmdRe.exec(line);
    if (!match || !flagCheckRe.test(line.slice(match.index + match[0].length))) return line;
    return line.replace(flagReplaceRe, "$1[redacted]");
  }).join("\n");
}

/** Always redacts recognized secrets for local console display, even in Unrestricted mode. */
export function redactConsoleText(value: string): string {
  if (!value) return value;
  const base = redactText(value);
  if (!consoleTriggerRe.test(base)) return base;
  let out = base
    .replace(urlUserInfoRe, "$1[redacted]@")
    .replace(jwtRe, "[redacted]")
    .replace(consoleExtraKvRe, "$1[redacted]")
    .replace(cliSecretFlagRe, "$1[redacted]");
  out = replaceLineFlagAfter(out, curlCmdRe, curlFlagCheckRe, curlUserFlagRe);
  return replaceLineFlagAfter(out, sshpassCmdRe, sshpassFlagCheckRe, sshpassFlagRe);
}

const sensitiveUrlParamRe = /(?:token|key|code|secret|auth|sig|signature|password|passwd|session|cookie|credential|state|nonce|jwt)/i;

export function sanitizeConsoleUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    const authority = `${u.protocol}//${u.username || u.password ? "[redacted]@" : ""}${u.host}`;
    const pathname = redactConsoleText(u.pathname);
    const params: string[] = [];
    for (const [key, val] of u.searchParams.entries()) {
      const safeKey = encodeURIComponent(key);
      if (sensitiveUrlParamRe.test(key)) params.push(`${safeKey}=[redacted]`);
      else params.push(`${safeKey}=${encodeURIComponent(redactConsoleText(val)).replaceAll("%5Bredacted%5D", "[redacted]")}`);
    }
    const query = params.length ? `?${params.join("&")}` : "";
    const hash = u.hash ? (isSensitiveText(u.hash) ? "#[redacted]" : redactConsoleText(u.hash)) : "";
    return `${authority}${pathname}${query}${hash}`;
  } catch {
    return redactConsoleText(rawUrl);
  }
}
