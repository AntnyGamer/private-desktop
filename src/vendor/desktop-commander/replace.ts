// Adapted from DesktopCommanderMCP src/tools/edit.ts, performSearchReplace.
// Keep the exact-match branch, with no fuzzy substitutions or telemetry.
import { detectLineEnding, normalizeLineEndings } from "./lineEndingHandler.ts";

export function replaceExact(content: string, search: string, replacement: string, expected: number, limit: number) {
  const style = detectLineEnding(content);
  const needle = normalizeLineEndings(search, style);
  const value = normalizeLineEndings(replacement, style);
  if (!needle) throw new Error("Empty search");
  let count = 0;
  let pos = content.indexOf(needle);
  while (pos !== -1) {
    count++;
    pos = content.indexOf(needle, pos + needle.length);
  }
  if (count !== expected || count === 0) return { count };
  if (content.length + count * (value.length - needle.length) > limit) return { count };
  const next = expected === 1
    ? content.slice(0, content.indexOf(needle)) + value + content.slice(content.indexOf(needle) + needle.length)
    : content.split(needle).join(value);
  return { count, next };
}
