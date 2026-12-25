// Adapted from DesktopCommanderMCP src/tools/edit.ts, performSearchReplace.
// Keep the exact-match branch, with no fuzzy substitutions or telemetry.
import { analyzeLineEndings, normalizeLineEndings } from "./lineEndingHandler.ts";

export function replaceExact(content: string, search: string, replacement: string, expected: number, limit: number) {
  const analysis = analyzeLineEndings(content);
  const style = analysis.style;
  const countOccurrences = (haystack: string, needle: string) => {
    let count = 0;
    let pos = haystack.indexOf(needle);
    while (pos !== -1) {
      count++;
      pos = haystack.indexOf(needle, pos + needle.length);
    }
    return count;
  };
  let needle = normalizeLineEndings(search, style);
  let value = normalizeLineEndings(replacement, style);
  if (!needle) throw new Error("Empty search");
  let count = countOccurrences(content, needle);
  // On mixed CRLF/LF files, retry the caller's literal line endings if the
  // predominant style missed the target block.
  if (count === 0 && analysis.hasMixed && search !== needle) {
    const rawCount = countOccurrences(content, search);
    if (rawCount > 0) {
      needle = search;
      value = replacement;
      count = rawCount;
    }
  }
  if (count !== expected || count === 0) return { count };
  const firstIndex = content.indexOf(needle);
  const next = expected === 1
    ? content.slice(0, firstIndex) + value + content.slice(firstIndex + needle.length)
    : content.split(needle).join(value);
  if (Buffer.byteLength(next, "utf8") > limit) return { count };
  return { count, next };
}
