// Shared wire frame types for the public relay and Windows host.
// Each linked PC validates every tool call strictly against src/desktop.ts's Zod schemas.
import { z } from "zod";

export const toolName = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/);
export const computer = z.uuid().describe("Optional PC ID from list_computers.");

export const callFrame = z.strictObject({
  tool: toolName,
  args: z.record(z.string(), z.unknown())
});

export const requestFrame = z.strictObject({
  id: z.uuid(),
  deadline: z.int(),
  call: callFrame
});

export type DesktopCall = z.infer<typeof callFrame>;
export type RelayRequest = z.infer<typeof requestFrame>;
export type PublicMode = "review" | "routine" | "unrestricted";
export type PublicLogLevel = "standard" | "detailed";

function parseSequencedAction<T extends string>(line: string, re: RegExp): { value: T; seq?: number } | null {
  const match = re.exec(line);
  if (!match) return null;
  const value = match[1] as T;
  return match[2] !== undefined ? { value, seq: Number(match[2]) } : { value };
}

const modeActionRe = /^mode:(review|routine|unrestricted)(?::([1-9][0-9]{0,8}))?$/;
export function parsePublicModeAction(line: string): { mode: PublicMode; seq?: number } | null {
  const parsed = parseSequencedAction<PublicMode>(line, modeActionRe);
  return parsed ? (parsed.seq !== undefined ? { mode: parsed.value, seq: parsed.seq } : { mode: parsed.value }) : null;
}

const logActionRe = /^log:(off|compact|standard|detailed)(?::([1-9][0-9]{0,8}))?$/;
export function parsePublicLogAction(line: string): { level: PublicLogLevel; seq?: number } | null {
  const parsed = parseSequencedAction<string>(line, logActionRe);
  if (!parsed) return null;
  const level: PublicLogLevel = parsed.value === "detailed" ? "detailed" : "standard";
  return parsed.seq !== undefined ? { level, seq: parsed.seq } : { level };
}
