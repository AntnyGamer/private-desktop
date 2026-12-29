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

const modeActionRe = /^mode:(review|routine|unrestricted)(?::([1-9][0-9]{0,8}))?$/;
export function parsePublicModeAction(line: string): { mode: PublicMode; seq?: number } | null {
  const match = modeActionRe.exec(line);
  if (!match) return null;
  const mode = match[1] as PublicMode;
  return match[2] !== undefined ? { mode, seq: Number(match[2]) } : { mode };
}
