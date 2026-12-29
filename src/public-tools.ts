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
