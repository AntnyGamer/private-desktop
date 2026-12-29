// Shared by the hosted catalog and Windows. No fall-through to the private MCP dispatcher.
import { z } from "zod";

export const computer = z.uuid().describe("Computer ID from list_computers. Ask which PC if ambiguous.");
const target = { computer };
const textName = z.string().max(160).regex(/^[A-Za-z0-9_-][A-Za-z0-9 ._-]*\.([Tt][Xx][Tt]|[Mm][Dd])$/)
  .describe("One plain text or Markdown filename in this connection's shared folder.");
export const inputs = {
  list_computers: z.strictObject({}),
  list_shared_files: z.strictObject({ ...target, offset: z.int().min(0).max(50000).optional() }),
  read_shared_text: z.strictObject({ ...target, name: textName }),
  run_diagnostic: z.strictObject({ ...target, command: z.enum(["Get-Uptime", "Get-Date", "Get-TimeZone", "ver"]) }),
  inspect_web_page: z.strictObject({ ...target, url: z.url({ protocol: /^https$/ }).max(2048).refine(raw => {
    if (!URL.canParse(raw)) return false;
    const url = new URL(raw);
    return !url.username && !url.password && !url.port && !/[?#\\\s]/.test(raw);
  }, "Use a public HTTPS page without credentials, custom ports, queries or fragments.") })
};

export const commandFrame = z.discriminatedUnion("tool", [
  z.strictObject({ tool: z.literal("list_shared_files"), args: inputs.list_shared_files }),
  z.strictObject({ tool: z.literal("read_shared_text"), args: inputs.read_shared_text }),
  z.strictObject({ tool: z.literal("run_diagnostic"), args: inputs.run_diagnostic }),
  z.strictObject({ tool: z.literal("inspect_web_page"), args: inputs.inspect_web_page })
]);

export const requestFrame = z.strictObject({
  id: z.uuid(), deadline: z.int(), call: commandFrame
});
export type DesktopCall = z.infer<typeof commandFrame>;
