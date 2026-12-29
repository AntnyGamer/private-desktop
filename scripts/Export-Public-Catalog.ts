// Generates relay/catalog.json directly from src/desktop.ts so the Cloudflare Worker
// exposes every desktop tool without bundling zod or duplicating 60+ schemas.
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
import { desktop } from "../src/desktop.ts";
import { base } from "../src/local.ts";

const scope = "desktop:use";
const securitySchemes = [{ type: "oauth2", scopes: [scope] }];
const jsonSchemaDraft = "https://json-schema.org/draft/2020-12/schema";
const uuidPattern = "^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$";
const computerProperty = {
  type: "string", format: "uuid", pattern: uuidPattern,
  description: "Optional computer ID from list_computers. Omit when only one PC is linked."
};

function sanitizePatterns(node: unknown, path: string): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) sanitizePatterns(node[i], `${path}[${i}]`);
    return;
  }
  const obj = node as Record<string, unknown>;
  if (typeof obj.pattern === "string") {
    let pattern = obj.pattern;
    if (/\\p\{/.test(pattern)) {
      throw new Error(`Unsupported Unicode property escape at ${path}.pattern: ${pattern}`);
    }
    // Verify the pattern compiles without the /u flag (matches OpenAI's validator & JSON Schema).
    new RegExp(pattern);
    obj.pattern = pattern;
  }
  for (const [k, v] of Object.entries(obj)) {
    sanitizePatterns(v, `${path}.${k}`);
  }
}

const instance = desktop(() => {}, false, undefined, false, undefined, false);
try {
  const server = instance.server();
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined, enableJsonResponse: true
  });
  await server.connect(transport);
  const req = new Request("http://internal/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
  });
  const res = await transport.handleRequest(req);
  if (!res.ok) throw new Error(`tools/list failed with HTTP ${res.status}`);
  const payload = await res.json() as { result?: { tools?: any[] } };
  const rawTools = payload.result?.tools;
  if (!Array.isArray(rawTools) || rawTools.length === 0) throw new Error("Empty tool catalog.");
  await server.close();

  const headerTools = [
    {
      name: "get_profile",
      title: "Identify connection",
      description: "Return the stable ID of the authenticated Private Desktop profile.",
      inputSchema: { type: "object", $schema: jsonSchemaDraft, properties: {}, additionalProperties: false },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      _meta: { securitySchemes, "openai/profile": true },
      outputSchema: {
        $schema: jsonSchemaDraft, type: "object",
        properties: { id: { type: "string", minLength: 1 } },
        required: ["id"], additionalProperties: false
      }
    },
    {
      name: "list_computers",
      title: "List computers",
      description: "List the connected account's authorized Windows PCs, IDs and online status.",
      inputSchema: { type: "object", $schema: jsonSchemaDraft, properties: {}, additionalProperties: false },
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      _meta: { securitySchemes }
    }
  ];

  const desktopTools = rawTools.map(tool => {
    const schema = structuredClone(tool.inputSchema ?? { type: "object", properties: {} });
    if (schema.type === "object") {
      schema.properties = { ...(schema.properties ?? {}), computer: computerProperty };
    }
    sanitizePatterns(schema, `${tool.name}.inputSchema`);
    const meta = { ...(tool._meta ?? {}), securitySchemes };
    return {
      name: tool.name,
      ...(tool.title ? { title: tool.title } : {}),
      description: tool.description ?? "",
      inputSchema: schema,
      annotations: {
        readOnlyHint: tool.annotations?.readOnlyHint === true,
        destructiveHint: tool.annotations?.destructiveHint === true,
        ...(tool.annotations?.idempotentHint !== undefined ? { idempotentHint: tool.annotations.idempotentHint === true } : {}),
        openWorldHint: tool.annotations?.openWorldHint === true
      },
      _meta: meta
    };
  });

  const catalog = {
    version: 1,
    tools: [...headerTools, ...desktopTools]
  };
  const outPath = join(base, "relay", "catalog.json");
  await writeFile(outPath, JSON.stringify(catalog) + "\n", "utf8");
  console.log(`Wrote ${catalog.tools.length} tools (${desktopTools.length} desktop + ${headerTools.length} relay) to ${outPath}`);
} finally {
  await instance.close();
}
