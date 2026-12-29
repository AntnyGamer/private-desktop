// Generates relay/catalog.json directly from src/desktop.ts so the Cloudflare Worker
// exposes every desktop tool and static review UI resource at the edge without bundling zod.
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
import { desktop } from "../src/desktop.ts";
import { base } from "../src/local.ts";

const scope = "desktop:use";
const securitySchemes = [{ type: "oauth2", scopes: [scope] }];
const jsonSchemaDraft = "https://json-schema.org/draft/2020-12/schema";
const computerProperty = {
  type: "string", format: "uuid",
  description: "Optional PC ID from list_computers."
};

function compactAndVerify(node: unknown, path: string, isRoot = true): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) compactAndVerify(node[i], `${path}[${i}]`, false);
    return;
  }
  const obj = node as Record<string, unknown>;
  if (!isRoot && obj.$schema === jsonSchemaDraft) delete obj.$schema;
  if (typeof obj.pattern === "string") {
    if (/\\p\{/.test(obj.pattern)) {
      throw new Error(`Unsupported Unicode property escape at ${path}.pattern: ${obj.pattern}`);
    }
    // Verify the pattern compiles without the /u flag (matches OpenAI's validator & JSON Schema).
    new RegExp(obj.pattern);
  }
  for (const [k, v] of Object.entries(obj)) {
    compactAndVerify(v, `${path}.${k}`, false);
  }
}

const instance = desktop(() => {}, false, undefined, false, undefined, false);
async function callLocal(method: string, params: Record<string, unknown> = {}) {
  const server = instance.server();
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined, enableJsonResponse: true
  });
  await server.connect(transport);
  try {
    const res = await transport.handleRequest(new Request("http://internal/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params })
    }));
    if (!res.ok) throw new Error(`${method} failed with HTTP ${res.status}`);
    return (await res.json() as { result?: any }).result;
  } finally {
    await server.close();
  }
}

try {
  const toolResult = await callLocal("tools/list");
  const rawTools = toolResult?.tools;
  if (!Array.isArray(rawTools) || rawTools.length === 0) throw new Error("Empty tool catalog.");

  // Export static MCP resources (e.g., ui://private-desktop/device-review-v9.html) so the
  // Worker serves them from the edge with 0 Durable Object calls and 0 PC round-trips.
  const resourcesList = (await callLocal("resources/list"))?.resources ?? [];
  const resourceContents: Record<string, unknown> = {};
  for (const item of resourcesList) {
    if (typeof item?.uri === "string") {
      resourceContents[item.uri] = await callLocal("resources/read", { uri: item.uri });
    }
  }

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
    compactAndVerify(schema, `${tool.name}.inputSchema`, true);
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
    version: 2,
    tools: [...headerTools, ...desktopTools],
    resources: resourcesList,
    resourceContents
  };
  const outPath = join(base, "relay", "catalog.json");
  await writeFile(outPath, JSON.stringify(catalog) + "\n", "utf8");
  console.log(`Wrote ${catalog.tools.length} tools and ${resourcesList.length} static resource(s) to ${outPath}`);
} finally {
  await instance.close();
}
