import { BrowserSessions } from "./browser.ts";
import { browse, readText } from "./files.ts";
import { redact } from "./local.ts";
import { Sessions } from "./sessions.ts";
import { routineCommand } from "./terminal-review.ts";
import { inputs, type DesktopCall } from "./public-tools.ts";

export const folderFor = (id: string) => "ChatGPT-" + id;

function safeText(value: string) {
  if (redact(value) !== value || value.includes("\0")) throw new Error("Sensitive or binary content");
  return value;
}

export async function perform(call: DesktopCall, signal: AbortSignal) {
  const folder = folderFor(call.args.computer);
  switch (call.tool) {
    case "list_shared_files": {
      const { results, next } = await browse(folder, undefined, false, false, call.args.offset ?? 0, 100, signal);
      const files = [];
      for (const { path, bytes, folder: directory } of results as {path:string;bytes:number;folder:boolean}[]) {
        const name = path.slice(folder.length + 1);
        if (!directory && inputs.read_shared_text.shape.name.safeParse(name).success && redact(name) === name)
          files.push({ name, bytes });
      }
      return { files, next };
    }
    case "read_shared_text": {
      const { text, next } = await readText(folder + "/" + call.args.name, 0, 24000, undefined, signal);
      // No arbitrary offsets or partial reads across a redaction boundary.
      if (next !== null || text === undefined) throw new Error("Use a smaller text file");
      return { text: safeText(text) };
    }
    case "run_diagnostic": {
      const { command } = call.args;
      const shell = command === "ver" ? "cmd" : "powershell";
      if (!routineCommand({ command, shell, terminal: "pipe" })) throw new Error("Disabled diagnostic");
      const sessions = new Sessions();
      try {
        const result = await sessions.start(shell, command, undefined, 12000, signal, "exit", false,
          folder, "pipe", 120, 30, { maxChars: 4000 }, true);
        if (!result.done || result.exit !== 0) throw new Error("Diagnostic failed");
        return { output: safeText(result.output) };
      } finally { sessions.close(); }
    }
    case "inspect_web_page": {
      const browser = new BrowserSessions();
      try {
        const page = await browser.open(call.args.url, [], true, signal);
        const snapshot = await browser.snapshot(page.browser, 0, 6000, 0, 0, signal, false, { includeText: true });
        if (!("title" in snapshot)) throw new Error("Page unavailable");
        return { status: page.status, title: safeText(snapshot.title), text: safeText(snapshot.text ?? "") };
      } finally { await browser.shutdown(); }
    }
  }
}
