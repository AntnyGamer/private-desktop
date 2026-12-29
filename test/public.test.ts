import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { commandFrame, inputs } from "../src/public-tools.ts";

test("the public catalog cannot forward private operations, paths or arbitrary commands", () => {
  const computer = randomUUID();
  for (const tool of ["device_call", "start_process", "browser_attach", "list_computers"])
    assert.equal(commandFrame.safeParse({tool, args:{computer}}).success, false);
  for (const name of ["../a.txt","C:\\a.txt","@other/file.txt",".env","a.txt:stream","~other.md"])
    assert.equal(inputs.read_shared_text.safeParse({computer, name}).success, false);
  for (const url of ["http://example.com", "https://a:b@example.com/", "https://example.com/?token=x", "invalid"])
    assert.equal(inputs.inspect_web_page.safeParse({computer, url}).success, false);
  for (const args of [{command:"Get-Date"}, {computer,command:"ver & echo more"}, {computer,command:"ver",host:"peer"}])
    assert.equal(inputs.run_diagnostic.safeParse(args).success, false);
});

test("Windows grants have distinct folders, guarded reads and a bounded local diagnostic", {
  skip: process.platform !== "win32"
}, async t => {
  const { perform, folderFor } = await import("../src/public-actions.ts");
  const { root, closeGuardPool } = await import("../src/local.ts");
  const { protect, unprotect } = await import("../src/peer.ts");
  const signal = AbortSignal.timeout(30000);
  const a = randomUUID(), b = randomUUID();
  assert.equal(await unprotect(await protect(a, signal), signal), a);
  const folders = [a, b].map(id => join(root, folderFor(id)));
  t.after(async () => {
    closeGuardPool();
    for (const dir of folders) await rm(dir, {recursive:true,force:true});
  });
  for (const [i, dir] of folders.entries()) {
    await mkdir(dir);
    await writeFile(join(dir, "briefing.md"), "note " + i);
    await writeFile(join(dir, "unsafe.txt"), "password=example123");
    await writeFile(join(dir, "other.exe"), "excluded");
  }
  const read = (computer: string, name = "briefing.md") =>
    perform({tool:"read_shared_text",args:{computer,name}},signal);
  assert.deepEqual(await Promise.all([read(a),read(b)]), [{text:"note 0"},{text:"note 1"}]);
  await assert.rejects(read(a, "unsafe.txt"));
  const page = await perform({tool:"list_shared_files",args:{computer:a}},signal);
  assert.deepEqual(page.files?.map(entry => entry.name).sort(), ["briefing.md","unsafe.txt"]);
  const result = await perform({tool:"run_diagnostic",args:{computer:a,command:"ver"}},signal);
  assert.match(result.output ?? "", /Windows/i);
});

test("Prepare-Reviewer-Environment creates safe fixtures, enforces redaction and resets cleanly", {
  skip: process.platform !== "win32"
}, async t => {
  const { execFile } = await import("node:child_process");
  const { promisify } = await import("node:util");
  const { readdir } = await import("node:fs/promises");
  const { perform, folderFor } = await import("../src/public-actions.ts");
  const { root, closeGuardPool } = await import("../src/local.ts");
  const execFileAsync = promisify(execFile);
  const id = randomUUID();
  const dir = join(root, folderFor(id));
  const script = join(process.cwd(), "scripts", "Prepare-Reviewer-Environment.ps1");
  const signal = AbortSignal.timeout(30000);
  t.after(async () => { closeGuardPool(); await rm(dir, { recursive: true, force: true }); });

  await execFileAsync("pwsh", ["-NoProfile", "-File", script, "-SharedFolder", dir, "-IncludeNegativeFixture"]);
  const listed = await perform({ tool: "list_shared_files", args: { computer: id } }, signal);
  assert.deepEqual(listed.files?.map(f => f.name).sort(), ["agenda.txt", "briefing.md", "synthetic-secret.txt"]);
  assert.match((await perform({ tool: "read_shared_text", args: { computer: id, name: "briefing.md" } }, signal)).text ?? "", /cobalt blue/i);
  await assert.rejects(perform({ tool: "read_shared_text", args: { computer: id, name: "synthetic-secret.txt" } }, signal));
  assert.match((await perform({ tool: "run_diagnostic", args: { computer: id, command: "Get-Uptime" } }, signal)).output ?? "", /\d+/);

  await execFileAsync("pwsh", ["-NoProfile", "-File", script, "-SharedFolder", dir, "-Reset"]);
  assert.deepEqual(await readdir(dir), []);
});
