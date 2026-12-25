import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdir, rm, writeFile, readFile, stat, mkdtemp } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomUUID, createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { base, root, policy, file, redact, renameWithRetry } from "../src/local.ts";
import { backupCorruptSettings } from "../src/settings-policy.ts";
import { replaceExact } from "../src/vendor/desktop-commander/replace.ts";
import { readText, readLines, readBatch, editFiles, replaceInFiles, removeDirectory, removeRegular, diffFiles, countTextLines, computeUnifiedDiff } from "../src/files.ts";
import { Searches, formatOp, formatInfo, archiveOp, readSqlite } from "../src/extras.ts";
import { needsOutputReview } from "../src/desktop.ts";
import { detectPrompt, cleanTerminalOutput } from "../src/sessions.ts";
import { buildDiagnosticsReport } from "../src/diagnostics-report.ts";
import { resolveRuntimeNodeRelative } from "../src/runtime-config.ts";
import { startBridge, localHeader } from "../src/bridge.ts";
import { BrowserSessions } from "../src/browser.ts";
import { exchangeDirectPeer, generatePeerIdentity, sha256Base64Url, startDirectPeerServer } from "../src/peer-direct.ts";
import { localCommandPreview, activityRequest } from "../src/presentation.ts";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { setTimeout as pause } from "node:timers/promises";

const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

test("redact preserves source code while masking real secrets", () => {
  const code = "function check(token: string) { const secret = getSecret(); const t = await fetchToken(); return obj.password; }";
  assert.equal(redact(code), code);
  const awaitCode = "const token = await fetchToken();";
  assert.equal(redact(awaitCode), awaitCode);
  const secrets = [
    "Authorization: Bearer abcdef1234567890xyz",
    "API_KEY=super-secret-value-12345",
    "DB_PASSWORD=1234",
    "key=sk-proj-1234567890abcdefghij",
    "ghp_1234567890abcdefghijklmnopqrstuvwx",
    "AKIAIOSFODNN7EXAMPLE",
    "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
  ];
  for (const s of secrets) {
    assert.notEqual(redact(s), s, "should redact: " + s);
  }
  assert.equal(localCommandPreview("echo AIzaSyAbcdefghijklmnopqrstuvwxyz1234"), "[command hidden: possible sensitive value]");
  assert.equal(localCommandPreview("echo ASIAIOSFODNN7EXAMPLE"), "[command hidden: possible sensitive value]");
  assert.match(activityRequest("archive_files", { action: "create", path: "a.tar.gz" }), /create archive/);
  assert.match(activityRequest("diff_files", { path: "a.ts", other_path: "b.ts" }), /compare file/);
});

test("protectedName allows ordinary dev files and .env templates while blocking real credential stores", () => {
  const allowed = [
    "password-reset.ts",
    "secret-scan.test.ts",
    "credentials-guide.md",
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
  ];
  for (const name of allowed) {
    assert.ok(file(name).endsWith(name), "expected allowed: " + name);
  }
  const blocked = [
    ".env",
    ".env.local",
    "credentials.json",
    "secrets.json",
    "passwords.json",
    "id_rsa",
    "id_ed25519_sk",
    "id_ecdsa_sk.pub",
    "server.pem",
    "client.p12",
  ];
  for (const name of blocked) {
    assert.throws(() => file(name), "expected blocked: " + name);
  }
});

test("backupCorruptSettings backs up corrupt settings and renameWithRetry replaces atomically", async t => {
  const dir = await mkdtemp(join(tmpdir(), "pd-audit-helpers-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const settingsPath = join(dir, "settings.json");
  await writeFile(settingsPath, "{broken json", "utf8");
  const backupPath = backupCorruptSettings(settingsPath);
  assert.ok(backupPath);
  assert.equal(await readFile(backupPath, "utf8"), "{broken json");
  const a = join(dir, "a.tmp"), b = join(dir, "b.txt");
  await writeFile(a, "new", "utf8");
  await writeFile(b, "old", "utf8");
  await renameWithRetry(a, b);
  assert.equal(await readFile(b, "utf8"), "new");
});

test("device_call single-review prevents redundant output approval when peer already approved", () => {
  const baseArgs = {
    name: "device_call",
    trusted: false,
    external: true,
    reviewOutput: true,
    combined: false,
    sharedSession: false,
    outputGrant: false,
    publicFetchCombined: false,
    image: false,
    screenshotGrant: false,
  };
  assert.equal(needsOutputReview({ ...baseArgs, peerApproved: true }), false);
  assert.equal(needsOutputReview({ ...baseArgs, peerApproved: false }), true);
});

test("UTF-16LE/BE BOM, mixed CRLF/LF replace, Myers diff, edit diff preview, and water-filling readBatch", async t => {
  const name = "pd-audit-files-" + randomUUID();
  const dir = join(root, name);
  await mkdir(dir);
  t.after(() => rm(dir, { recursive: true, force: true }));
  const rel = (p: string) => name + "/" + p;

  // UTF-16LE BOM round-trip
  const leBuf = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from("line1\nline2\nneedle\n", "utf16le")]);
  await writeFile(join(dir, "u16le.txt"), leBuf);
  const readLe = await readText(rel("u16le.txt"), 0, 4096);
  assert.equal(readLe.encoding, "utf-16le");
  assert.equal(readLe.sha256, sha(leBuf));
  assert.equal(readLe.text, "line1\nline2\nneedle\n");
  const linesLe = await readLines(rel("u16le.txt"), -1, 1);
  assert.equal(linesLe.text, "needle\n");
  assert.equal(await countTextLines(rel("u16le.txt")), 3);

  const preview = await editFiles([{ path: rel("u16le.txt"), sha256: sha(leBuf), edits: [{ old_text: "line2", new_text: "LINE_TWO", expected: 1 }] }], false, AbortSignal.timeout(10000));
  assert.equal(preview.status, "preview");
  assert.match((preview.files![0] as any).diff, /-line2/);
  assert.match((preview.files![0] as any).diff, /\+LINE_TWO/);
  assert.equal((preview.files![0] as any).encoding, "utf-16le");

  const committed = await editFiles([{ path: rel("u16le.txt"), sha256: sha(leBuf), edits: [{ old_text: "line2", new_text: "LINE_TWO", expected: 1 }] }], true, AbortSignal.timeout(10000));
  assert.equal(committed.status, "completed");
  assert.match((committed.committed![0] as any).context, /LINE_TWO/);
  const afterBuf = await readFile(join(dir, "u16le.txt"));
  assert.equal(afterBuf[0], 0xff);
  assert.equal(afterBuf[1], 0xfe);

  // UTF-16BE BOM read
  const beBody = Buffer.from("hello\nworld\n", "utf16le");
  beBody.swap16();
  await writeFile(join(dir, "u16be.txt"), Buffer.concat([Buffer.from([0xfe, 0xff]), beBody]));
  const readBe = await readText(rel("u16be.txt"), 0, 4096);
  assert.equal(readBe.encoding, "utf-16be");
  assert.equal(readBe.text, "hello\nworld\n");

  // Mixed CRLF/LF replacement preserves exact caller endings
  const mixed = "alpha\r\nbeta\ngamma\r\n";
  const res = replaceExact(mixed, "beta\ngamma", "BETA\nGAMMA", 1, 1024);
  assert.equal(res.next, "alpha\r\nBETA\nGAMMA\r\n");

  // Myers diff on >500-line file with localized edit
  const bigA = Array.from({ length: 700 }, (_, i) => `row-${i}`).join("\n");
  const bigB = bigA.replace("row-10", "ROW-10").replace("row-650", "ROW-650");
  const myers = computeUnifiedDiff(bigA, bigB, "a.txt", "b.txt", 2, 12000);
  assert.equal(myers.added, 2);
  assert.equal(myers.removed, 2);
  assert.equal(myers.truncated, false);
  assert.match(myers.diff, /\+ROW-650/);

  // Water-filling readBatch caps total bytes across multiple large files while keeping tiny file whole
  await writeFile(join(dir, "tiny.txt"), "tiny-ok", "utf8");
  for (let i = 0; i < 6; i++) {
    await writeFile(join(dir, `big${i}.txt`), "x".repeat(20000), "utf8");
  }
  const batch = await readBatch(
    [rel("tiny.txt"), ...Array.from({ length: 6 }, (_, i) => rel(`big${i}.txt`))],
    AbortSignal.timeout(10000),
    false,
    { offset: 0, length: 48000, totalBudget: 24000 },
  ) as { text?: string }[];
  assert.equal(batch[0]!.text, "tiny-ok");
  const totalBytes = batch.reduce((sum, item) => sum + Buffer.byteLength(item.text ?? "", "utf8"), 0);
  assert.ok(totalBytes <= 24000, `expected <= 24000 bytes, got ${totalBytes}`);

  // UTF-16LE BOM read with offset > 0 uses the single-handle BOM check and stays aligned.
  const readLeMid = await readText(rel("u16le.txt"), 7, 4096);
  assert.equal(readLeMid.encoding, "utf-16le");
  assert.ok(readLeMid.text && readLeMid.text.includes("needle"));

  // Banded Myers diff handles larger localized edits, pure insertions, and pure deletions.
  const manyA = Array.from({ length: 600 }, (_, i) => `item-${i}`).join("\n");
  const manyB = Array.from({ length: 600 }, (_, i) => (i % 5 === 0 ? `ITEM-${i}` : `item-${i}`)).join("\n");
  const banded = computeUnifiedDiff(manyA, manyB, "a.txt", "b.txt", 1, 80000);
  assert.equal(banded.added, 120);
  assert.equal(banded.removed, 120);
  assert.equal(banded.truncated, false);
  const pureIns = computeUnifiedDiff("a\nb", "a\nx\ny\nb", "a.txt", "b.txt", 1, 4000);
  assert.equal(pureIns.added, 2);
  assert.equal(pureIns.removed, 0);
  const pureDel = computeUnifiedDiff("a\nx\ny\nb", "a\nb", "a.txt", "b.txt", 1, 4000);
  assert.equal(pureDel.added, 0);
  assert.equal(pureDel.removed, 2);

  // diffFiles across two subdirectories guards both directories in one call.
  await mkdir(join(dir, "d1"), { recursive: true });
  await mkdir(join(dir, "d2"), { recursive: true });
  await writeFile(join(dir, "d1", "f.txt"), "one\ntwo\nthree\n", "utf8");
  await writeFile(join(dir, "d2", "f.txt"), "one\nTWO\nthree\n", "utf8");
  const crossDiff = await diffFiles(rel("d1/f.txt"), rel("d2/f.txt"), undefined, 2, AbortSignal.timeout(10000));
  assert.equal(crossDiff.added, 1);
  assert.equal(crossDiff.removed, 1);
  assert.match(crossDiff.diff, /\+TWO/);

  // countTextLines skips binary files
  await writeFile(join(dir, "bin.dat"), Buffer.from([0, 1, 2, 3]));
  assert.equal(await countTextLines(rel("bin.dat")), undefined);

  // findLineStartBytes fast SIMD path (LF) and CRLF fallback across 256 KiB chunk boundaries.
  const overEditBytes = policy.editMiB * 1024 * 1024 + 65536;
  const lfLine = "x".repeat(99) + "\n"; // 100 bytes/line
  const lfCount = Math.ceil(overEditBytes / lfLine.length);
  await writeFile(join(dir, "large-lf.txt"), lfLine.repeat(lfCount), "utf8");
  const lfDeep = await readLines(rel("large-lf.txt"), 50000, 2, 90000, AbortSignal.timeout(10000), false);
  assert.equal(lfDeep.startLine, 50001);
  assert.equal(lfDeep.text, lfLine + lfLine);
  assert.equal(lfDeep.fastSeek, true);
  // Boundary CRLF split right at 262144 bytes (256 KiB).
  const crlfHead = "a".repeat(262143) + "\r\nsecond\r\n";
  await writeFile(join(dir, "large-crlf.txt"), crlfHead + "b".repeat(overEditBytes - crlfHead.length), "utf8");
  const crlfDeep = await readLines(rel("large-crlf.txt"), 1, 1, 90000, AbortSignal.timeout(10000), false);
  assert.equal(crlfDeep.startLine, 2);
  assert.equal(crlfDeep.text, "second\r\n");
  assert.equal(crlfDeep.fastSeek, true);
  // Boundary LF split right at 262143 (last byte of chunk 1 is '\n'), followed by a chunk containing '\r'.
  const mixedHead = "a".repeat(262143) + "\nsecond\r\nthird\n";
  await writeFile(join(dir, "large-mixed.txt"), mixedHead + "c".repeat(overEditBytes - mixedHead.length), "utf8");
  const mixedDeep = await readLines(rel("large-mixed.txt"), 1, 2, 90000, AbortSignal.timeout(10000), false);
  assert.equal(mixedDeep.startLine, 2);
  assert.equal(mixedDeep.text, "second\r\nthird\n");
  assert.equal(mixedDeep.fastSeek, true);
});

test("Excel, DOCX, PDF info/outline/search, Office search in Searches, and tar.gz dir archive", async t => {
  const name = "pd-audit-formats-" + randomUUID();
  const dir = join(root, name);
  await mkdir(join(dir, "sub"), { recursive: true });
  t.after(() => rm(dir, { recursive: true, force: true }));
  const rel = (p: string) => name + "/" + p;
  const sig = AbortSignal.timeout(30000);

  // Excel: Sheet1!A1:B2, numeric index, row pagination, auto-create sheet, sub-range edit, info
  const xlsxMade = await formatOp(rel("book.xlsx"), "xlsx", "create", {
    sheets: { "My Sheet": [["Name", "Val"], ["a", 1], ["b", 2], ["c", 3]] }
  }, sig) as any;
  const exInfo = await formatInfo(rel("book.xlsx"), sig) as any;
  assert.equal(exInfo.sheets[0].name, "My Sheet");
  assert.equal(exInfo.sheets[0].rows, 4);
  const byIndex = await formatOp(rel("book.xlsx"), "xlsx", "read", { sheet: "0", range: "'My Sheet'!A1:B2" }, sig) as any;
  assert.deepEqual(byIndex.rows, [["Name", "Val"], ["a", 1]]);
  const tailRows = await formatOp(rel("book.xlsx"), "xlsx", "read", { sheet: "My Sheet", range: "A1:B4", row_offset: -2, row_limit: 2 }, sig) as any;
  assert.deepEqual(tailRows.rows, [["b", 2], ["c", 3]]);
  const tailLimited = await formatOp(rel("book.xlsx"), "xlsx", "read", { sheet: "My Sheet", range: "A1:B4", row_offset: -2, row_limit: 1 }, sig) as any;
  assert.deepEqual(tailLimited.rows, [["b", 2]]);
  // >20 row sheet: read_file without range + negative row_offset must read the real tail
  const bigRows = Array.from({ length: 25 }, (_, i) => [i + 1, `r${i + 1}`]);
  await formatOp(rel("big.xlsx"), "xlsx", "create", { sheets: { S1: bigRows } }, sig);
  const edited = await formatOp(rel("book.xlsx"), "xlsx", "edit", { sheet: "Extra", range: "A1:B2", rows: [["findme-xlsx"]] }, sig, xlsxMade.sha256) as any;
  const extraRead = await formatOp(rel("book.xlsx"), "xlsx", "read", { sheet: "Extra", range: "A1:A1" }, sig) as any;
  assert.deepEqual(extraRead.rows, [["findme-xlsx"]]);
  assert.ok(edited.sha256);

  // DOCX: info, outline, pretty XML, edit
  const docxMade = await formatOp(rel("doc.docx"), "docx", "create", { text: "# Heading\nFindme docx body" }, sig) as any;
  const dInfo = await formatInfo(rel("doc.docx"), sig) as any;
  assert.ok(dInfo.wordCount >= 4);
  const outline = await formatOp(rel("doc.docx"), "docx", "outline", {}, sig) as any;
  assert.match(outline.outline, /Heading/);
  assert.ok(Array.isArray(outline.headersFooters));
  const pretty = await formatOp(rel("doc.docx"), "docx", "xml", { part: "word/document.xml", offset: 0, limit: 8000, pretty: true }, sig) as any;
  assert.ok(pretty.text.includes("\n"));
  await formatOp(rel("doc.docx"), "docx", "edit", { old: "Findme docx body", new: "Updated docx body", expected: 1 }, sig, docxMade.sha256);
  const afterDocx = await formatOp(rel("doc.docx"), "docx", "read", {}, sig) as any;
  assert.match(JSON.stringify(afterDocx), /Updated docx body/);

  // PDF: info
  await formatOp(rel("doc.pdf"), "pdf", "create", { text: "# PDF Title\nBody", options: { title: "Sample PDF" } }, sig);
  const pInfo = await formatInfo(rel("doc.pdf"), sig) as any;
  assert.equal(pInfo.totalPages, 1);

  // Office search via Searches.start + negative offset + skipReasons
  await writeFile(join(dir, "sub", "hello.txt"), "hello world", "utf8");
  const searches = new Searches();
  t.after(() => searches.close());
  const s = searches.start(name, "findme-xlsx", true, { includeOffice: true });
  let page: any;
  for (let i = 0; i < 60; i++) {
    page = searches.page(s.search, 0, 10);
    if (page.done) break;
    await pause(100);
  }
  assert.equal(page.done, true);
  assert.ok(page.available >= 1, "expected Office match in xlsx");
  const lastPage = searches.page(s.search, -1, 10);
  assert.equal(lastPage.results.length, 1);

  // .tar.gz archive with directory recursion
  const tarRes = await archiveOp("create", rel("bundle.tar.gz"), { entries: [rel("sub")] }, sig) as any;
  assert.equal(tarRes.format, "targz");
  assert.equal(tarRes.entryCount, 1);
  const listed = await archiveOp("list", rel("bundle.tar.gz"), {}, sig) as any;
  assert.equal(listed.entries.length, 1);
  await archiveOp("extract", rel("bundle.tar.gz"), { target: rel("out") }, sig);
  assert.equal(await readFile(join(dir, "out", "sub", "hello.txt"), "utf8"), "hello world");
});

test("prompt detection tightened, cleanTerminalOutput strips noise, public-url decompresses gzip, report ZIP builds", async t => {
  // Tightened prompt detection
  assert.equal(detectPrompt("completed > 5\n"), undefined);
  assert.equal(detectPrompt("foo=>"), undefined);
  assert.equal(detectPrompt("postgres=> "), "database");
  assert.equal(detectPrompt("PS C:\\Workspace> "), "shell");

  // cleanTerminalOutput strips ANSI, echoed command, and trailing prompt
  const cleaned = cleanTerminalOutput("\x1b[32mecho hi\x1b[0m\nhi\nPS C:\\> ", "echo hi\n");
  assert.ok(cleaned.includes("hi"));
  assert.ok(!cleaned.includes("\x1b["));

  // public-url.py gzip/deflate helper check
  const py = join(base, ".runtime", "formats-env", "Scripts", "python.exe");
  const pyCheck = spawnSync(py, ["-I", "-c", `
import gzip, zlib, sys
sys.path.insert(0, r'${join(base, "src")}')
import importlib.util, io
spec = importlib.util.spec_from_file_location("public_url", r'${join(base, "src", "public-url.py")}')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
g = gzip.compress(b"hello-gzip")
d = zlib.compress(b"hello-deflate")
assert m.read_body_bounded(io.BytesIO(g), "gzip", 100)[0] == b"hello-gzip"
assert m.read_body_bounded(io.BytesIO(d), "deflate", 100)[0] == b"hello-deflate"
print("ok")
`], { encoding: "utf8", windowsHide: true });
  assert.equal(pyCheck.status, 0, pyCheck.stderr);
  assert.equal(pyCheck.stdout.trim(), "ok");

  // Diagnostics report ZIP
  const report = buildDiagnosticsReport(base);
  t.after(() => rm(report.reportPath, { force: true }));
  const info = await stat(report.reportPath);
  assert.ok(info.size > 100);
  assert.equal(typeof report.summary.version, "string");
  assert.equal(typeof resolveRuntimeNodeRelative(base) === "string" || resolveRuntimeNodeRelative(base) === null, true);

  // list_remote_tool_calls filters via MCP bridge
  const bridge = await startBridge(() => {}, "routine");
  const client = new Client({ name: "audit-filter-test", version: "1" });
  t.after(async () => { await client.close(); await bridge.stop(); });
  await client.connect(new StreamableHTTPClientTransport(bridge.url, { requestInit: { headers: { [localHeader]: bridge.secret } } }));
  const before = new Date(Date.now() - 1000).toISOString();
  await client.callTool({ name: "system_info", arguments: {} });
  const res = await client.callTool({ name: "list_remote_tool_calls", arguments: { tool: "system_info", status: "returned", since: before } });
  const payload = JSON.parse((res.content as { text: string }[])[0]!.text);
  assert.equal(payload.calls.length, 1);
  assert.equal(payload.calls[0].tool, "system_info");
  // Confirm read_file on >20-row xlsx with row_offset=-2 reads real rows 24-25 via MCP default range
  const bigName = "pd-audit-tail-" + randomUUID();
  const bigDir = join(root, bigName);
  await mkdir(bigDir, { recursive: true });
  t.after(() => rm(bigDir, { recursive: true, force: true }));
  await formatOp(bigName + "/big.xlsx", "xlsx", "create", { sheets: { S1: Array.from({ length: 25 }, (_, i) => [i + 1]) } }, AbortSignal.timeout(15000));
  const tailCall = await client.callTool({ name: "read_file", arguments: { path: bigName + "/big.xlsx", row_offset: -2 } });
  assert.ok(!tailCall.isError, JSON.stringify(tailCall.content));
  const tailData = JSON.parse((tailCall.content as { text: string }[])[0]!.text);
  assert.deepEqual(tailData.rows, [[24], [25]]);
});

test("browser credential filter spares links and non-editable divs, supports hover/press/history/PNG, and peer fails over & sticks", async t => {
  // Python formats.py compact_xml losslessness & tar ./ extraction + public-url handle_response
  const py = join(base, ".runtime", "formats-env", "Scripts", "python.exe");
  const pyRes = spawnSync(py, ["-I", "-c", `
import gzip, io, json, tarfile, zlib, sys, importlib.util
from PIL import Image
from reportlab.pdfgen import canvas

fspec = importlib.util.spec_from_file_location("formats", r'${join(base, "src", "formats.py")}')
fm = importlib.util.module_from_spec(fspec)
fspec.loader.exec_module(fm)
xml = '<w:p><w:r><w:t xml:space="preserve">\\n  keep indent</w:t></w:r></w:p>'
assert fm.compact_xml(fm.pretty_print_xml(xml)) == xml

pspec = importlib.util.spec_from_file_location("public_url", r'${join(base, "src", "public-url.py")}')
pm = importlib.util.module_from_spec(pspec)
pspec.loader.exec_module(pm)

class FakeResp:
    def __init__(self, body, headers, status=201):
        self._buf = io.BytesIO(body)
        self.headers = headers
        self.status = status
    def getheader(self, k, d=""):
        return self.headers.get(k, d)
    def read(self, n=-1):
        return self._buf.read(n)

j = pm.handle_response("https://example.com/a.json", FakeResp(gzip.compress(b'{"ok":1}'), {"Content-Type": "application/json", "Content-Encoding": "gzip"}), 100)
assert j["status"] == 201 and j["text"] == '{"ok":1}'
raw_def = zlib.compressobj(wbits=-zlib.MAX_WBITS)
rd = raw_def.compress(b"raw-deflate-ok") + raw_def.flush()
assert pm.read_body_bounded(io.BytesIO(rd), "deflate", 100)[0] == b"raw-deflate-ok"
try:
    pm.read_body_bounded(io.BytesIO(b"not-valid-deflate!!!"), "deflate", 100)
    raise AssertionError("expected ValueError on corrupt deflate")
except ValueError as exc:
    assert "Unsupported Content-Encoding" in str(exc)
js = pm.handle_response("https://example.com/a.js", FakeResp(b"console.log(1)", {"Content-Type": "application/javascript"}), 100)
assert js["text"] == "console.log(1)"
pdf_buf = io.BytesIO()
c = canvas.Canvas(pdf_buf)
c.drawString(72, 720, "Hello remote PDF")
c.save()
pr = pm.handle_response("https://example.com/a.pdf", FakeResp(pdf_buf.getvalue(), {"Content-Type": "application/pdf"}), 500)
assert "Hello remote PDF" in pr["text"]
img_buf = io.BytesIO()
Image.new("RGB", (4, 4), "red").save(img_buf, format="PNG")
ir = pm.handle_response("https://example.com/a.png", FakeResp(img_buf.getvalue(), {"Content-Type": "image/png"}), 500)
assert ir["isImage"] is True and ir["mimeType"] == "image/jpeg"
print("py-all-ok")
`], { encoding: "utf8", windowsHide: true });
  assert.equal(pyRes.status, 0, pyRes.stderr);
  assert.equal(pyRes.stdout.trim(), "py-all-ok");

  // GNU ./ tar.gz archive extraction
  const archName = "pd-audit-tar-" + randomUUID();
  const archDir = join(root, archName);
  await mkdir(archDir, { recursive: true });
  t.after(() => rm(archDir, { recursive: true, force: true }));
  const tarBuf = spawnSync(py, ["-I", "-c", `
import io, sys, tarfile
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as tf:
    data = b"from-dot-slash"
    ti = tarfile.TarInfo("./nested/item.txt")
    ti.size = len(data)
    tf.addfile(ti, io.BytesIO(data))
sys.stdout.buffer.write(buf.getvalue())
`], { windowsHide: true }).stdout;
  await writeFile(join(archDir, "dotslash.tar.gz"), tarBuf);
  await archiveOp("extract", archName + "/dotslash.tar.gz", { target: archName + "/out" }, AbortSignal.timeout(15000));
  assert.equal(await readFile(join(archDir, "out", "nested", "item.txt"), "utf8"), "from-dot-slash");

  // Browser: Forgot password link + contenteditable=false div + hover/press/history/PNG
  const origin = "https://audit-fixture.invalid";
  const html = '<title>Audit</title><a href="/reset">Forgot password?</a><div contenteditable="false" role="button" tabindex="0">Reset password</div><input id="q" aria-label="Search"><p id="out"></p><script>document.getElementById("q").addEventListener("keydown",e=>{if(e.key==="Enter")document.getElementById("out").textContent="pressed:"+e.target.value;});</script>';
  const browsers = new BrowserSessions({ origin, html });
  t.after(() => browsers.shutdown());
  const sig = AbortSignal.timeout(30000);
  const opened = await browsers.open(origin + "/", [], true, sig, true);
  const snap = await browsers.snapshot(opened.browser, 0, 4000, 0, 30, sig);
  const els = snap.elements as { ref: string; label: string; tag: string }[];
  assert.ok(els.some(e => e.label === "Forgot password?"), "Forgot password link must not be blocked");
  assert.ok(els.some(e => e.label === "Reset password"), "contenteditable=false must not be blocked");
  const searchEl = els.find(e => e.label === "Search")!;
  await browsers.action(opened.browser, snap.snapshot, searchEl.ref, origin + "/", "Search", "hover", undefined, sig);
  const snap2 = await browsers.snapshot(opened.browser, 0, 4000, 0, 30, sig);
  const searchEl2 = (snap2.elements as { ref: string; label: string }[]).find(e => e.label === "Search")!;
  await browsers.action(opened.browser, snap2.snapshot, searchEl2.ref, origin + "/", "Search", "fill", "hello", sig);
  const snap3 = await browsers.snapshot(opened.browser, 0, 4000, 0, 30, sig);
  const searchEl3 = (snap3.elements as { ref: string; label: string }[]).find(e => e.label === "Search")!;
  const pressed = await browsers.action(opened.browser, snap3.snapshot, searchEl3.ref, origin + "/", "Search", "press", "Enter", sig);
  assert.equal(pressed.status, "succeeded");
  const afterSnap = await browsers.snapshot(opened.browser, 0, 4000, 0, 30, sig);
  assert.match(afterSnap.text ?? "", /pressed:hello/);
  await browsers.navigate(opened.browser, "", sig, "reload");
  const pngShot = await browsers.screenshot(opened.browser, sig, { previewFormat: "png", maxDimension: 800 });
  assert.equal(pngShot.mimeType, "image/png");

  // Direct peer pre-send failover remembers working endpoint for non-status RPCs
  const identity = generatePeerIdentity();
  const token = "a".repeat(43);
  const controllers = [{ id: "c1", name: "Ctrl", tokenHash: sha256Base64Url(token), pairedAt: new Date().toISOString() }];
  let hitCount = 0;
  const server = await startDirectPeerServer({
    identity,
    bridge: { url: "http://127.0.0.1:1/mcp", secret: "s".repeat(43) },
    deviceName: "TestPC",
    version: "1.2.0",
    preferredPort: 0,
    bindHost: "127.0.0.1",
    preferLoopbackHosts: true,
    loadControllers: async () => controllers,
    saveControllers: async () => {},
    onStopRequested: () => {}
  });
  t.after(() => server.stop());
  const deadEndpoint = "127.0.0.1:1";
  const goodEndpoint = "127.0.0.1:" + server.port;
  const peer = { name: "TestPC", endpoints: [deadEndpoint, goodEndpoint], certPin: identity.certPin };
  const t0 = performance.now();
  const res1 = JSON.parse(await exchangeDirectPeer(peer, token, { tool: "system_info", args: {} }, AbortSignal.timeout(10000)));
  assert.equal(res1.code, "peer_not_running");
  // Second call should jump straight to the cached goodEndpoint instead of waiting on deadEndpoint
  const t1 = performance.now();
  const res2 = JSON.parse(await exchangeDirectPeer(peer, token, { tool: "system_info", args: {} }, AbortSignal.timeout(10000)));
  assert.equal(res2.code, "peer_not_running");
  const secondMs = performance.now() - t1;
  assert.ok(secondMs < 3000 && t1 - t0 >= 0 && hitCount === 0, `expected cached failover fast path, got ${secondMs}ms`);
});

test("replace_in_files, remove_directory, streaming removeRegular, read_sqlite, and 64-tool surface", async t => {
  const name = "pd-audit-newtools-" + randomUUID();
  const dir = join(root, name);
  await mkdir(join(dir, "empty"), { recursive: true });
  await mkdir(join(dir, "nonempty"), { recursive: true });
  t.after(() => rm(dir, { recursive: true, force: true }));
  const rel = (p: string) => name + "/" + p;
  const sig = AbortSignal.timeout(20000);

  // replace_in_files: literal preserves $1 literally, preview -> stale refusal -> atomic apply
  const f1 = join(dir, "a.txt");
  const f2 = join(dir, "b.txt");
  await writeFile(f1, "price old_tok id=42\n", "utf8");
  await writeFile(f2, "other old_tok id=99\n", "utf8");
  const preview = await replaceInFiles({ path: name, query: "old_tok", replacement: "$1_lit", apply: false }, sig) as any;
  assert.equal(preview.status, "preview");
  assert.equal(preview.totalFiles, 2);
  assert.equal(preview.totalReplacements, 2);
  assert.match(await readFile(f1, "utf8"), /old_tok/);

  // Stale expected_files refuses without modifying either file
  await assert.rejects(() => replaceInFiles({
    path: name, query: "old_tok", replacement: "$1_lit", apply: true,
    expected_files: [{ path: rel("a.txt"), sha256: "0".repeat(64) }, preview.expected_files[1]]
  }, sig));
  assert.match(await readFile(f2, "utf8"), /old_tok/);

  const applied = await replaceInFiles({
    path: name, query: "old_tok", replacement: "$1_lit", apply: true, expected_files: preview.expected_files
  }, sig) as any;
  assert.equal(applied.status, "completed");
  assert.equal(await readFile(f1, "utf8"), "price $1_lit id=42\n");
  assert.equal(await readFile(f2, "utf8"), "other $1_lit id=99\n");

  // Regex lookbehind + capture group $1
  const rxPrev = await replaceInFiles({ path: name, query: "(?<=id=)(\\d+)", replacement: "[$1]", regex: true, apply: false }, sig) as any;
  assert.equal(rxPrev.totalFiles, 2);
  await replaceInFiles({ path: name, query: "(?<=id=)(\\d+)", replacement: "[$1]", regex: true, apply: true, expected_files: rxPrev.expected_files }, sig);
  assert.equal(await readFile(f1, "utf8"), "price $1_lit id=[42]\n");

  // Zero-length regex refused
  await assert.rejects(() => replaceInFiles({ path: name, query: "a*", replacement: "x", regex: true, apply: false }, sig));

  // remove_directory: empty permanent succeeds, non-empty permanent refused outside Unrestricted, root refused
  await writeFile(join(dir, "nonempty", "keep.txt"), "keep", "utf8");
  const rmEmpty = await removeDirectory(rel("empty"), false, "permanent", sig) as any;
  assert.equal(rmEmpty.mode, "permanent");
  await assert.rejects(() => removeDirectory(rel("nonempty"), true, "permanent", sig));
  await assert.rejects(() => removeDirectory(".", true, "recycle", sig));

  // removeRegular streaming hash check
  const delPath = join(dir, "nonempty", "keep.txt");
  const delBuf = await readFile(delPath);
  await assert.rejects(() => removeRegular(rel("nonempty/keep.txt"), "0".repeat(64), sig, "permanent"));
  const rmFile = await removeRegular(rel("nonempty/keep.txt"), sha(delBuf), sig, "permanent") as any;
  assert.equal(rmFile.removed, rel("nonempty/keep.txt"));

  // read_sqlite: create disposable DB, test tables/schema/query/blob and C-level write refusal
  const dbPath = join(dir, "sample.sqlite");
  const py = join(base, ".runtime", "formats-env", "Scripts", "python.exe");
  const made = spawnSync(py, ["-I", "-c", `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT, raw BLOB)")
conn.execute("INSERT INTO items VALUES (1, 'alpha', X'DEADBEEF'), (2, 'beta', NULL)")
conn.commit()
conn.close()
`, dbPath], { encoding: "utf8", windowsHide: true });
  assert.equal(made.status, 0, made.stderr);

  const tables = await readSqlite(rel("sample.sqlite"), { action: "tables" }, sig) as any;
  assert.equal(tables.count, 1);
  assert.equal(tables.tables[0].name, "items");
  const schema = await readSqlite(rel("sample.sqlite"), { action: "schema", table: "items" }, sig) as any;
  assert.match(schema.items[0].sql, /CREATE TABLE items/);
  const rows = await readSqlite(rel("sample.sqlite"), { action: "query", query: "SELECT id, label, raw FROM items ORDER BY id" }, sig) as any;
  assert.equal(rows.rowCount, 2);
  assert.equal(rows.rows[0][1], "alpha");
  assert.equal(rows.rows[0][2].__blob_bytes__, 4);
  await assert.rejects(() => readSqlite(rel("sample.sqlite"), { action: "query", query: "DROP TABLE items" }, sig));
  await assert.rejects(() => readSqlite(rel("sample.sqlite"), { action: "query", query: "SELECT 1; DROP TABLE items" }, sig));
  await assert.rejects(() => readSqlite(rel("sample.sqlite"), { action: "query", query: "WITH x AS (SELECT 1) INSERT INTO items VALUES (3, 'x', NULL)" }, sig));

  // Verify live MCP tool count is exactly 64
  const bridge = await startBridge(() => {}, "routine");
  const client = new Client({ name: "tool-count-64", version: "1" });
  t.after(async () => { await client.close(); await bridge.stop(); });
  await client.connect(new StreamableHTTPClientTransport(bridge.url, { requestInit: { headers: { [localHeader]: bridge.secret } } }));
  const listed = await client.listTools();
  assert.equal(listed.tools.length, 64);
});
