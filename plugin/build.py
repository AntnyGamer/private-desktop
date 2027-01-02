"""Build public artifacts from tracked sources only. No credentials or deployment."""
import html
import json
import re
import subprocess
import sys
from pathlib import Path
from string import Template
from zipfile import ZipFile, ZIP_DEFLATED

plugin = Path(__file__).resolve().parent
root = plugin.parent
draft = len(sys.argv) == 1
cfg = json.loads((plugin / "example.json" if draft else Path(sys.argv[1])).read_text(encoding="utf-8"))
origin, issuer = cfg["ORIGIN"], cfg["ISSUER"]
if not re.fullmatch(r"https://[a-z0-9.-]+", origin) or not re.fullmatch(r"https://[a-z0-9.-]+/", issuer):
    sys.exit("Use HTTPS origins with a trailing slash on ISSUER only.")
# A permanent workers.dev hostname needs neither a purchased zone nor a custom route.
host = origin[8:]
included_host = host.endswith(".workers.dev")
if included_host and not re.fullmatch(r"private-desktop\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.workers\.dev", host):
    sys.exit("Use the permanent https://private-desktop.<account>.workers.dev origin, not a preview URL.")
if not draft and (
    any(".invalid" in str(cfg.get(k, "")) for k in ("ORIGIN", "ISSUER", "email"))
    or any(str(cfg.get(k, "")).startswith("replace-") for k in ("CHAT_CLIENT", "WINDOWS_CLIENT"))
    or "Pending verification" in str(cfg.get("publisher", ""))
):
    sys.exit("Complete the deployment settings first.")
clients = [cfg[k] for k in ("CHAT_CLIENT", "WINDOWS_CLIENT")]
if clients[0] == clients[1] or not all(re.fullmatch(r"[a-zA-Z0-9_-]+", c) for c in clients):
    sys.exit("Provide distinct registered OAuth client IDs.")
if not all(cfg.get(k) for k in ("publisher", "email", "retention", "download")) or not cfg["download"].startswith("https://"):
    sys.exit("Supply all listing and support fields.")
out = root / ".runtime" / ("draft" if draft else "distribution")
site = out / "site"
site.mkdir(parents=True, exist_ok=True)
icon = root / "windows/assets/private-desktop.png"
manifest = json.loads((plugin / "listing.json").read_text(encoding="utf-8").replace("https://desktop.invalid", origin))
interface = manifest["interface"]
if len(interface["displayName"]) > 30 or "\n" in interface["displayName"]:
    sys.exit("displayName must be a single line of 30 characters or fewer.")
if len(interface["shortDescription"]) > 30 or "\n" in interface["shortDescription"]:
    sys.exit("shortDescription (Subtitle) must be a single line of 30 characters or fewer.")
if len(interface["longDescription"]) > 4000:
    sys.exit("longDescription must be 4,000 characters or fewer.")
prompts = interface.get("defaultPrompt", [])
if len(prompts) > 3 or len(set(prompts)) != len(prompts) or any(len(p) > 128 or "\n" in p or "@" in p for p in prompts):
    sys.exit("defaultPrompt must contain at most 3 unique single-line prompts (128 chars max, no @mentions).")
caps = interface.get("capabilities", [])
if len(caps) > 20 or any(len(c) > 120 or "\n" in c for c in caps):
    sys.exit("capabilities must contain at most 20 single-line entries (120 chars max).")
metadata = manifest["extensions"]["com.openai"]
manifest["author"]["name"] = manifest["interface"]["developerName"] = cfg["publisher"]
if len(cfg["publisher"]) > 80 or not re.fullmatch(r"[^@\s]+@[^@\s]+", cfg["email"]):
    sys.exit("Check publisher name and support email.")
if cfg.get("video") and not cfg["video"].startswith("https://"):
    sys.exit("Use an HTTPS demo URL.")
if cfg.get("video"):
    metadata["review"]["demo_recording_url"] = cfg["video"]
mcp = (plugin / "mcp.json").read_text(encoding="utf-8").replace("https://desktop.invalid", origin).replace(
    "https://login.invalid/", issuer).replace("replace-chat-client", cfg["CHAT_CLIENT"])
setup = (plugin / "skills/setup/SKILL.md").read_text(encoding="utf-8").replace("https://desktop.invalid", origin)
with ZipFile(out / "private-desktop-plugin.zip", "w", ZIP_DEFLATED) as package:
    package.writestr(".codex-plugin/plugin.json", json.dumps(manifest, indent=2))
    package.writestr(".mcp.json", mcp)
    package.writestr("skills/setup/SKILL.md", setup)
    package.write(icon, "assets/private-desktop.png")

settings = {k: cfg[k] for k in ("ORIGIN", "ISSUER", "CHAT_CLIENT", "WINDOWS_CLIENT")}
paths = subprocess.check_output(["git", "ls-files", "-z", "--", "src", "scripts", "windows", "test", "docs",
    "*.cmd", "Start-*.ps1", "package.json", "package-lock.json", "tsconfig.json", "README.md", ".gitattributes",
    ".gitignore"], cwd=root).decode().split("\0")
with ZipFile(out / "private-desktop-windows.zip", "w", ZIP_DEFLATED) as package:
    for name in paths:
        if name and name.split("/")[0] not in ("relay", "plugin") and name != "src/public-release.json":
            package.write(root / name, "Private Desktop/" + name)
    if not draft:
        package.writestr("Private Desktop/src/public-release.json", json.dumps(settings))

template = Template((plugin / "site.html").read_text(encoding="utf-8"))
for path, (title, *paragraphs) in json.loads((plugin / "pages.json").read_text(encoding="utf-8")).items():
    body = Template("\n".join(f"<p>{p}</p>" for p in paragraphs))
    values = {k: html.escape(cfg[k]) for k in ("publisher", "email", "retention", "download")}
    page = template.substitute(title=title, body=body.substitute(values), **values)
    (site / f"{path}.html").write_text(page, encoding="utf-8")
(site / "icon.png").write_bytes(icon.read_bytes())
(site / "robots.txt").write_text("User-agent: *\nDisallow: /mcp\nDisallow: /connect\nDisallow: /pair\nDisallow: /revoke\n", encoding="utf-8")
well_known = site / ".well-known" / "oauth-protected-resource"
well_known.mkdir(parents=True, exist_ok=True)
(well_known / "mcp").write_text(json.dumps({
    "resource": origin + "/mcp",
    "authorization_servers": [issuer],
    "scopes_supported": ["desktop:use"]
}, separators=(",", ":")), encoding="utf-8")
(site / "_headers").write_text(
    "/*\n"
    "  Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'\n"
    "  Referrer-Policy: no-referrer\n"
    "  X-Content-Type-Options: nosniff\n"
    "/.well-known/oauth-protected-resource/mcp\n"
    "  Content-Type: application/json; charset=utf-8\n"
    "  Cache-Control: public, max-age=3600\n",
    encoding="utf-8"
)
worker = {
    "name": "private-desktop", "main": "../../relay/worker.mjs", "compatibility_date": "2026-06-01",
    "compatibility_flags": ["nodejs_compat"], "workers_dev": included_host, "preview_urls": False,
    "assets": {"directory": "./site"}, "observability": {"enabled": False},
    "durable_objects": {"bindings": [{"name": "ACCOUNTS", "class_name": "Account"}]},
    "migrations": [{"tag": "v1", "new_sqlite_classes": ["Account"]}],
    "ratelimits": [
        {"name": "RATE_LIMIT_DEVICE", "namespace_id": "1001", "simple": {"limit": 20, "period": 60}},
        {"name": "RATE_LIMIT_ACCOUNT", "namespace_id": "1002", "simple": {"limit": 45, "period": 60}},
        {"name": "RATE_LIMIT_PAIR", "namespace_id": "1003", "simple": {"limit": 5, "period": 60}}
    ],
    "vars": settings, "routes": [] if included_host else [{"pattern": host, "custom_domain": True}]
}
(out / "wrangler.json").write_text(json.dumps(worker, indent=2))
print("DRAFT ONLY. Placeholder hosts, Windows linking disabled." if draft else "Built locally. No upload.", out)
