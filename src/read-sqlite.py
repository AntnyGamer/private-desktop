"""Read-only SQLite inspector using Python stdlib sqlite3 with C-level authorizer."""
import json, os, sqlite3, sys
from urllib.parse import quote

ALLOWED_ACTIONS = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
}
if hasattr(sqlite3, "SQLITE_RECURSIVE"):
    ALLOWED_ACTIONS.add(sqlite3.SQLITE_RECURSIVE)

MAX_STRING_CHARS = 4000
MAX_RESULT_BYTES = 85000
QUERY_TIMEOUT_SEC = 3.0

def authorize(action, arg1, arg2, db_name, trigger_name):
    return sqlite3.SQLITE_OK if action in ALLOWED_ACTIONS else sqlite3.SQLITE_DENY

def format_cell(val):
    if isinstance(val, float) and (val != val or val in (float("inf"), float("-inf"))):
        return str(val)
    if val is None or isinstance(val, (int, float, bool)):
        return val
    if isinstance(val, bytes):
        return {"__blob_bytes__": len(val), "hexPrefix": val[:16].hex()}
    text = str(val)
    if len(text) > MAX_STRING_CHARS:
        return text[:MAX_STRING_CHARS] + "…"
    return text

def run(req):
    import time
    path = req.get("path", "")
    action = req.get("action", "tables")
    limit = max(1, min(500, int(req.get("limit", 100 if action == "query" else 200))))
    offset = max(0, int(req.get("offset", 0)))
    if not path or not os.path.isfile(path):
        raise ValueError("Database file not found.")
    norm = os.path.abspath(path).replace("\\", "/")
    prefix = "file://" if norm.startswith("//") else "file:///"
    uri = prefix + quote(norm.lstrip("/"), safe="/:") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=3.0)
    try:
        conn.execute("PRAGMA query_only = ON;")
        deadline = time.monotonic() + QUERY_TIMEOUT_SEC
        conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 10000)
        conn.set_authorizer(authorize)
        cur = conn.cursor()
        if action in ("tables", "schema"):
            table = req.get("table") if action == "schema" else None
            sql = "SELECT name, type, sql FROM sqlite_master WHERE "
            params = []
            if table:
                sql += "name = ? AND type IN ('table', 'view', 'index', 'trigger')"
                params.append(str(table))
            else:
                sql += "type IN ('table', 'view')"
                if action == "schema" or not req.get("include_internal"):
                    sql += " AND name NOT LIKE 'sqlite_%'"
            sql += " ORDER BY type, name LIMIT ? OFFSET ?" if action == "tables" else " ORDER BY name, type LIMIT ? OFFSET ?"
            items, used, more = [], 0, False
            for name, kind, definition in cur.execute(sql, (*params, limit + 1, offset)):
                full = definition or ""
                item = {"name": name, "type": kind, "sql": full[:2000 if action == "tables" else 4000]}
                if len(full) > len(item["sql"]):
                    item["sqlTruncated"] = True
                cost = len(json.dumps(item)) + 2
                if len(items) >= limit or used + cost > MAX_RESULT_BYTES:
                    if not items:
                        raise ValueError("Schema entry exceeds response budget.")
                    more = True
                    break
                used += cost
                items.append(item)
            return {"action": action, "count": len(items), "offset": offset,
                    "next": offset + len(items) if more else None, "truncated": more,
                    ("tables" if action == "tables" else "items"): items}
        if action == "query":
            if offset:
                raise ValueError("Use ORDER BY, LIMIT and OFFSET within the query.")
            query = str(req.get("query", "")).strip()
            if not query:
                raise ValueError("Supply a read-only SQL query.")
            if len(query) > 8000:
                raise ValueError("Query exceeds 8,000 characters.")
            if not (query.lower().startswith(("select", "with", "explain"))):
                raise ValueError("Only read-only SELECT, WITH, or EXPLAIN queries are permitted.")
            cur.execute(query)
            columns = [d[0] for d in (cur.description or [])]
            truncated = False
            rows = []
            used = len(json.dumps(columns))
            for raw_row in cur:
                if len(rows) >= limit:
                    truncated = True
                    break
                row = [format_cell(v) for v in raw_row]
                cost = len(json.dumps(row)) + 2
                if used + cost > MAX_RESULT_BYTES:
                    if not rows:
                        raise ValueError("Query row exceeds response budget.")
                    truncated = True
                    break
                used += cost
                rows.append(row)
            return {"action": "query", "columns": columns, "rowCount": len(rows), "truncated": truncated, "rows": rows}
        raise ValueError("Unsupported SQLite action.")
    finally:
        conn.close()

if __name__ == "__main__":
    try:
        payload = json.load(sys.stdin)
        print(json.dumps(run(payload), ensure_ascii=True, allow_nan=False))
    except sqlite3.DatabaseError as err:
        msg = str(err).strip()
        if "authorized" in msg.lower():
            print(json.dumps({"error": "Refused non-read-only SQL operation."}))
        elif "interrupted" in msg.lower():
            print(json.dumps({"error": "SQLite query timed out after 3 seconds."}))
        else:
            print(json.dumps({"error": "SQLite error: " + msg[:240]}))
        sys.exit(1)
    except ValueError as err:
        print(json.dumps({"error": str(err).strip()[:240]}))
        sys.exit(1)
    except Exception:
        print(json.dumps({"error": "Could not read SQLite database. Verify the file is a valid unencrypted SQLite database."}))
        sys.exit(1)
