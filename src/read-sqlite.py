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
    limit = max(1, min(500, int(req.get("limit", 100))))
    if not path or not os.path.isfile(path):
        raise ValueError("Database file not found.")
    norm = os.path.abspath(path).replace("\\", "/")
    uri = "file:///" + quote(norm.lstrip("/"), safe="/:") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=3.0)
    try:
        conn.execute("PRAGMA query_only = ON;")
        deadline = time.monotonic() + QUERY_TIMEOUT_SEC
        conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 10000)
        conn.set_authorizer(authorize)
        cur = conn.cursor()
        if action == "tables":
            include_internal = bool(req.get("include_internal", False))
            sql = "SELECT name, type, sql FROM sqlite_master WHERE type IN ('table', 'view')"
            if not include_internal:
                sql += " AND name NOT LIKE 'sqlite_%'"
            sql += " ORDER BY type, name LIMIT 200"
            rows = cur.execute(sql).fetchall()
            items = [{"name": r[0], "type": r[1], "sql": (r[2] or "")[:2000]} for r in rows]
            return {"action": "tables", "count": len(items), "tables": items}
        if action == "schema":
            table = req.get("table")
            if table:
                rows = cur.execute(
                    "SELECT name, type, sql FROM sqlite_master WHERE name = ? AND type IN ('table', 'view', 'index', 'trigger')",
                    (str(table),),
                ).fetchall()
            else:
                rows = cur.execute(
                    "SELECT name, type, sql FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 200"
                ).fetchall()
            return {"action": "schema", "items": [{"name": r[0], "type": r[1], "sql": (r[2] or "")[:4000]} for r in rows]}
        if action == "query":
            query = str(req.get("query", "")).strip()
            if not query:
                raise ValueError("Supply a read-only SQL query.")
            if len(query) > 8000:
                raise ValueError("Query exceeds 8,000 characters.")
            if not (query.lower().startswith(("select", "with", "explain"))):
                raise ValueError("Only read-only SELECT, WITH, or EXPLAIN queries are permitted.")
            cur.execute(query)
            columns = [d[0] for d in (cur.description or [])]
            fetched = cur.fetchmany(limit + 1)
            truncated = len(fetched) > limit
            rows = []
            used = len(json.dumps(columns))
            for raw_row in fetched[:limit]:
                row = [format_cell(v) for v in raw_row]
                cost = len(json.dumps(row)) + 2
                if used + cost > MAX_RESULT_BYTES:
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
        print(json.dumps(run(payload), ensure_ascii=True))
    except sqlite3.OperationalError as err:
        msg = str(err).strip()
        if "authorized" in msg.lower():
            print(json.dumps({"error": "Refused non-read-only SQL operation."}))
        elif "interrupted" in msg.lower():
            print(json.dumps({"error": "SQLite query timed out after 3 seconds."}))
        else:
            print(json.dumps({"error": "SQLite error: " + msg[:240]}))
        sys.exit(1)
    except sqlite3.ProgrammingError as err:
        print(json.dumps({"error": "SQLite error: " + str(err).strip()[:240]}))
        sys.exit(1)
    except ValueError as err:
        print(json.dumps({"error": str(err).strip()[:240]}))
        sys.exit(1)
    except Exception:
        print(json.dumps({"error": "Could not read SQLite database. Verify the file is a valid unencrypted SQLite database."}))
        sys.exit(1)
