import json
import re
import sqlite3
from pathlib import Path
from contextlib import contextmanager

# Query history lives in a SQLite file under backend/data/ — gitignored, and
# mounted as a volume in docker-compose so it survives container recreation.
_DB_PATH = Path(__file__).parent.parent.parent / "data" / "history.db"


@contextmanager
def _connect():
    conn = sqlite3.connect(_DB_PATH)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    _DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator TEXT NOT NULL,
                type TEXT NOT NULL,
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                score INTEGER,
                results_json TEXT NOT NULL,
                contributions_json TEXT NOT NULL
            )
        """)
        # Two-score verdict migration: entries saved before it keep NULLs here and
        # their `score` column is read as the Risk Score.
        existing = {row[1] for row in conn.execute("PRAGMA table_info(history)")}
        if "knowledge_score" not in existing:
            conn.execute("ALTER TABLE history ADD COLUMN knowledge_score INTEGER")
        if "quadrant" not in existing:
            conn.execute("ALTER TABLE history ADD COLUMN quadrant TEXT")
        # Who ran the lookup — NULL for entries saved before authentication existed.
        if "username" not in existing:
            conn.execute("ALTER TABLE history ADD COLUMN username TEXT")
        # Where the lookup came from: 'ui' (results page) or 'api' (POST /lookup).
        # NULL for entries saved before this column existed — those all came from the UI.
        if "via" not in existing:
            conn.execute("ALTER TABLE history ADD COLUMN via TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS history_indicator ON history (indicator COLLATE NOCASE)")
        # Events uploaded to MISP (services/misp_push.py). status: sending → created |
        # failed (MISP refused it) | unknown (no answer: it may have been created).
        conn.execute("""
            CREATE TABLE IF NOT EXISTS misp_exports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                username TEXT,
                instance_id TEXT NOT NULL,
                instance_name TEXT NOT NULL,
                event_uuid TEXT NOT NULL,
                info TEXT NOT NULL,
                status TEXT NOT NULL,
                event_id TEXT,
                event_url TEXT,
                published INTEGER NOT NULL DEFAULT 0,
                UNIQUE (event_uuid, instance_id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS misp_export_attributes (
                export_id INTEGER NOT NULL REFERENCES misp_exports(id),
                history_id INTEGER,
                value TEXT NOT NULL COLLATE NOCASE,
                type TEXT NOT NULL,
                to_ids INTEGER NOT NULL
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS misp_export_value ON misp_export_attributes (value)")
        # Check tab (core/checks.py): one run per artifact checked, one result per tool asked.
        # Group and tool names are kept as they were then; outcome: what the tool found
        # ("seen,block", "none", "error"…), for the list.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS check_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                username TEXT,
                indicator TEXT NOT NULL,
                type TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS check_results (
                run_id INTEGER NOT NULL REFERENCES check_runs(id),
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                group_id TEXT NOT NULL,
                group_name TEXT NOT NULL,
                tool_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                tool_type TEXT NOT NULL,
                outcome TEXT NOT NULL,
                result_json TEXT NOT NULL,
                UNIQUE (run_id, tool_id)
            )
        """)


def save_query(
    indicator: str, type: str, score: int | None, knowledge_score: int | None,
    quadrant: str | None, results: dict, contributions: dict | list, username: str | None,
    via: str = "ui",
) -> int:
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO history (indicator, type, score, knowledge_score, quadrant, results_json, contributions_json, username, via) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (indicator, type, score, knowledge_score, quadrant, json.dumps(results), json.dumps(contributions), username, via),
        )
        return cur.lastrowid


def list_history(limit: int = 200, indicator: str | None = None, ids: list[int] | None = None,
                 q: str | None = None) -> list[dict]:
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        if ids is not None:
            rows = conn.execute(
                "SELECT id, indicator, type, timestamp, score, knowledge_score, quadrant, username, via FROM history "
                f"WHERE id IN ({','.join('?' * len(ids))}) ORDER BY id DESC",
                ids,
            ).fetchall()
        elif q:
            like = "%" + re.sub(r"([\\%_])", r"\\\1", q) + "%"   # the text as typed, no wildcards
            rows = conn.execute(
                "SELECT id, indicator, type, timestamp, score, knowledge_score, quadrant, username, via FROM history "
                "WHERE indicator LIKE ? ESCAPE '\\' ORDER BY id DESC LIMIT ?",
                (like, limit),
            ).fetchall()
        elif indicator:
            rows = conn.execute(
                "SELECT id, indicator, type, timestamp, score, knowledge_score, quadrant, username, via FROM history "
                "WHERE indicator = ? COLLATE NOCASE ORDER BY id DESC LIMIT ?",
                (indicator, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, indicator, type, timestamp, score, knowledge_score, quadrant, username, via FROM history ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]


def get_entry(entry_id: int) -> dict | None:
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM history WHERE id = ?", (entry_id,)).fetchone()
        if not row:
            return None
        entry = dict(row)
        entry["results"] = json.loads(entry.pop("results_json"))
        contributions = json.loads(entry.pop("contributions_json"))
        # Pre-migration entries stored a flat list of risk contributions.
        if isinstance(contributions, list):
            contributions = {"risk": contributions, "knowledge": []}
        entry["contributions"] = contributions
        return entry


def recent_lookups(indicator: str, type: str, hours: int, limit: int = 5) -> list[dict]:
    """The latest lookups of that indicator within the window, newest first, with their
    results. Case is ignored, except in URLs, whose path can depend on it."""
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, indicator, type, timestamp, score, knowledge_score, quadrant, username, via, results_json, "
            "CAST(strftime('%s', 'now') - strftime('%s', timestamp) AS INTEGER) AS age_seconds FROM history "
            "WHERE indicator = ? COLLATE NOCASE AND type = ? AND (type != 'url' OR indicator = ?) "
            "AND timestamp >= datetime('now', ?) ORDER BY id DESC LIMIT ?",
            (indicator, type, indicator, f"-{hours} hours", limit),
        ).fetchall()
    out = []
    for row in rows:
        entry = dict(row)
        entry["results"] = json.loads(entry.pop("results_json"))
        out.append(entry)
    return out


def get_frequency(indicator: str) -> dict:
    """How many times this exact indicator has been queried in the last 24h/72h/30d —
    timestamps are stored via SQLite's datetime('now'), i.e. UTC, so the comparison
    windows below use the same clock."""
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT
                SUM(CASE WHEN timestamp >= datetime('now', '-1 day')  THEN 1 ELSE 0 END),
                SUM(CASE WHEN timestamp >= datetime('now', '-3 day')  THEN 1 ELSE 0 END),
                SUM(CASE WHEN timestamp >= datetime('now', '-30 day') THEN 1 ELSE 0 END)
            FROM history
            WHERE indicator = ? COLLATE NOCASE
            """,
            (indicator,),
        ).fetchone()
        return {
            "last_24h": row[0] or 0,
            "last_72h": row[1] or 0,
            "last_30d": row[2] or 0,
        }


# ── Events uploaded to MISP ───────────────────────────────────────────────────

def begin_misp_export(instance_id: str, instance_name: str, event_uuid: str, info: str,
                      username: str | None, attributes: list[tuple]) -> tuple[int, str]:
    """Registers an upload before it is sent. Returns (id, previous status, "new" the
    first time); raises IntegrityError while another request is sending the same event.
    `attributes`: (history_id, value, type, to_ids)."""
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT id, status, timestamp < datetime('now', '-2 minutes') FROM misp_exports "
            "WHERE event_uuid = ? AND instance_id = ?", (event_uuid, instance_id)).fetchone()
        if row is None:
            export_id, state = conn.execute(
                "INSERT INTO misp_exports (username, instance_id, instance_name, event_uuid, info, status) "
                "VALUES (?, ?, ?, ?, ?, 'sending')",
                (username, instance_id, instance_name, event_uuid, info)).lastrowid, "new"
        else:
            export_id, state, stale = row
            if state == "created":
                return export_id, state
            if state == "sending":
                if not stale:
                    raise sqlite3.IntegrityError("already being sent")
                state = "unknown"   # the backend stopped half-way
            conn.execute(
                "UPDATE misp_exports SET status = 'sending', timestamp = datetime('now'), username = ?, info = ? "
                "WHERE id = ?", (username, info, export_id))
            conn.execute("DELETE FROM misp_export_attributes WHERE export_id = ?", (export_id,))
        conn.executemany(
            "INSERT INTO misp_export_attributes (export_id, history_id, value, type, to_ids) VALUES (?, ?, ?, ?, ?)",
            [(export_id, *a) for a in attributes])
        return export_id, state


def finish_misp_export(export_id: int, status: str, event_id: str | None = None, event_url: str | None = None,
                       rejected: list[tuple[str, str]] | None = None) -> None:
    """`rejected`: (type, value) of the attributes MISP didn't keep."""
    with _connect() as conn:
        conn.execute("UPDATE misp_exports SET status = ?, event_id = ?, event_url = ? WHERE id = ?",
                     (status, event_id, event_url, export_id))
        conn.executemany("DELETE FROM misp_export_attributes WHERE export_id = ? AND type = ? AND value = ?",
                         [(export_id, t, v) for t, v in rejected or []])


def set_misp_export_published(export_id: int) -> None:
    with _connect() as conn:
        conn.execute("UPDATE misp_exports SET published = 1 WHERE id = ?", (export_id,))


_EXPORT_COLUMNS = ("id, timestamp, username, instance_id, instance_name, event_uuid, info, status, event_id, "
                   "event_url, published, "
                   "(SELECT COUNT(*) FROM misp_export_attributes a WHERE a.export_id = e.id) AS attributes")


def _export(row: sqlite3.Row) -> dict:
    return {**dict(row), "published": bool(row["published"])}


def get_misp_export(export_id: int) -> dict | None:
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(f"SELECT {_EXPORT_COLUMNS} FROM misp_exports e WHERE id = ?", (export_id,)).fetchone()
        return _export(row) if row else None


def list_misp_exports(value: str | None = None, limit: int = 20) -> list[dict]:
    """Events created on MISP, newest first; with `value`, only those holding it."""
    where, args = "", []
    if value is not None:
        where = "AND e.id IN (SELECT export_id FROM misp_export_attributes WHERE value IN (?, ?)) "
        # ASNs are uploaded as bare numbers.
        args = [value, value[2:] if value[:2].upper() == "AS" and value[2:].isdigit() else value]
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            f"SELECT {_EXPORT_COLUMNS} FROM misp_exports e WHERE e.status = 'created' {where}"
            "ORDER BY e.id DESC LIMIT ?", (*args, limit)).fetchall()
        return [_export(r) for r in rows]


def misp_exports_holding(instance_id: str, values: list[str]) -> list[dict]:
    """Uploads created on one destination that hold any of the values, newest first: one
    row per upload and value, {value, id, event_id, info, url, timestamp, username}."""
    if not values:
        return []
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute(
            "SELECT DISTINCT a.value, e.id, e.event_id, e.info, e.event_url AS url, e.timestamp, e.username "
            "FROM misp_exports e JOIN misp_export_attributes a ON a.export_id = e.id "
            f"WHERE e.status = 'created' AND e.instance_id = ? AND a.value IN ({','.join('?' * len(values))}) "
            "ORDER BY e.id DESC", (instance_id, *values))]


def own_misp_values(event_uuids: list[str]) -> set[tuple[str, str]]:
    """(event UUID, casefolded value) uploaded by this app among those events. Refused
    uploads don't count: that event, if it exists, is someone else's."""
    if not event_uuids:
        return set()
    with _connect() as conn:
        return {(u, v.casefold()) for u, v in conn.execute(
            "SELECT e.event_uuid, a.value FROM misp_exports e JOIN misp_export_attributes a ON a.export_id = e.id "
            f"WHERE e.status != 'failed' AND e.event_uuid IN ({','.join('?' * len(event_uuids))})", event_uuids)}


# ── Check tab ─────────────────────────────────────────────────────────────────

def start_check_run(username: str, indicator: str, type: str) -> dict:
    with _connect() as conn:
        run_id = conn.execute("INSERT INTO check_runs (username, indicator, type) VALUES (?, ?, ?)",
                              (username, indicator, type)).lastrowid
    return get_check_run(run_id)


def save_check_result(run_id: int, group: dict, tool: dict, outcome: str, result: dict) -> None:
    """Once per tool and run: a retry replaces the earlier answer."""
    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO check_results (run_id, group_id, group_name, tool_id, tool_name, tool_type, "
            "outcome, result_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (run_id, group["id"], group.get("name") or group["id"], tool["id"], tool.get("name") or tool["id"],
             tool.get("type") or "", outcome, json.dumps(result)))


def get_check_run(run_id: int, with_results: bool = True) -> dict | None:
    """The run, with its results ({group_id, group_name, tool_id, tool_name, tool_type, outcome,
    timestamp, result}) when asked; age_seconds for the window in which it can be completed."""
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT id, timestamp, username, indicator, type, "
            "CAST(strftime('%s', 'now') - strftime('%s', timestamp) AS INTEGER) AS age_seconds "
            "FROM check_runs WHERE id = ?", (run_id,)).fetchone()
        if not row:
            return None
        run = dict(row)
        if with_results:
            run["results"] = [{**{k: r[k] for k in r.keys() if k != "result_json"}, "result": json.loads(r["result_json"])}
                              for r in conn.execute(
                                  "SELECT group_id, group_name, tool_id, tool_name, tool_type, outcome, timestamp, result_json "
                                  "FROM check_results WHERE run_id = ? ORDER BY rowid", (run_id,))]
        return run


def list_check_runs(limit: int = 50, group_ids: set[str] | None = None, indicator: str | None = None) -> list[dict]:
    """Latest runs, newest first, each with the outcome per tool ({group_id, group_name, tool_id,
    tool_name, tool_type, outcome}). With `group_ids`, only the results of those groups, and
    only the runs that have one."""
    where, args = "", []
    if indicator:
        where, args = "WHERE r.indicator = ? COLLATE NOCASE ", [indicator]
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        runs = [dict(r) for r in conn.execute(
            f"SELECT r.id, r.timestamp, r.username, r.indicator, r.type FROM check_runs r {where}"
            "ORDER BY r.id DESC LIMIT ?", (*args, limit * 4 if group_ids is not None else limit))]
        if not runs:
            return []
        results: dict[int, list[dict]] = {}
        for r in conn.execute(
                "SELECT run_id, group_id, group_name, tool_id, tool_name, tool_type, outcome FROM check_results "
                f"WHERE run_id IN ({','.join('?' * len(runs))}) ORDER BY rowid", [r["id"] for r in runs]):
            if group_ids is None or r["group_id"] in group_ids:
                results.setdefault(r["run_id"], []).append({k: r[k] for k in r.keys() if k != "run_id"})
    out = [{**run, "results": results.get(run["id"], [])} for run in runs]
    if group_ids is not None:
        out = [r for r in out if r["results"]]
    return out[:limit]
