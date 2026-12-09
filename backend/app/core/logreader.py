"""Read the four logs back for the Admin page (GET /logs, GET /logs/{name}).

Files are read from the end, newest entry first, and stop as soon as `limit`
entries match the filters, so a large access.log costs only what is shown. Each
entry is returned parsed (fields per log) and raw (the exact text, for export).
Only the files of app/core/logs.py are reachable: the log name is one of LOGS and
the file must be that log's current file or one of its dated rotations.
"""
import os
import re
from datetime import datetime
from pathlib import Path

from app.core import logs
from app.core.auth import api_error

LOGS = ("app", "auth", "config", "access")
LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
MAX_LIMIT = 5000
_CHUNK = 64 * 1024

# "2026-12-09 13:03:34,836 LEVEL rest"
_HEAD_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d{3} ([A-Z]+) (.*)$", re.S)
_APP_RE = re.compile(r"^\[([^\]]*)\] (.*)$", re.S)
_AUDIT_RE = re.compile(r"^ip=(\S*) (\S+) ?(.*)$", re.S)
_FIELD_RE = re.compile(r'(\S+?)=("(?:[^"\\]|\\.)*"|\S*)')
_ACCESS_RE = re.compile(
    r'^(\S+) \S+ (\S+|"(?:[^"\\]|\\.)*") \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-) '
    r'"((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"(?: (\d+))?$'
)


def _file_re(name: str) -> re.Pattern:
    return re.compile(rf"^{name}\.log(?:\.(\d{{4}}-\d{{2}}-\d{{2}}))?$")


def list_logs() -> list[dict]:
    """Every log with its files, current first then rotations newest first."""
    directory = logs.log_dir()
    entries = sorted(os.listdir(directory)) if directory.is_dir() else []
    out = []
    for name in LOGS:
        pattern = _file_re(name)
        files = []
        for filename in entries:
            m = pattern.match(filename)
            if m:
                stat = (directory / filename).stat()
                files.append({"file": filename, "date": m.group(1), "size": stat.st_size,
                              "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds")})
        files.sort(key=lambda f: f["date"] or "9999", reverse=True)
        out.append({"name": name, "files": files})
    return out


def _resolve(name: str, file: str | None) -> Path | None:
    if name not in LOGS:
        raise api_error(404, "LogNotFound", "Unknown log.")
    filename = file or f"{name}.log"
    if not _file_re(name).match(filename):
        raise api_error(404, "LogNotFound", "Unknown log file.")
    path = logs.log_dir() / filename
    return path if path.is_file() else None


def _reverse_lines(path: Path):
    """Lines of a file, last first, reading it backwards in chunks."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        pos, rest = f.tell(), b""
        while pos > 0:
            step = min(_CHUNK, pos)
            pos -= step
            f.seek(pos)
            block = f.read(step) + rest
            lines = block.split(b"\n")
            rest = lines.pop(0)
            for line in reversed(lines):
                if line:
                    yield line.decode("utf-8", "replace")
        if rest:
            yield rest.decode("utf-8", "replace")


def _records(path: Path, multiline: bool):
    """Raw entries, newest first. app.log entries may span several lines (tracebacks):
    lines that don't start with a timestamp belong to the entry above them."""
    pending: list[str] = []
    for line in _reverse_lines(path):
        if multiline and not _HEAD_RE.match(line):
            pending.append(line)
            continue
        yield "\n".join([line] + pending[::-1])
        pending = []
    if pending:
        yield "\n".join(pending[::-1])


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return re.sub(r"\\(.)", r"\1", value[1:-1])
    return value


def _parse(name: str, raw: str) -> dict:
    if name == "access":
        m = _ACCESS_RE.match(raw)
        if not m:
            return {"raw": raw}
        host, user, ts, request, status, size, referer, agent, duration = m.groups()
        method, _, rest = _unquote(f'"{request}"').partition(" ")
        target, _, protocol = rest.rpartition(" ")
        try:
            ts = datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z").strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
        return {
            "raw": raw, "ts": ts, "host": host, "user": _unquote(user), "method": method,
            "path": target or rest, "protocol": protocol, "status": int(status),
            "bytes": None if size == "-" else int(size), "referer": _unquote(f'"{referer}"'),
            "agent": _unquote(f'"{agent}"'), "duration_us": int(duration) if duration else None,
        }

    m = _HEAD_RE.match(raw)
    if not m:
        return {"raw": raw, "message": raw}
    ts, level, rest = m.groups()
    entry = {"raw": raw, "ts": ts, "level": level}
    if name == "app":
        am = _APP_RE.match(rest)
        entry.update({"logger": am.group(1), "message": am.group(2)} if am else {"message": rest})
        return entry
    am = _AUDIT_RE.match(rest)
    if not am:
        entry["message"] = rest
        return entry
    ip, event, fields = am.groups()
    entry.update({"ip": ip, "event": event,
                  "fields": {k: _unquote(v) for k, v in _FIELD_RE.findall(fields)}})
    return entry


def _status_class(status: str):
    if status in ("2xx", "3xx", "4xx", "5xx"):
        return int(status[0])
    if status == "error":   # 4xx + 5xx
        return "error"
    raise api_error(422, "InvalidLogFilter", "status must be 2xx, 3xx, 4xx, 5xx or error.")


def read_log(name: str, file: str | None = None, q: str = "", level: str = "",
             status: str = "", event: str = "", limit: int = 500) -> dict:
    """Newest-first entries matching every filter given:
      q      — case-insensitive text anywhere in the raw entry;
      level  — minimum level (app / auth / config), e.g. WARNING = WARNING and above;
      status — access only: 2xx, 3xx, 4xx, 5xx or error (4xx + 5xx);
      event  — auth / config: event name or prefix (`login.` matches every login.*).
    `truncated` = there were more matches past `limit`."""
    path = _resolve(name, file)
    limit = max(1, min(MAX_LIMIT, limit))
    min_level = None
    if level:
        if level.upper() not in LEVELS:
            raise api_error(422, "InvalidLogFilter", "Unknown level.")
        min_level = LEVELS.index(level.upper())
    status_class = _status_class(status) if status else None
    needle = q.strip().lower()
    event = event.strip()

    entries, truncated = [], False
    if path is not None:
        for raw in _records(path, multiline=name == "app"):
            if needle and needle not in raw.lower():
                continue
            entry = _parse(name, raw)
            if min_level is not None and (entry.get("level") not in LEVELS
                                          or LEVELS.index(entry["level"]) < min_level):
                continue
            if status_class is not None:
                code = entry.get("status")
                if code is None or (code < 400 if status_class == "error" else code // 100 != status_class):
                    continue
            if event and not (entry.get("event") == event
                              or (event.endswith(".") and str(entry.get("event", "")).startswith(event))):
                continue
            if len(entries) == limit:
                truncated = True
                break
            entries.append(entry)
    return {"name": name, "file": path.name if path else (file or f"{name}.log"),
            "entries": entries, "truncated": truncated}
