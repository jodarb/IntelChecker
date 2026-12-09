"""The backend's three logs, under backend/data/logs/ (same Docker volume as the
history), rotated at midnight and kept LOG_RETENTION_DAYS days:

  * app.log    — "log": general application log (startup, warnings, errors,
                 tracebacks). Every logger that isn't auth/access ends up here:
                 our own, uvicorn's and third-party libraries'. Also on stderr,
                 so `docker compose logs backend` keeps showing it.
  * auth.log   — "auth": security audit trail. Sign-ins (and why one failed),
                 sign-outs, password changes, rejected API tokens, permission
                 denials, user and API-token administration, credential reveals.
                 One `event key=value …` line per event; never a password or token.
  * config.log — "config": admin configuration changes, same format and IP as
                 auth.log: API keys set / removed, MISP / OpenCTI instances
                 created / edited / deleted, verdict weights saved (each changed
                 value, before->after) or reset. Never a key's value.
  * access.log — "access": one line per HTTP request in Apache's Combined Log
                 Format, the user in %u, plus the response time in µs (Apache %D).
                 Replaces uvicorn's own access log.

Settings (backend/.env): LOG_LEVEL (app.log, default INFO), LOG_DIR (default
backend/data/logs), LOG_RETENTION_DAYS (default 90), LOG_ACCESS_STDOUT (also print
access lines on stdout, default false).
"""
import contextvars
import logging
import os
import re
import sys
import time
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path

from app.core import config  # noqa: F401 — loads backend/.env before the settings below are read

APP_LOGGER = "intelchecker"
AUTH_LOGGER = "intelchecker.audit"
CONFIG_LOGGER = "intelchecker.config"
ACCESS_LOGGER = "intelchecker.access"

auth_log = logging.getLogger(AUTH_LOGGER)
config_log = logging.getLogger(CONFIG_LOGGER)
access_log = logging.getLogger(ACCESS_LOGGER)

# Client address of the request being served, set by AccessLogMiddleware so auth
# events carry it without every call site passing the Request around.
client_ip: contextvars.ContextVar[str] = contextvars.ContextVar("client_ip", default="-")

# ASGI scope key where session_user leaves the authenticated username for %u.
SCOPE_USER = "intelchecker.user"

_DEFAULT_DIR = Path(__file__).parent.parent.parent / "data" / "logs"
_APP_FORMAT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"
_AUTH_FORMAT = "%(asctime)s %(levelname)s ip=%(client_ip)s %(message)s"

_configured = False


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


class _ClientIpFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.client_ip = client_ip.get()
        return True


def _file_handler(directory: Path, name: str, fmt: str | None, retention: int) -> logging.Handler:
    handler = TimedRotatingFileHandler(directory / name, when="midnight", backupCount=retention,
                                       encoding="utf-8", delay=True)
    handler.setFormatter(logging.Formatter(fmt))
    return handler


def log_dir() -> Path:
    return Path(os.environ.get("LOG_DIR", "").strip() or _DEFAULT_DIR)


def route_uvicorn() -> None:
    """uvicorn's own loggers into app.log, and its access log off (ours replaces it).
    uvicorn configures them when it starts: before importing the app with
    `uvicorn app.main:app`, after it with `uvicorn.run(app)`, so this runs both from
    setup() and again at application startup (main.lifespan)."""
    uvicorn = logging.getLogger("uvicorn")
    uvicorn.handlers = []
    uvicorn.propagate = True
    access = logging.getLogger("uvicorn.access")
    access.handlers = []
    access.propagate = False
    access.disabled = True


def setup() -> None:
    """Configure the four logs. Called once when app.main is imported. Idempotent."""
    global _configured
    if _configured:
        return
    _configured = True

    directory = log_dir()
    directory.mkdir(parents=True, exist_ok=True)
    retention = _env_int("LOG_RETENTION_DAYS", 90)
    level = logging.getLevelName(os.environ.get("LOG_LEVEL", "INFO").strip().upper())
    if not isinstance(level, int):
        level = logging.INFO

    # ── log: root logger, so every library lands here too.
    console = logging.StreamHandler(sys.stderr)
    console.setFormatter(logging.Formatter(_APP_FORMAT))
    root = logging.getLogger()
    root.setLevel(level)
    for handler in (_file_handler(directory, "app.log", _APP_FORMAT, retention), console):
        root.addHandler(handler)
    route_uvicorn()
    # httpx logs every outgoing request (with the indicator in the URL) at INFO.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(max(level, logging.WARNING))
    # ── auth, config
    for logger, filename in ((auth_log, "auth.log"), (config_log, "config.log")):
        handler = _file_handler(directory, filename, _AUTH_FORMAT, retention)
        handler.addFilter(_ClientIpFilter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False

    # ── access
    access_log.addHandler(_file_handler(directory, "access.log", None, retention))
    if os.environ.get("LOG_ACCESS_STDOUT", "").strip().lower() in ("true", "1", "yes"):
        stdout = logging.StreamHandler(sys.stdout)
        stdout.setFormatter(logging.Formatter("%(message)s"))
        access_log.addHandler(stdout)
    access_log.setLevel(logging.INFO)
    access_log.propagate = False


# ── auth events ───────────────────────────────────────────────────────────────

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _escape(text: str) -> str:
    """Control characters as \\xNN, like Apache: user-supplied values (a username
    typed at the sign-in form, a User-Agent) can't forge or split log lines."""
    return _CONTROL.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


def _quoted(text: str) -> str:
    """Body of a quoted field: backslash and double quote escaped, then control chars."""
    return _escape(text.replace("\\", "\\\\").replace('"', '\\"'))


def _value(value) -> str:
    text = str(value)
    if text == "" or any(c in text for c in ' "=\\') or _CONTROL.search(text):
        return '"' + _quoted(text) + '"'
    return text


def _event(event: str, fields: dict) -> str:
    return " ".join([event] + [f"{k}={_value(v)}" for k, v in fields.items() if v is not None])


def audit(event: str, level: int = logging.INFO, **fields) -> None:
    """One auth.log line: `event key=value …` (fields that are None are left out)."""
    auth_log.log(level, _event(event, fields))


def config_change(event: str, level: int = logging.INFO, **fields) -> None:
    """One config.log line, same format as audit(). Never pass a secret's value."""
    config_log.log(level, _event(event, fields))


_MAX_DIFF = 60


def diff(before, after, prefix: str = "") -> dict[str, str]:
    """Changed leaves of two nested dicts as {"a.b.c": "old->new"} ("-" = absent),
    for config.log. Beyond _MAX_DIFF entries the rest is summarised as `more=N`."""
    out: dict[str, str] = {}

    def walk(b, a, path):
        if isinstance(b, dict) or isinstance(a, dict):
            b = b if isinstance(b, dict) else {}
            a = a if isinstance(a, dict) else {}
            for key in sorted(set(b) | set(a), key=str):
                walk(b.get(key), a.get(key), f"{path}.{key}" if path else str(key))
        elif b != a:
            out[path] = f"{'-' if b is None else b}->{'-' if a is None else a}"

    walk(before, after, prefix)
    if len(out) > _MAX_DIFF:
        kept = dict(list(out.items())[:_MAX_DIFF])
        kept["more"] = str(len(out) - _MAX_DIFF)
        return kept
    return out


# ── access log middleware ─────────────────────────────────────────────────────

class AccessLogMiddleware:
    """Pure ASGI (not BaseHTTPMiddleware) so it counts the bytes actually sent and
    works with streamed responses. Writes, per request:

      host - user [09/Dec/2026:10:00:00 +0100] "POST /analyze/virustotal HTTP/1.1" 200 1234 "referer" "user-agent" 152340

    host is X-Real-IP (set by the nginx proxy) when present, else the peer address.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        peer = scope.get("client")
        host = headers.get("x-real-ip", "").strip() or (peer[0] if peer else "-")
        ip_token = client_ip.set(host)
        start = time.perf_counter()
        started_at = time.time()
        status, sent = 500, 0

        async def send_wrapper(message):
            nonlocal status, sent
            if message["type"] == "http.response.start":
                status = message["status"]
            elif message["type"] == "http.response.body":
                sent += len(message.get("body", b""))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            client_ip.reset(ip_token)
            duration_us = int((time.perf_counter() - start) * 1_000_000)
            target = scope.get("raw_path", scope["path"].encode()).decode("latin-1")
            if scope.get("query_string"):
                target += "?" + scope["query_string"].decode("latin-1")
            request_line = f'{scope["method"]} {target} HTTP/{scope.get("http_version", "1.1")}'
            user = scope.get(SCOPE_USER) or "-"
            access_log.info(
                '%s - %s [%s] "%s" %d %s "%s" "%s" %d',
                _escape(host), _value(user), time.strftime("%d/%b/%Y:%H:%M:%S %z", time.localtime(started_at)),
                _quoted(request_line), status, sent or "-",
                _quoted(headers.get("referer", "-")), _quoted(headers.get("user-agent", "-")), duration_us,
            )
