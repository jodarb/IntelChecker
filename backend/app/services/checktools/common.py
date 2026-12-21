"""What every Check tool shares: the artifact as each one searches it, HTTP calls that turn
failures into coded errors, and the shape of a result.

A result is {"queried": value searched, "sections": [section, …]} or {"error": {code, message}}
when the whole tool failed (bad credentials, unreachable…). A section is one kind of
evidence:

  * "seen"    — the artifact appears in the tool's telemetry (devices, events, incidents).
  * "policy"  — it is in a block / allow list, an IOC or a rule of the tool.
  * "alerts"  — alerts or detections about it.
  * "asset"   — the domain is one of the sites the tool protects (Akamai, Imperva).

{"kind", "status": "found" | "none" | "error", "count": int | None, "items": [item…],
 "error": {code, message} | None, "note": code | None}. Items are
{"name", "action", "effect": "block" | "detect" | "allow" | "listed" | None, "count",
 "first", "last", "info"}: whatever the tool gives, the rest None.

A section whose call failed for a reason of its own (the key lacks that permission) is an
error section: the others still count. Bad credentials or no answer fail the whole tool.
"""
import asyncio
import ipaddress
import re
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

TIMEOUT = 20
MAX_ITEMS = 50

_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}$")
_HASH_KINDS = {32: "md5", 40: "sha1", 64: "sha256"}


class ToolError(Exception):
    """A coded failure. `fatal`: the whole tool failed, not only one section."""

    def __init__(self, code: str, message: str, fatal: bool = True):
        super().__init__(message)
        self.code, self.message, self.fatal = code, message, fatal

    def as_dict(self) -> dict:
        return {"code": self.code, "message": self.message}


def not_applicable(label: str, type_: str) -> dict:
    return {"error": {"code": "NotApplicable", "message": f"{label} can't check this kind of artifact ({type_})."}}


# ── The artifact ──────────────────────────────────────────────────────────────

def artifact(indicator: str, type_: str) -> dict:
    """{"type", "value", "kind", "host", "path"}: the value normalised for searching. A URL is
    also searched by its host (kind "ip" or "domain"). Raises ToolError when invalid."""
    value = indicator.strip()
    if type_ == "ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            raise ToolError("InvalidIndicator", f"{value} is not an IP address.")
        return {"type": "ip", "value": str(ip), "kind": f"ipv{ip.version}", "host": str(ip), "path": None}
    if type_ == "hash":
        value = value.lower()
        kind = _HASH_KINDS.get(len(value))
        if not kind or not re.fullmatch(r"[0-9a-f]+", value):
            raise ToolError("InvalidIndicator", "The hash must be an MD5, SHA-1 or SHA-256 in hexadecimal.")
        return {"type": "hash", "value": value, "kind": kind, "host": None, "path": None}
    if type_ == "domain":
        value = value.lower().rstrip(".")
        if not _HOST.match(value):
            raise ToolError("InvalidIndicator", f"{value} is not a domain name.")
        return {"type": "domain", "value": value, "kind": "domain", "host": value, "path": None}
    if type_ == "url":
        if len(value) > 2048 or re.search(r"[\s\x00-\x1f\x7f\"'\\]", value):
            raise ToolError("InvalidIndicator", "The URL is too long or has characters a URL can't have.")
        parts = urlsplit(value if "://" in value else f"http://{value}")
        host = (parts.hostname or "").rstrip(".")
        try:
            ip = ipaddress.ip_address(host)
            kind = f"ipv{ip.version}"
            host = str(ip)
        except ValueError:
            if not _HOST.match(host):
                raise ToolError("InvalidIndicator", f"{value} has no valid host.")
            kind = "domain"
        return {"type": "url", "value": value, "kind": kind, "host": host, "path": parts.path or "/"}
    raise ToolError("InvalidIndicator", f"Check can't search artifacts of type {type_}.")


def ip_in(ip: str, element: str) -> bool:
    """Whether the IP is the element: an address, a CIDR block or a range "a-b"."""
    element = element.strip()
    try:
        addr = ipaddress.ip_address(ip)
        if "-" in element:
            low, high = (ipaddress.ip_address(p.strip()) for p in element.split("-", 1))
            return low.version == addr.version and low <= addr <= high
        if "/" in element:
            return addr in ipaddress.ip_network(element, strict=False)
        return addr == ipaddress.ip_address(element)
    except ValueError:
        return False


# ── Results ───────────────────────────────────────────────────────────────────

def item(name, *, action=None, effect=None, count=None, first=None, last=None, info=None) -> dict:
    return {"name": str(name) if name is not None else "?", "action": action, "effect": effect, "count": count,
            "first": first, "last": last, "info": info}


def section(kind: str, items: list[dict], count: int | None = None, note: str | None = None) -> dict:
    return {"kind": kind, "status": "found" if items or count else "none",
            "count": count if count is not None else len(items), "items": items[:MAX_ITEMS],
            "error": None, "note": note}


async def run_section(kind: str, coro) -> dict:
    """The section, or an error section when it failed for a reason of its own."""
    try:
        return await coro
    except ToolError as e:
        if e.fatal:
            raise
        return {"kind": kind, "status": "error", "count": None, "items": [], "error": e.as_dict(), "note": None}


async def finish(queried: str, sections: list) -> dict:
    """Runs the sections together; one fatal error fails the tool."""
    done = await asyncio.gather(*sections)
    return {"queried": queried, "sections": list(done)}


async def probe(name: str, coro) -> dict:
    """One permission of a tool's test: {"name", "ok", "error"}."""
    try:
        await coro
        return {"name": name, "ok": True, "error": None}
    except ToolError as e:
        if e.fatal:
            raise
        return {"name": name, "ok": False, "error": e.as_dict()}


def iso(value) -> str | None:
    """A time as ISO 8601 UTC: epoch seconds / milliseconds or an ISO string."""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        seconds = value / 1000 if value > 1e11 else value
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(value)


# ── HTTP ──────────────────────────────────────────────────────────────────────

def client(timeout: float = TIMEOUT) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=timeout)


async def request(c: httpx.AsyncClient, label: str, method: str, url: str, *,
                  permission: str | None = None, ok_404: bool = False, wait: float = TIMEOUT + 5,
                  **kw) -> httpx.Response:
    """One call. Network failures, rate limits and server errors raise a fatal ToolError;
    401 too (the credentials); 403 an error of the section only, naming `permission`
    (what the key lacks). Other statuses are returned. `wait`: seconds before giving up
    (searches over telemetry take longer than a list)."""
    try:
        r = await asyncio.wait_for(c.request(method, url, **kw), wait)
    except (httpx.TimeoutException, asyncio.TimeoutError):
        raise ToolError("CheckTimeout", f"{label} did not answer in time.")
    except ssl.SSLError as e:
        raise ToolError("CheckUnreachable", f"TLS error connecting to {label}: {e.reason or e}.")
    except httpx.RequestError:
        raise ToolError("CheckUnreachable", f"Could not reach {label} ({httpx.URL(url).host}).")
    if r.status_code == 401:
        raise ToolError("CheckAuthFailed", f"{label} refused the credentials: check them in Check → Settings.")
    if r.status_code == 403:
        need = f" It needs: {permission}." if permission else ""
        raise ToolError("CheckForbidden", f"{label} refused this query: the credentials lack the permission.{need}",
                        fatal=False)
    if r.status_code == 429:
        raise ToolError("CheckRateLimited", f"{label} rate limit reached: try again in a few minutes.")
    if r.status_code >= 500:
        raise ToolError("CheckHttpError", f"{label} answered HTTP {r.status_code}: the service may be down.")
    if r.status_code == 404 and ok_404:
        return r
    if r.status_code >= 400:
        raise ToolError("CheckHttpError", f"{label} answered HTTP {r.status_code}: {detail(r)}", fatal=False)
    return r


def detail(r: httpx.Response) -> str:
    """The service's own explanation of an error, shortened."""
    try:
        body = r.json()
    except ValueError:
        return (r.text or "").strip()[:200] or "no details"
    for path in (("errors", 0, "message"), ("error", "message"), ("error_description",), ("message",),
                 ("detail",), ("title",), ("res_message",), ("error",)):
        node = body
        for p in path:
            if isinstance(p, int):
                node = node[p] if isinstance(node, list) and len(node) > p else None
            else:
                node = node.get(p) if isinstance(node, dict) else None
        if isinstance(node, str) and node:
            return node[:300]
    return str(body)[:200]


def json_body(r: httpx.Response, label: str) -> dict | list:
    try:
        return r.json()
    except ValueError:
        raise ToolError("CheckHttpError", f"{label} sent an answer that isn't JSON.")


class TokenCache:
    """OAuth access tokens per tool and credentials, until a minute before they expire."""

    def __init__(self):
        self._tokens: dict[tuple, tuple[str, float]] = {}

    def get(self, key: tuple) -> str | None:
        token = self._tokens.get(key)
        return token[0] if token and token[1] > asyncio.get_event_loop().time() else None

    def put(self, key: tuple, token: str, expires_in) -> None:
        try:
            ttl = max(0, int(expires_in) - 60)
        except (TypeError, ValueError):
            ttl = 600
        self._tokens[key] = (token, asyncio.get_event_loop().time() + ttl)

    def drop(self, key: tuple) -> None:
        self._tokens.pop(key, None)
