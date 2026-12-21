"""Triage (Hatching, now Recorded Future Sandbox) — existing sandbox analyses
(https://tria.ge/docs/). It never submits anything.

  * hash: the analyses of that file (`md5:` / `sha1:` / `sha256:` / `sha512:`), with
    the score (1-10), malware families, tags, top signatures and the configuration
    Triage extracted from the sample (C2s, botnet, version).
  * ip / domain / url: analyses whose *extracted malware configuration* names it as a
    C2 (`ip:` / `domain:` / `url:`): a strong signal, not just a contacted host.

Search answers only list samples; the overview report of the newest few is read for
scores and families. The API host depends on the account (public cloud, private
cloud, Recorded Future Sandbox): `TRIAGE_API_URL`, chosen in the key's row.
"""
import asyncio
import re
from urllib.parse import quote

import httpx

from app.core.connectors import secret

_KEY = "TRIAGE_API_KEY"
_HOST_KEY = "TRIAGE_API_URL"
DEFAULT_API = "https://tria.ge"
OVERVIEWS = 3          # overview reports read per lookup (newest reported samples)
SEARCH_LIMIT = 20
_HASH_PREFIX = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
_HEX = re.compile(r"^[0-9a-fA-F]+$")


def api_host() -> str:
    raw = secret(_HOST_KEY).strip().rstrip("/") or DEFAULT_API
    if "://" not in raw:
        raw = f"https://{raw}"
    raw = re.sub(r"/api(/v0)?$", "", raw)
    if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d+)?", raw):
        return ""
    return raw


def _query(indicator: str, type: str) -> str | None:
    value = indicator.strip()
    if type == "hash":
        prefix = _HASH_PREFIX.get(len(value))
        return f"{prefix}:{value.lower()}" if prefix and _HEX.match(value) else None
    if type in ("ip", "domain", "url") and value and not any(c.isspace() for c in value):
        return f"{type}:{value}"
    return None


def _err(code: str, message: str) -> dict:
    return {"error": {"code": code, "message": message}}


def _http_error(r: httpx.Response) -> dict | None:
    if r.status_code == 401:
        return _err("Unauthorized", "Invalid Triage API key (or it belongs to another Triage instance).")
    if r.status_code == 403:
        return _err("Forbidden", "The Triage API key is not allowed to search.")
    if r.status_code == 429:
        return _err("RateLimitExceeded", "Triage rate limit exceeded.")
    if not r.is_success:
        return _err("HttpError", f"Triage returned HTTP {r.status_code}.")
    return None


def _strs(v) -> list[str]:
    return [x for x in v if isinstance(x, str) and x] if isinstance(v, list) else []


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _overview(raw: dict) -> dict:
    """The useful part of an overview report."""
    families, tags, c2 = [], [], []
    signatures: dict[str, dict] = {}
    for target in raw.get("targets") or []:
        if not isinstance(target, dict):
            continue
        families += _strs(target.get("family"))
        tags += _strs(target.get("tags"))
        for s in target.get("signatures") or []:
            if not isinstance(s, dict):
                continue
            name = s.get("name") or s.get("label")
            if isinstance(name, str) and name and name not in signatures:
                signatures[name] = {"name": name, "score": _num(s.get("score")), "tags": _strs(s.get("tags"))}
    for task in (raw.get("tasks") or {}).values() if isinstance(raw.get("tasks"), dict) else []:
        if isinstance(task, dict):
            tags += _strs(task.get("tags"))
    configs = []
    for ex in raw.get("extracted") or []:
        cfg = ex.get("config") if isinstance(ex, dict) else None
        if not isinstance(cfg, dict):
            continue
        fam = cfg.get("family")
        if isinstance(fam, str) and fam:
            families.append(fam)
        servers = _strs(cfg.get("c2"))
        c2 += servers
        configs.append({"family": fam if isinstance(fam, str) else None, "version": cfg.get("version"),
                        "botnet": cfg.get("botnet"), "c2": servers[:20]})
    analysis = raw.get("analysis") if isinstance(raw.get("analysis"), dict) else {}
    sample = raw.get("sample") if isinstance(raw.get("sample"), dict) else {}
    return {
        "score": _num(analysis.get("score")) if _num(analysis.get("score")) is not None else _num(sample.get("score")),
        "families": list(dict.fromkeys(f.lower() for f in families)),
        "tags": list(dict.fromkeys(tags)),
        "signatures": list(signatures.values()),
        "configs": configs,
        "c2": list(dict.fromkeys(c2)),
        "sha256": sample.get("sha256"),
        "target": sample.get("target"),
    }


async def lookup(indicator: str, type: str) -> dict:
    key = secret(_KEY)
    if not key:
        return _err("MissingApiKey", "Triage API key is not configured.")
    host = api_host()
    if not host:
        return _err("BadConfig", f"The Triage API URL is not valid: {secret(_HOST_KEY)}")
    query = _query(indicator, type)
    if query is None:
        return _err("BadRequest", f"'{indicator.strip()}' can't be searched in Triage (hashes: MD5, SHA-1, SHA-256 or SHA-512).")

    headers = {"Authorization": f"Bearer {key}"}
    async with httpx.AsyncClient(base_url=f"{host}/api/v0", timeout=20, headers=headers) as client:
        try:
            r = await client.get("/search", params={"query": query, "limit": SEARCH_LIMIT})
        except httpx.TimeoutException:
            return _err("Timeout", "Triage request timed out after 20 s.")
        except httpx.RequestError:
            return _err("NetworkError", f"Could not reach Triage ({host}).")
        if err := _http_error(r):
            return err
        try:
            items = [x for x in (r.json().get("data") or []) if isinstance(x, dict)]
            more = bool(r.json().get("next"))
        except (ValueError, AttributeError):
            return _err("InvalidResponse", "Triage returned an unreadable search answer.")

        reported = [x for x in items if x.get("status") == "reported" and isinstance(x.get("id"), str)][:OVERVIEWS]

        async def overview(sample_id: str) -> dict | None:
            try:
                o = await client.get(f"/samples/{sample_id}/overview.json")
            except httpx.HTTPError:
                return None
            if not o.is_success:
                return None
            try:
                body = o.json()
            except ValueError:
                return None
            return _overview(body) if isinstance(body, dict) else None

        overviews = dict(zip((x["id"] for x in reported), await asyncio.gather(*(overview(x["id"]) for x in reported))))

    samples = []
    for x in items:
        ov = overviews.get(x.get("id")) or {}
        samples.append({
            "id": x.get("id"),
            "kind": x.get("kind"),
            "filename": x.get("filename"),
            "url": x.get("url"),
            "status": x.get("status"),
            "submitted": x.get("submitted"),
            "completed": x.get("completed"),
            "score": ov.get("score"),
            "families": ov.get("families", []),
            "tags": ov.get("tags", [])[:15],
            "link": f"{host}/{x.get('id')}/" if x.get("id") else None,
        })
    read = [o for o in overviews.values() if o]
    scores = [o["score"] for o in read if o.get("score") is not None]
    signatures: dict[str, dict] = {}
    for o in read:
        for s in o["signatures"]:
            if s["name"] not in signatures or (s["score"] or 0) > (signatures[s["name"]]["score"] or 0):
                signatures[s["name"]] = s
    return {
        "query": query,
        # "sample": analyses of this file; "c2": analyses whose malware config names it.
        "kind": "sample" if type == "hash" else "c2",
        "found": bool(items),
        "total": len(items),
        "more": more,
        "max_score": max(scores) if scores else None,
        "families": list(dict.fromkeys(f for o in read for f in o["families"])),
        "tags": list(dict.fromkeys(t for o in read for t in o["tags"]))[:30],
        "signatures": sorted(signatures.values(), key=lambda s: s["score"] or 0, reverse=True)[:20],
        "configs": [c for o in read for c in o["configs"]][:10],
        "c2": list(dict.fromkeys(c for o in read for c in o["c2"]))[:50],
        "samples": samples,
        "link": f"{host}/s?q={quote(query, safe=':')}" if items else None,
    }


async def dispatch(indicator: str, type: str) -> dict:
    if type not in ("hash", "ip", "domain", "url"):
        return _err("UnsupportedType", f"Triage does not support type '{type}'.")
    return await lookup(indicator, type)
