"""Picus Security Validation Platform — its Threat Library: the attacks Picus can
simulate, which emulate threat actors and exploit vulnerabilities
(https://apidocs.picussecurity.com). Context only: Picus says which of its threats
emulate an actor or exploit a CVE, never whether an indicator is malicious.

Authentication: a refresh token (Picus → Settings → Rest API Token, valid up to 6 months)
is exchanged for an access token (2 h), kept in memory until shortly before it expires.

    POST {api}/v1/auth/token                     {"refresh_token": …} → {"token", "expire_at"}
    GET  {api}/v1/threat-library/threat-actors   every actor Picus knows, with its aliases (aka)
    GET  {api}/v1/threat-library/threats?threat_actors=<name>&limit=100&offset=…

The API host depends on the region of the account (api.picussecurity.com,
api.eu.picussecurity.com…): `PICUS_API_URL` on the Connectors page. A token sent to the
wrong region is refused as "token is already deleted".

The actor filter only accepts the actor's name as Picus writes it (not its id), so the
indicator is first matched against the actor list (name or alias, ignoring case and
punctuation). The list is fetched once every 6 hours.

CVEs: the library has no CVE field or filter; they appear in the threats' name,
description or action names. The whole library (≈ 8,000 threats, 100 per page, about
1.5 min) is downloaded once a day into an index CVE → threats, in the background
(`refresh_forever`, started with the backend) and kept on disk
(data/feeds/picus-library.json.gz) so a restart doesn't download it again. A stale index
is still used while the new one downloads.
"""
import asyncio
import base64
import gzip
import hashlib
import json
import logging
import os
import re
import time
from pathlib import Path

import httpx

from app.core.connectors import secret
from app.core.cve import bad_cve, normalize_cve
from app.services import mitreattack

DEFAULT_API = "https://api.picussecurity.com"
_TIMEOUT = 30
_PAGE = 100                     # API maximum
_MAX_ACTOR_THREATS = 300        # threats of one actor returned to the card
_MAX_DESCRIPTION = 600
_ACTORS_TTL = 6 * 3600
_LIBRARY_TTL = 24 * 3600
_LIBRARY_RETRY = 15 * 60        # after a failed download
_LIBRARY_WAIT = 45              # how long a CVE lookup waits for the first download (nginx cuts at 60 s)
_LIBRARY_CONCURRENCY = 6
_MITRE_WAIT = 20                # how long an actor lookup waits for the ATT&CK dataset (technique ids)
_SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_FILE = Path(__file__).parent.parent.parent / "data" / "feeds" / "picus-library.json.gz"
_log = logging.getLogger(__name__)


class PicusError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message

    def payload(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


# ── Settings and authentication ──────────────────────────────────────────────

def api_url() -> str:
    raw = secret("PICUS_API_URL").strip().rstrip("/")
    if not raw:
        return DEFAULT_API
    if "://" not in raw:
        raw = f"https://{raw}"
    if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d+)?(/[\w./-]*)?", raw):
        raise PicusError("BadConfig", f"The Picus API URL is not valid: {raw}")
    return raw


def _account(refresh_token: str) -> str:
    """The account id of the refresh token (a JWT; only its public claims are read)."""
    try:
        part = refresh_token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return str(claims.get("account_id") or "")
    except (IndexError, ValueError, AttributeError):
        return ""


def _scope() -> tuple[str, str]:
    """(API URL, refresh token) in force, or MissingApiKey."""
    token = secret("PICUS_REFRESH_TOKEN")
    if not token:
        raise PicusError("MissingApiKey", "Picus refresh token is not configured.")
    return api_url(), token


_access: dict = {"fp": None, "token": None, "exp": 0.0}
_auth_lock = asyncio.Lock()


def _fingerprint(base: str, refresh_token: str) -> str:
    return hashlib.sha256(f"{base}\n{refresh_token}".encode()).hexdigest()


def _http_error(r: httpx.Response, what: str) -> PicusError:
    if r.status_code == 401:
        return PicusError("Unauthorized", "Picus rejected the token: it was deleted or has expired, or it belongs "
                                          "to another region (check the Picus API URL on the Connectors page).")
    if r.status_code == 403:
        return PicusError("Forbidden", f"The scope of this Picus token doesn't include {what}.")
    if r.status_code == 429:
        return PicusError("RateLimitExceeded", "Picus rate limit exceeded.")
    if r.status_code >= 500:
        return PicusError("ServiceUnavailable", f"Picus is unavailable (HTTP {r.status_code}).")
    return PicusError("HttpError", f"Picus returned HTTP {r.status_code}.")


async def _access_token(client: httpx.AsyncClient, base: str, refresh_token: str, renew: bool = False) -> str:
    fp = _fingerprint(base, refresh_token)
    async with _auth_lock:
        if not renew and _access["fp"] == fp and _access["token"] and time.time() < _access["exp"] - 60:
            return _access["token"]
        r = await client.post(f"{base}/v1/auth/token", json={"refresh_token": refresh_token})
        if not r.is_success:
            raise _http_error(r, "authentication")
        body = r.json()
        token = body.get("token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise PicusError("InvalidResponse", "Picus returned no access token.")
        exp = body.get("expire_at")
        exp = exp / 1000 if isinstance(exp, (int, float)) and exp > 1e12 else exp
        _access.update(fp=fp, token=token, exp=exp if isinstance(exp, (int, float)) else time.time() + 3600)
        return token


async def _get(client: httpx.AsyncClient, base: str, refresh_token: str, path: str,
               params: dict | None = None, what: str = "the Threat Library") -> dict:
    """GET with the access token; renewed once if Picus refuses it before its expiry."""
    for attempt in (0, 1):
        token = await _access_token(client, base, refresh_token, renew=attempt == 1)
        r = await client.get(f"{base}{path}", params=params, headers={"Authorization": f"Bearer {token}"})
        if r.status_code == 401 and attempt == 0:
            continue
        if not r.is_success:
            raise _http_error(r, what)
        body = r.json()
        if not isinstance(body, dict):
            raise PicusError("InvalidResponse", "Picus returned an unexpected response.")
        return body
    raise PicusError("Unauthorized", "Picus refused the access token.")


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=_TIMEOUT, headers={"Accept": "application/json",
                                                        "User-Agent": "IntelChecker/1.0"})


async def _guarded(coro):
    try:
        return await coro
    except PicusError as e:
        return e.payload()
    except httpx.TimeoutException:
        return {"error": {"code": "Timeout", "message": f"Picus request timed out after {_TIMEOUT} s."}}
    except httpx.RequestError:
        return {"error": {"code": "NetworkError", "message": "Could not reach the Picus API."}}
    except ValueError:
        return {"error": {"code": "InvalidResponse", "message": "Picus returned a non-JSON response."}}


# ── Threats ──────────────────────────────────────────────────────────────────

def _names(items) -> list[str]:
    return [x["name"] for x in items or [] if isinstance(x, dict) and isinstance(x.get("name"), str)]


def _actions(t: dict) -> list[str]:
    return [a["name"] for f in t.get("flows") or [] if isinstance(f, dict)
            for a in f.get("actions") or [] if isinstance(a, dict) and isinstance(a.get("name"), str)]


def _date(ms) -> str | None:
    if not isinstance(ms, (int, float)) or isinstance(ms, bool) or ms <= 0:
        return None
    return time.strftime("%Y-%m-%d", time.gmtime(ms / 1000 if ms > 1e11 else ms))


def _compact(t: dict) -> dict:
    """What the card shows of a threat (history snapshots stay small)."""
    actions = _actions(t)
    text = " ".join([t.get("name") or "", t.get("description") or "", *actions])
    description = (t.get("description") or "").strip()
    if len(description) > _MAX_DESCRIPTION:
        description = description[:_MAX_DESCRIPTION].rstrip() + "…"
    return {
        "id": t.get("id"),
        "display_id": t.get("display_id"),
        "name": t.get("name") or "",
        "severity": t.get("severity"),
        "release_date": _date(t.get("release_date")),
        "modules": _names(t.get("attack_modules")),
        "categories": _names(t.get("attack_categories")),
        "os": [x for x in t.get("affected_os") or [] if isinstance(x, str)],
        "description": description,
        "cves": sorted({c.upper() for c in _CVE_RE.findall(text)}),
        # Actions that name a CVE: what Picus runs to exploit it.
        "cve_actions": [a for a in actions if _CVE_RE.search(a)],
    }


def _sort(threats: list[dict]) -> list[dict]:
    return sorted(threats, key=lambda t: (_SEVERITY_ORDER.get(t.get("severity"), 3), -(t.get("display_id") or 0)))


def _severities(threats: list[dict]) -> dict:
    out: dict[str, int] = {}
    for t in threats:
        s = t.get("severity") or "Unknown"
        out[s] = out.get(s, 0) + 1
    return out


async def _paged(client, base, refresh_token, params: dict, limit: int) -> tuple[list[dict], int]:
    out: list[dict] = []
    total = 0
    offset = 0
    while offset < limit:
        body = await _get(client, base, refresh_token, "/v1/threat-library/threats",
                          {**params, "limit": _PAGE, "offset": offset})
        page = [t for t in body.get("threats") or [] if isinstance(t, dict)]
        total = (body.get("pages") or {}).get("total_count") or len(out) + len(page)
        out += page
        if len(page) < _PAGE or len(out) >= total:
            break
        offset += _PAGE
    return out, total


# ── Threat actors ────────────────────────────────────────────────────────────

_actors: dict = {"key": None, "at": 0.0, "list": []}
_actors_lock = asyncio.Lock()


def _norm(v: str) -> str:
    return re.sub(r"[^a-z0-9]", "", v.lower())


def _aliases(a: dict) -> list[str]:
    aka = a.get("aka")
    items = aka if isinstance(aka, list) else str(aka or "").split(",")
    return [x.strip() for x in items if isinstance(x, str) and x.strip()]


async def _actor_list(client, base, refresh_token) -> list[dict]:
    key = (base, _account(refresh_token))
    async with _actors_lock:
        if _actors["key"] == key and time.time() - _actors["at"] < _ACTORS_TTL:
            return _actors["list"]
        body = await _get(client, base, refresh_token, "/v1/threat-library/threat-actors")
        items = [{"id": a.get("id"), "name": a["name"], "aliases": _aliases(a)}
                 for a in body.get("threat_actors") or [] if isinstance(a, dict) and isinstance(a.get("name"), str)]
        _actors.update(key=key, at=time.time(), list=items)
        return items


def match_actor(needle: str, actors: list[dict]) -> tuple[dict | None, bool]:
    """Name first, then an alias (exact = the query is the actor's name in Picus)."""
    n = _norm(needle)
    if not n:
        return None, False
    for a in actors:
        if _norm(a["name"]) == n:
            return a, True
    for a in actors:
        if any(_norm(x) == n for x in a["aliases"]):
            return a, False
    return None, False


# Intelligence on the actor read from its threats: the library has no fields for it, but
# Picus names what each action reproduces ("Zebrocy Downloader used by APT28 Threat Group in
# Dear Joohn Campaign .DOCX Email Attack Variant-4") and endpoint scenarios carry the MITRE
# techniques by tactic (names only, no ids) and the actor's description.
_USED_BY = re.compile(r"^(.+?)\s+used\s+by\s", re.I)
_TOOL = re.compile(r"\busing\s+(?:the\s+)?([\w.-]+?)(?:\.exe)?\s+Tool\b", re.I)
_CAMPAIGN = re.compile(r"\bin\s+(?:the\s+)?(.+?)\s+Campaign\b|\b(Operation\s+[A-Z][\w-]+)")
_KIND_WORDS = {"downloader", "dropper", "loader", "malware", "trojan", "backdoor", "rat", "infostealer", "stealer",
               "rootkit", "uefi", "macos", "windows", "linux", "android", "payload", "variant", "implant", "banking"}
_GENERIC = re.compile(r"exploit|vulnerabilit|\bCVE-|document|macro|^(the|a|an|custom|generic)$", re.I)
_TEMPLATE_DESC = re.compile(r"^\s*This threat\b", re.I)


def _family(action: str) -> str | None:
    m = _USED_BY.match(action)
    if not m:
        return None
    words = m.group(1).split()
    while words and words[-1].lower() in _KIND_WORDS:
        words.pop()
    name = " ".join(words).strip()
    return name if name and not _GENERIC.search(name) else None


def _ranked(counts: dict[str, int]) -> list[dict]:
    return [{"name": k, "count": v} for k, v in sorted(counts.items(), key=lambda x: (-x[1], x[0].lower()))]


def actor_intel(threats: list[dict], names: list[str]) -> dict:
    """Families, tools, campaigns, techniques, CVEs, OS and description of the actor."""
    own = {_norm(n) for n in names}
    # The description of the actor itself: one that names it (others describe a malware).
    named = re.compile("|".join(r"\b" + re.escape(n) + r"\b" for n in names if len(n) >= 4) or r"(?!)", re.I)
    families: dict[str, int] = {}
    tools: dict[str, int] = {}
    campaigns: dict[str, int] = {}
    techniques: dict[str, set] = {}
    cves: set[str] = set()
    systems: set[str] = set()
    description = ""
    seen_family: dict[str, str] = {}
    for t in threats:
        actions = _actions(t)
        text = " ".join([t.get("name") or "", t.get("description") or "", *actions])
        cves |= {c.upper() for c in _CVE_RE.findall(text)}
        systems |= {x for x in t.get("affected_os") or [] if isinstance(x, str)}
        desc = (t.get("description") or "").strip()
        if desc and not _TEMPLATE_DESC.match(desc) and named.search(desc) and len(desc) > len(description):
            description = desc
        for m in t.get("mitre_attack") or []:
            if isinstance(m, dict) and isinstance(m.get("tactic"), str):
                techniques.setdefault(m["tactic"].strip(), set()).update(
                    x.strip() for x in m.get("techniques") or [] if isinstance(x, str) and x.strip())
        for a in [t.get("name") or "", *actions]:
            if (fam := _family(a)) and _norm(fam) not in own:
                key = _norm(fam)
                label = seen_family.setdefault(key, fam)
                families[label] = families.get(label, 0) + 1
            for tool in _TOOL.findall(a):
                if not _GENERIC.search(tool):
                    tools[tool] = tools.get(tool, 0) + 1
            for c1, c2 in _CAMPAIGN.findall(a):
                c = (c1 or c2).strip()
                if c and _norm(c) not in own and not _norm(c).startswith(tuple(own)):
                    campaigns[c] = campaigns.get(c, 0) + 1
    return {
        "description": description,
        "families": _ranked(families),
        "tools": _ranked(tools),
        "campaigns": _ranked(campaigns),
        "techniques": [{"tactic": k, "techniques": sorted(v)} for k, v in sorted(techniques.items()) if v],
        "cves": sorted(cves),
        "os": sorted(systems),
    }


async def _attack_ids(techniques: list[dict]) -> dict[str, str]:
    """ATT&CK id of each technique name Picus gives (names only), so the Summary merges
    them with the other sources' techniques. Best effort: {} if the dataset is not ready."""
    if not techniques:
        return {}
    try:
        index = await asyncio.wait_for(asyncio.shield(mitreattack.technique_ids()), _MITRE_WAIT)
    except (asyncio.TimeoutError, httpx.HTTPError, ValueError):
        return {}
    names = {n for x in techniques for n in x["techniques"]}
    return {n: tid for n in sorted(names) if (tid := index.get(mitreattack.technique_key(n)))}


async def _lookup_actor(actor: str) -> dict:
    needle = actor.strip()
    if not needle:
        return {"error": {"code": "BadRequest", "message": "Empty threat actor name."}}
    base, refresh_token = _scope()
    async with _client() as client:
        match, exact = match_actor(needle, await _actor_list(client, base, refresh_token))
        if not match:
            return {"found": False, "query": needle}
        threats, total = await _paged(client, base, refresh_token, {"threat_actors": match["name"]}, _MAX_ACTOR_THREATS)
    intel = actor_intel(threats, [match["name"], *match["aliases"]])
    return {
        "found": True,
        "exact": exact,
        "query": needle,
        "actor": match,
        # How many threats of the library the intelligence below was read from.
        "threats_total": total,
        **intel,
        # Technique name -> ATT&CK id (those MITRE knows by that name).
        "attack_ids": await _attack_ids(intel["techniques"]),
    }


# ── CVE index ────────────────────────────────────────────────────────────────

_library: dict = {"key": None, "at": 0.0, "failed_at": 0.0, "error": None, "index": None, "threats": None,
                  "size": 0, "task": None}


def _build(threats: list[dict]) -> tuple[dict, dict]:
    index: dict[str, list] = {}
    kept: dict[str, dict] = {}
    for t in threats:
        c = _compact(t)
        if not c["cves"] or c["id"] is None:
            continue
        kept[str(c["id"])] = c
        for cve in c["cves"]:
            index.setdefault(cve, []).append(str(c["id"]))
    return index, kept


def _load_file(key: str) -> None:
    try:
        data = json.loads(gzip.decompress(_FILE.read_bytes()))
    except (OSError, ValueError):
        return
    if not isinstance(data, dict) or data.get("key") != key:
        return
    _library.update(key=key, at=data.get("at") or 0.0, index=data.get("index") or {},
                    threats=data.get("threats") or {}, size=data.get("size") or 0, error=None)


def _save_file() -> None:
    try:
        _FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = _FILE.with_suffix(".tmp")
        saved = {k: _library[k] for k in ("key", "at", "index", "threats", "size")}
        tmp.write_bytes(gzip.compress(json.dumps(saved).encode()))
        os.replace(tmp, _FILE)
    except OSError as e:
        _log.warning("Could not save the Picus library index: %s", e)


async def _download(base: str, refresh_token: str, key: str) -> None:
    try:
        async with _client() as client:
            first = await _get(client, base, refresh_token, "/v1/threat-library/threats", {"limit": _PAGE, "offset": 0})
            threats = [t for t in first.get("threats") or [] if isinstance(t, dict)]
            total = (first.get("pages") or {}).get("total_count") or len(threats)
            sem = asyncio.Semaphore(_LIBRARY_CONCURRENCY)

            async def page(offset: int) -> list[dict]:
                async with sem:
                    body = await _get(client, base, refresh_token, "/v1/threat-library/threats",
                                      {"limit": _PAGE, "offset": offset})
                    return [t for t in body.get("threats") or [] if isinstance(t, dict)]

            for chunk in await asyncio.gather(*(page(o) for o in range(_PAGE, total, _PAGE))):
                threats += chunk
        index, kept = _build(threats)
        _library.update(key=key, at=time.time(), index=index, threats=kept, size=len(threats),
                        error=None, failed_at=0.0)
        _save_file()
        _log.info("Picus library indexed: %d threats, %d CVEs", len(threats), len(index))
    except PicusError as e:
        _library.update(failed_at=time.time(), error=e.payload())
    except httpx.TimeoutException:
        _library.update(failed_at=time.time(),
                        error={"error": {"code": "Timeout", "message": "The Picus threat library download timed out."}})
    except (httpx.RequestError, ValueError) as e:
        _log.warning("Picus library download failed: %s", e)
        _library.update(failed_at=time.time(),
                        error={"error": {"code": "NetworkError",
                                         "message": "Could not download the Picus threat library."}})
    finally:
        _library["task"] = None


def _schedule() -> asyncio.Task | None:
    """Loads the index of the token / region in force from disk and starts a download
    if it is missing or a day old. Returns the download running, if any."""
    base, refresh_token = _scope()
    key = f"{base}#{_account(refresh_token)}"
    if _library["key"] != key:
        _library.update(key=None, index=None, threats=None, at=0.0, error=None, failed_at=0.0)
        _load_file(key)
    now = time.time()
    stale = _library["index"] is None or now - _library["at"] >= _LIBRARY_TTL
    may_retry = now - _library["failed_at"] >= _LIBRARY_RETRY
    if stale and may_retry and _library["task"] is None:
        _library["task"] = asyncio.create_task(_download(base, refresh_token, key))
    return _library["task"]


async def refresh_forever() -> None:
    """Keeps the CVE index ready before anyone asks (checked every 10 min)."""
    while True:
        try:
            if secret("PICUS_REFRESH_TOKEN"):
                task = _schedule()
                if task is not None:
                    await asyncio.shield(task)
        except PicusError:
            pass
        except Exception as e:  # never let the loop die
            _log.warning("Picus index refresh failed: %s", e)
        await asyncio.sleep(600)


async def _index() -> dict:
    """The CVE index in force, refreshed in the background once a day."""
    _schedule()
    if _library["index"] is None:
        task = _library["task"]
        if task is not None:
            try:
                await asyncio.wait_for(asyncio.shield(task), _LIBRARY_WAIT)
            except asyncio.TimeoutError:
                raise PicusError("Timeout", "The Picus threat library is still downloading; try again in a minute.")
        if _library["index"] is None:
            err = (_library["error"] or {}).get("error") or {}
            raise PicusError(err.get("code") or "ServiceUnavailable",
                             err.get("message") or "The Picus threat library is not available.")
    return _library


async def _lookup_cve(value: str) -> dict:
    cve_id = normalize_cve(value)
    if not cve_id:
        return bad_cve(value, "Picus")
    lib = await _index()
    threats = _sort([lib["threats"][i] for i in lib["index"].get(cve_id, []) if i in lib["threats"]])
    return {
        "cve": cve_id,
        "found": bool(threats),
        "threats_total": len(threats),
        "severities": _severities(threats),
        "threats": [{**t, "cve_actions": [a for a in t["cve_actions"] if cve_id in a.upper()]} for t in threats],
        "library_size": lib["size"],
        "library_updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(lib["at"])) if lib["at"] else None,
    }


async def dispatch(indicator: str, type: str) -> dict:
    if type == "threat-actor":
        return await _guarded(_lookup_actor(indicator))
    if type == "cve":
        return await _guarded(_lookup_cve(indicator))
    return {"error": {"code": "UnsupportedType", "message": f"Picus does not support type '{type}'."}}
