"""PoC-in-GitHub (nomi-sec) — GitHub repositories that claim a proof of concept for a
CVE (https://github.com/nomi-sec/PoC-in-GitHub).

Free, no key. The project keeps one JSON file per CVE (`<year>/<CVE>.json`), read
live from raw.githubusercontent.com: no file means no repository is known. These are
*claims*: some repositories are fake, empty or even malware aimed at researchers, so
the card says so and the score stays moderate. A CVE without one is "no data".
"""
import httpx

from app.core.cve import bad_cve, normalize_cve

_URL = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json"
_HEADERS = {"User-Agent": "IntelChecker/1.0 (internal CTI triage tool)"}
MAX_ITEMS = 50


def _repo(r: dict) -> dict:
    owner = r.get("owner") if isinstance(r.get("owner"), dict) else {}
    return {
        "full_name": r.get("full_name"),
        "owner": owner.get("login"),
        "url": r.get("html_url"),
        "description": r.get("description"),
        "stars": r.get("stargazers_count") if isinstance(r.get("stargazers_count"), int) else 0,
        "forks": r.get("forks_count") if isinstance(r.get("forks_count"), int) else 0,
        "created_at": r.get("created_at"),
        "pushed_at": r.get("pushed_at"),
        "topics": [t for t in r.get("topics") or [] if isinstance(t, str)],
    }


async def lookup(value: str) -> dict:
    cve_id = normalize_cve(value)
    if not cve_id:
        return bad_cve(value, "PoC-in-GitHub")
    url = _URL.format(year=cve_id.split("-")[1], cve=cve_id)
    try:
        async with httpx.AsyncClient(timeout=15, headers=_HEADERS) as client:
            r = await client.get(url)
    except httpx.TimeoutException:
        return {"error": {"code": "Timeout", "message": "PoC-in-GitHub request timed out after 15 s."}}
    except httpx.RequestError:
        return {"error": {"code": "NetworkError", "message": "Could not reach GitHub (PoC-in-GitHub)."}}
    if r.status_code == 404:
        return {"cve": cve_id, "found": False, "total": 0, "repos": []}
    if r.status_code == 429:
        return {"error": {"code": "RateLimitExceeded", "message": "GitHub rate limit exceeded (PoC-in-GitHub)."}}
    if not r.is_success:
        return {"error": {"code": "HttpError", "message": f"PoC-in-GitHub returned HTTP {r.status_code}."}}
    try:
        raw = r.json()
    except ValueError:
        return {"error": {"code": "InvalidResponse", "message": "PoC-in-GitHub returned an unreadable file."}}
    repos = [_repo(x) for x in raw if isinstance(x, dict)] if isinstance(raw, list) else []
    repos.sort(key=lambda x: (x["stars"], x["forks"]), reverse=True)
    return {
        "cve": cve_id,
        "found": bool(repos),
        "total": len(repos),
        "stars": sum(x["stars"] for x in repos),
        "max_stars": max((x["stars"] for x in repos), default=0),
        "first_created": min((x["created_at"] for x in repos if isinstance(x["created_at"], str)), default=None),
        "repos": repos[:MAX_ITEMS],
        "link": f"https://github.com/nomi-sec/PoC-in-GitHub/blob/master/{cve_id.split('-')[1]}/{cve_id}.json" if repos else None,
    }


async def dispatch(indicator: str, type: str) -> dict:
    if type != "cve":
        return {"error": {"code": "UnsupportedType", "message": f"PoC-in-GitHub does not support type '{type}'."}}
    return await lookup(indicator)
