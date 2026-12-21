"""Metasploit Framework (Rapid7) — modules that exploit or check a CVE
(https://github.com/rapid7/metasploit-framework).

Free, no key. The framework's own module index (`db/modules_metadata_base.json`,
~7,000 modules, ~12 MB) is downloaded once a day, kept on disk like the other feeds
and indexed by the CVE references of each module. An *exploit* module means the
vulnerability is weaponised in a tool any attacker can run; *auxiliary* modules
usually scan for it or check it. A CVE with no module is "no data", never benign.
"""
import json

from app.core.cve import bad_cve, normalize_cve
from app.core.feeds import CachedFeed

_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
_SOURCE = "https://github.com/rapid7/metasploit-framework/blob/master"

# Metasploit's reliability ranking of a module (Msf::*Ranking).
RANKS = {600: "excellent", 500: "great", 400: "good", 300: "normal", 200: "average", 100: "low", 0: "manual"}
_TYPES = ("exploit", "auxiliary", "post")


def _parse(text: str) -> dict[str, list[dict]]:
    raw = json.loads(text)
    if not isinstance(raw, dict) or not raw:
        raise ValueError("empty index")
    index: dict[str, list[dict]] = {}
    for module in raw.values():
        if not isinstance(module, dict) or module.get("type") not in _TYPES:
            continue
        cves = {c for c in (normalize_cve(r) for r in module.get("references") or [] if isinstance(r, str)) if c}
        if not cves:
            continue
        rank = module.get("rank")
        path = module.get("path")
        entry = {
            "name": module.get("name"),
            "fullname": module.get("fullname"),
            "type": module.get("type"),
            "rank": RANKS.get(rank) if isinstance(rank, int) else None,
            "rank_value": rank if isinstance(rank, int) else None,
            "disclosure_date": module.get("disclosure_date"),
            "platform": module.get("platform") or None,
            # The module can test whether a target is vulnerable without exploiting it.
            "check": module.get("check") is True,
            "post_auth": module.get("post_auth") is True,
            "link": f"{_SOURCE}{path}" if isinstance(path, str) and path.startswith("/") else None,
        }
        for cve_id in cves:
            index.setdefault(cve_id, []).append(entry)
    if not index:
        raise ValueError("no CVE references")
    return index


_feed = CachedFeed("Metasploit", _URL, 24 * 3600, _parse, timeout=120, persist="metasploit")


def _sort_key(m: dict) -> tuple:
    return (m["type"] == "exploit", m.get("rank_value") or 0, m.get("disclosure_date") or "")


async def lookup(value: str) -> dict:
    cve_id = normalize_cve(value)
    if not cve_id:
        return bad_cve(value, "Metasploit")
    if err := await _feed.get():
        return err
    modules = sorted(_feed.data.get(cve_id, []), key=_sort_key, reverse=True)
    exploits = [m for m in modules if m["type"] == "exploit"]
    best = max((m.get("rank_value") or 0 for m in exploits), default=None)
    return {
        "cve": cve_id,
        "listed": bool(modules),
        "total": len(modules),
        "exploit_modules": len(exploits),
        # Highest rank of its exploit modules (None: only auxiliary / post modules).
        "best_rank": RANKS.get(best) if best is not None else None,
        "best_rank_value": best,
        "modules": modules,
        "list_size": _feed.size,
        "list_updated": _feed.updated,
    }


MATCH_MAX = 500


async def match(values: list[str]) -> dict:
    """Which of these CVEs have a Metasploit module (the threat actor's CVE table), from
    the cached index: no request per CVE. Unparseable ids are skipped."""
    if err := await _feed.get():
        return err
    listed = {}
    for value in values[:MATCH_MAX]:
        cve_id = normalize_cve(value)
        modules = sorted(_feed.data.get(cve_id) or [], key=_sort_key, reverse=True) if cve_id else []
        if modules:
            exploits = [m for m in modules if m["type"] == "exploit"]
            best = max((m.get("rank_value") or 0 for m in exploits), default=None)
            listed[cve_id] = {
                "total": len(modules),
                "exploit_modules": len(exploits),
                "best_rank": RANKS.get(best) if best is not None else None,
                "module": modules[0]["fullname"],
                "link": modules[0]["link"],
            }
    return {"listed": listed, "list_updated": _feed.updated}


async def dispatch(indicator: str, type: str) -> dict:
    if type != "cve":
        return {"error": {"code": "UnsupportedType", "message": f"Metasploit does not support type '{type}'."}}
    return await lookup(indicator)
