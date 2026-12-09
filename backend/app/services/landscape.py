"""Company threat landscape — the threat actors most likely to target a company,
from its sector and country (no key, not scored).

The company's sector and country come from Wikidata (industry, headquarters) and
GLEIF (legal address); `compute()` also serves GET /company/landscape, where the
analyst picks them by hand. Two lists, each ranked by points that the card and the
report explain one by one (never shown as a probability):

  ransomware  ransomware.live's victims dump (already cached for the company and actor
              lookups): victims each group claimed in the last 12 months in the same
              sector *and* country (3 points each, up to 10), same sector anywhere and
              same country any sector (1 point per 10 victims, up to 10 each), weighed
              by how recently the group was active (half if its last claim is older
              than 90 days).
  apt         threat actor catalogues: the MISP galaxy's threat actors (CFR suspected
              victims, targeted sectors — the data Malpedia shows), MITRE ATT&CK group
              descriptions ("…has targeted healthcare organisations in Spain") and the
              "targets" relationships of every OpenCTI instance. Per source: sector and
              country → 3 points, one of them → 1; sources add up, so agreement ranks
              higher. Catalogues carry no dates: this list says who *has* targeted the
              sector / country, not who is active now.

Groups that already claimed the company itself (ransomware.live) and actors Recorded
Future links to it come from those sources' own results: the report merges them on top.
"""
import asyncio
import json
import re
import time
from datetime import datetime, timezone

from app.core import connectors
from app.core import sectors as sector_map
from app.core.feeds import CachedFeed
from app.services import gleif, mitreattack, opencti, ransomwarelive, wikidata

_SOURCE = "Threat landscape"
WINDOW_DAYS = 365
_ACTIVE_DAYS = 90
_TOP = 10

_GALAXY_URL = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"
GALAXY_LABEL = "MISP Galaxy"


def _parse_galaxy(text: str) -> list[dict]:
    raw = json.loads(text)
    out = []
    for v in raw.get("values") or []:
        if not isinstance(v, dict) or not isinstance(v.get("value"), str):
            continue
        meta = v.get("meta") or {}
        lst = lambda k: [x for x in meta.get(k) or [] if isinstance(x, str)]  # noqa: E731
        victims, targets = lst("cfr-suspected-victims"), lst("targeted-sector") + lst("cfr-target-category")
        if not victims and not targets:
            continue
        out.append({"name": v["value"], "aliases": lst("synonyms"), "origin": meta.get("country"),
                    "victims": victims, "targets": targets})
    if not out:
        raise ValueError("empty galaxy")
    return out


_galaxy = CachedFeed(f"{GALAXY_LABEL} (threat actors)", _GALAXY_URL, 24 * 3600, _parse_galaxy, timeout=60,
                     persist="misp-galaxy-threat-actors")

# Short and official names of the same country, so "United States of America"
# (Wikidata) finds "United States" (CFR) and "the US" in a MITRE description.
_COUNTRY_VARIANTS = {
    "US": ["United States", "United States of America", "U.S.", "USA", "US"],
    "GB": ["United Kingdom", "UK", "Great Britain", "Britain"],
    "RU": ["Russia", "Russian Federation"],
    "KR": ["South Korea", "Republic of Korea"],
    "KP": ["North Korea", "Democratic People's Republic of Korea"],
    "IR": ["Iran", "Islamic Republic of Iran"],
    "CZ": ["Czech Republic", "Czechia"],
    "VN": ["Vietnam", "Viet Nam"],
    "TW": ["Taiwan"],
    "SY": ["Syria"],
    "NL": ["Netherlands", "the Netherlands"],
    "AE": ["United Arab Emirates", "UAE"],
    "CN": ["China", "People's Republic of China"],
    "TR": ["Turkey", "Türkiye"],
}


def _country_names(code: str | None, name: str | None) -> list[str]:
    names = list(_COUNTRY_VARIANTS.get((code or "").upper(), []))
    if name and name not in names:
        names.insert(0, name)
    return names


def _country_rx(names: list[str]):
    if not names:
        return None
    alts = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    # Case-sensitive on purpose: "US" the country, not "us" the pronoun.
    return re.compile(rf"(?<![\w.])(?:{alts})(?![\w])")


def _norm(v: str) -> str:
    return re.sub(r"[^a-z0-9]", "", v.lower())


def _date(v: dict) -> str:
    return (v.get("discovered") or v.get("attack_date") or "")[:10]


def _days_since(date: str, now: float) -> int | None:
    try:
        t = datetime.strptime(date, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None
    return max(0, int((now - t) // 86400))


# ── Ransomware ───────────────────────────────────────────────────────────────

async def _ransomware(sector: str | None, country: str | None) -> dict:
    if err := await ransomwarelive._feed.get():
        return err
    now = time.time()
    stats: dict[str, dict] = {}
    for v in ransomwarelive._feed.data:
        group = v.get("group")
        if not isinstance(group, str) or not group:
            continue
        date = _date(v)
        age = _days_since(date, now)
        s = stats.setdefault(group, {"group": group, "sector_country": 0, "sector": 0, "country": 0,
                                     "claims_90d": 0, "last_claim": None})
        if date and (s["last_claim"] is None or date > s["last_claim"]):
            s["last_claim"] = date
        if age is None or age > WINDOW_DAYS:
            continue
        if age <= _ACTIVE_DAYS:
            s["claims_90d"] += 1
        same_sector = bool(sector) and v.get("sector") == sector
        same_country = bool(country) and str(v.get("country") or "").upper() == country
        s["sector"] += same_sector
        s["country"] += same_country
        s["sector_country"] += same_sector and same_country
    ranked = []
    for s in stats.values():
        if not (s["sector_country"] or (not country and s["sector"]) or (not sector and s["country"])):
            continue
        last_age = _days_since(s["last_claim"] or "", now)
        active = last_age is not None and last_age <= _ACTIVE_DAYS
        points = 3 * min(s["sector_country"], 10) + min(s["sector"] // 10, 10) + min(s["country"] // 10, 10)
        s["active"] = active
        s["score"] = round(points * (1 if active else 0.5), 1)
        s["tier"] = ("high" if s["sector_country"] >= 3 and active
                     else "medium" if s["sector_country"] >= 2 or s["score"] >= 10 else "low")
        ranked.append(s)
    ranked.sort(key=lambda s: (-s["score"], -s["sector_country"], s["group"]))
    return {"groups": ranked[:_TOP], "total": len(ranked)}


# ── APT / state actors ───────────────────────────────────────────────────────

class _Actors:
    """Actors merged by any shared name across catalogues."""

    def __init__(self):
        self.items: list[dict] = []
        self._by_key: dict[str, dict] = {}

    def add(self, name: str, aliases: list[str], source: str, sector: bool, country: bool,
            origin: str | None = None, link: str | None = None):
        if not (sector or country):
            return
        keys = [k for k in (_norm(n) for n in [name, *aliases]) if len(k) >= 3]
        a = next((self._by_key[k] for k in keys if k in self._by_key), None)
        if a is None:
            a = {"name": name, "aliases": [], "origin": origin, "evidence": [], "link": link}
            self.items.append(a)
        for n in [name, *aliases]:
            if n != a["name"] and n not in a["aliases"]:
                a["aliases"].append(n)
        for k in keys:
            self._by_key.setdefault(k, a)
        a["origin"] = a["origin"] or origin
        a["link"] = a["link"] or link
        ev = next((e for e in a["evidence"] if e["source"] == source), None)
        if ev:
            ev["sector"] |= sector
            ev["country"] |= country
        else:
            a["evidence"].append({"source": source, "sector": sector, "country": country})

    def ranked(self) -> list[dict]:
        for a in self.items:
            both = sum(1 for e in a["evidence"] if e["sector"] and e["country"])
            a["score"] = sum(3 if e["sector"] and e["country"] else 1 for e in a["evidence"])
            a["tier"] = "high" if both >= 2 else "medium" if a["score"] >= 3 else "low"
            a["aliases"] = a["aliases"][:8]
        return sorted(self.items, key=lambda a: (-a["score"], -len(a["evidence"]), a["name"].lower()))


async def _apt(sector: str | None, country: str | None, country_name: str | None) -> dict:
    names = _country_names(country, country_name)
    crx = _country_rx(names)
    name_set = {n.casefold() for n in names}
    actors, consulted, errors = _Actors(), [], []

    async def galaxy():
        if err := await _galaxy.get():
            errors.append({"source": GALAXY_LABEL, **err["error"]})
            return
        consulted.append(GALAXY_LABEL)
        for g in _galaxy.data:
            by_country = bool(name_set) and any(v.casefold() in name_set for v in g["victims"])
            by_sector = bool(sector) and any(sector_map.matches(sector, t) for t in g["targets"])
            actors.add(g["name"], g["aliases"], GALAXY_LABEL, by_sector, by_country, origin=g["origin"])

    async def mitre():
        groups = await mitreattack.groups()
        if isinstance(groups, dict):
            errors.append({"source": "MITRE ATT&CK", **groups["error"]})
            return
        consulted.append("MITRE ATT&CK")
        for g in groups:
            text = g.get("description") or ""
            actors.add(g["name"], g.get("aliases") or [], "MITRE ATT&CK",
                       bool(sector) and sector_map.matches(sector, text), bool(crx) and bool(crx.search(text)),
                       link=g.get("url"))

    async def one_opencti(inst: dict):
        engine = opencti.OpenCTIEngine(inst)
        r = await engine.targeting(sector_map.opencti_term(sector) if sector else None,
                                   lambda n: sector_map.matches(sector, n), country_name)
        if "error" in r:
            errors.append({"source": inst["name"], **r["error"]})
            return
        consulted.append(inst["name"])
        for a in r["actors"]:
            actors.add(a["name"], a["aliases"], inst["name"], a["sector"], a["country"], link=a.get("link"))

    await asyncio.gather(galaxy(), mitre(), *(one_opencti(i) for i in connectors.instances("opencti")))
    ranked = actors.ranked()
    return {"actors": ranked[:_TOP], "total": len(ranked), "consulted": consulted, "errors": errors}


# ── Entry points ─────────────────────────────────────────────────────────────

async def compute(sector: str | None, country: str | None, country_name: str | None) -> dict:
    sector = sector if sector in sector_map.SECTORS else None
    country = (country or "").strip().upper()[:2] or None
    rw, apt = await asyncio.gather(_ransomware(sector, country), _apt(sector, country, country_name))
    errors = list(apt["errors"])
    consulted = []
    if "error" in rw:
        errors.insert(0, {"source": "ransomware.live", **rw["error"]})
        rw = {"groups": [], "total": 0}
    else:
        consulted.append("ransomware.live")
    return {
        "found": True,
        "window_days": WINDOW_DAYS,
        "ransomware": rw["groups"],
        "ransomware_total": rw["total"],
        "apt": apt["actors"],
        "apt_total": apt["total"],
        "consulted": consulted + apt["consulted"],
        "errors": errors,
    }


def _profile(wd: dict, gl: dict) -> dict:
    """Sector and country of the company, with where each came from."""
    out = {"sector": None, "sector_from": None, "country": None, "country_name": None,
           "sector_source": None, "country_source": None}
    if isinstance(wd, dict) and wd.get("found"):
        # Industries first; the instance-of types ("airline", "bank") when there are none.
        types = [t.get("name") for t in wd.get("types") or [] if isinstance(t, dict)]
        sector, raw = sector_map.classify([x for x in [*(wd.get("sectors") or []), *types] if isinstance(x, str)])
        if sector:
            out.update(sector=sector, sector_from=raw, sector_source="Wikidata")
        own = [p for p in wd.get("presence") or [] if isinstance(p, dict) and set(p.get("via") or []) & {"company", "headquarters"}]
        if own and own[0].get("code"):
            out.update(country=str(own[0]["code"]).split("-")[0].upper(), country_name=own[0].get("country"),
                       country_source="Wikidata")
    if not out["country"] and isinstance(gl, dict) and gl.get("found"):
        code = ((gl.get("legal_address") or {}).get("country") or "")
        if code:
            code = code.split("-")[0].upper()
            out.update(country=code, country_name=(_COUNTRY_VARIANTS.get(code) or [None])[0], country_source="GLEIF")
    return out


async def lookup(indicator: str) -> dict:
    wd, gl = await asyncio.gather(wikidata.lookup(indicator), gleif.lookup(indicator))
    profile = _profile(wd, gl)
    if not profile["sector"] and not profile["country"]:
        return {"found": False, "profile": profile, "sectors": sector_map.SECTORS,
                "reason": "Neither Wikidata nor GLEIF gives the company's sector or country: pick them in the report."}
    return {"profile": profile, **await compute(profile["sector"], profile["country"], profile["country_name"]),
            "sectors": sector_map.SECTORS}


async def dispatch(indicator: str, type: str) -> dict:
    if type != "company":
        return {"error": {"code": "UnsupportedType", "message": f"{_SOURCE} does not support type '{type}'."}}
    return await lookup(indicator)
