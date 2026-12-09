"""Company threat landscape — the threat actors most likely to target a company,
from its sector and country (no key, not scored).

The company's sector, headquarters country and the other countries where it has
entities ("presence") come from the national registries (Annuaire des Entreprises,
Companies House, SEC EDGAR: official activity codes), OpenCTI's Organization entity,
Wikidata and GLEIF — see `_profile`. `compute()` also serves GET /company/landscape,
where the analyst picks them by hand. Two lists, each ranked by points that the
card and the report explain one by one (never shown as a probability):

  ransomware  ransomware.live's victims dump (already cached for the company and actor
              lookups): victims each group claimed in the last 12 months in the same
              sector *and* country (3 points each, up to 10), same sector in a presence
              country (1 point each, up to 10), same sector anywhere and
              same country any sector (1 point per 10 victims, up to 10 each), weighed
              by how recently the group was active (half if its last claim is older
              than 90 days).
  apt         threat actor catalogues: the MISP galaxy's threat actors (CFR suspected
              victims, targeted sectors — the data Malpedia shows), MITRE ATT&CK group
              descriptions ("…has targeted healthcare organisations in Spain") and the
              "targets" relationships of every OpenCTI instance. Per source: sector and
              country → 3 points, sector and a presence country → 2, sector or
              country alone → 1 (a presence country alone: nothing); sources add up, so agreement ranks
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

from app.core import company, connectors, countries
from app.core import sectors as sector_map
from app.core.feeds import CachedFeed
from app.services import annuaire, companieshouse, gleif, mitreattack, opencti, ransomwarelive, secedgar, wikidata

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

_MAX_PRESENCE = 8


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

async def _ransomware(sector: str | None, country: str | None, presence: list[str] | None = None) -> dict:
    if err := await ransomwarelive._feed.get():
        return err
    now = time.time()
    elsewhere = set(presence or []) - {country}
    stats: dict[str, dict] = {}
    for v in ransomwarelive._feed.data:
        group = v.get("group")
        if not isinstance(group, str) or not group:
            continue
        date = _date(v)
        age = _days_since(date, now)
        s = stats.setdefault(group, {"group": group, "sector_country": 0, "sector": 0, "country": 0,
                                     "sector_presence": 0, "presence_countries": [], "claims_90d": 0, "last_claim": None})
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
        where = str(v.get("country") or "").upper()
        if same_sector and where in elsewhere:
            # Same sector in another country where the company has entities: 1 point
            # each instead of 3 — the group hits that market, not necessarily this company.
            s["sector_presence"] += 1
            if where not in s["presence_countries"]:
                s["presence_countries"].append(where)
    ranked = []
    for s in stats.values():
        if not (s["sector_country"] or s["sector_presence"] or (not country and s["sector"]) or (not sector and s["country"])):
            continue
        last_age = _days_since(s["last_claim"] or "", now)
        active = last_age is not None and last_age <= _ACTIVE_DAYS
        points = (3 * min(s["sector_country"], 10) + min(s["sector_presence"], 10)
                  + min(s["sector"] // 10, 10) + min(s["country"] // 10, 10))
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

    def __init__(self, country: str | None, presence: list[str]):
        self.items: list[dict] = []
        self._by_key: dict[str, dict] = {}
        self._hq, self._elsewhere = country, [c for c in presence if c != country]

    def add(self, name: str, aliases: list[str], source: str, sector: bool, countries: list[str],
            origin: str | None = None, link: str | None = None):
        """`countries`: ISO codes of the company's countries the source says the actor targets."""
        hq = bool(self._hq) and self._hq in countries
        # Another country where the company has entities counts only with the sector:
        # "targets Germany" alone fits every multinational with a German office.
        elsewhere = [c for c in self._elsewhere if c in countries] if sector else []
        if not (sector or hq):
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
        if ev is None:
            ev = {"source": source, "sector": False, "country": False, "presence": []}
            a["evidence"].append(ev)
        ev["sector"] |= sector
        ev["country"] |= hq
        ev["presence"] += [c for c in elsewhere if c not in ev["presence"]]

    def ranked(self) -> list[dict]:
        def points(e: dict) -> int:
            if e["sector"] and e["country"]:
                return 3
            return 2 if e["sector"] and e["presence"] else 1
        for a in self.items:
            both = sum(1 for e in a["evidence"] if e["sector"] and e["country"])
            a["score"] = sum(points(e) for e in a["evidence"])
            a["tier"] = "high" if both >= 2 else "medium" if a["score"] >= 3 else "low"
            a["aliases"] = a["aliases"][:8]
        return sorted(self.items, key=lambda a: (-a["score"], -len(a["evidence"]), a["name"].lower()))


async def _apt(sector: str | None, country: str | None, presence: list[str] | None = None) -> dict:
    codes = [c for c in dict.fromkeys([country, *(presence or [])]) if c]
    rx = {c: _country_rx(countries.names(c)) for c in codes}
    actors, consulted, errors = _Actors(country, codes), [], []

    def named(names: list[str]) -> list[str]:
        """Codes among the company's countries that a list of country names contains."""
        got = {countries.code(n) for n in names}
        return [c for c in codes if c in got]

    async def galaxy():
        if err := await _galaxy.get():
            errors.append({"source": GALAXY_LABEL, **err["error"]})
            return
        consulted.append(GALAXY_LABEL)
        for g in _galaxy.data:
            by_sector = bool(sector) and any(sector_map.matches(sector, t) for t in g["targets"])
            actors.add(g["name"], g["aliases"], GALAXY_LABEL, by_sector, named(g["victims"]), origin=g["origin"])

    async def mitre():
        groups = await mitreattack.groups()
        if isinstance(groups, dict):
            errors.append({"source": "MITRE ATT&CK", **groups["error"]})
            return
        consulted.append("MITRE ATT&CK")
        for g in groups:
            text = g.get("description") or ""
            actors.add(g["name"], g.get("aliases") or [], "MITRE ATT&CK",
                       bool(sector) and sector_map.matches(sector, text),
                       [c for c in codes if rx[c] and rx[c].search(text)], link=g.get("url"))

    async def one_opencti(inst: dict):
        engine = opencti.OpenCTIEngine(inst)
        r = await engine.targeting(sector_map.opencti_term(sector) if sector else None,
                                   lambda n: sector_map.matches(sector, n), codes)
        if "error" in r:
            errors.append({"source": inst["name"], **r["error"]})
            return
        consulted.append(inst["name"])
        for a in r["actors"]:
            actors.add(a["name"], a["aliases"], inst["name"], a["sector"], a["countries"], link=a.get("link"))

    await asyncio.gather(galaxy(), mitre(), *(one_opencti(i) for i in connectors.instances("opencti")))
    ranked = actors.ranked()
    return {"actors": ranked[:_TOP], "total": len(ranked), "consulted": consulted, "errors": errors}


# ── Entry points ─────────────────────────────────────────────────────────────

def _code(v) -> str | None:
    c = str(v or "").strip().upper().split("-")[0]
    return c if c in countries.NAMES else None


async def compute(sector: str | None, country: str | None, presence: list[str] | None = None) -> dict:
    sector = sector if sector in sector_map.SECTORS else None
    country = _code(country)
    presence = [c for c in dict.fromkeys(_code(x) for x in presence or []) if c and c != country][:_MAX_PRESENCE]
    rw, apt = await asyncio.gather(_ransomware(sector, country, presence), _apt(sector, country, presence))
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


def _found(r) -> bool:
    return isinstance(r, dict) and r.get("found") is True


def _profile(res: dict) -> dict:
    """Sector, headquarters country and the other countries where the company has
    entities, each with the source it came from. `res`: source → its lookup result
    (wikidata, gleif, secedgar, companieshouse, annuaire, and "opencti:<name>").

    Country: Wikidata (company / headquarters) → GLEIF (legal address) → SEC EDGAR
    (business address) → OpenCTI → a national registry the name matched exactly.
    Sector: a national registry of the headquarters country (its official activity
    code) → SEC EDGAR (SIC) → OpenCTI (the sectors the organisation is part of) →
    Wikidata (industry, then type, then what those are a subclass of). A registry
    entity in another country (a subsidiary with the same name) only adds presence,
    and only where another source already places the company or for a large French
    group; a register sets the headquarters on its own only for a large entity (PLC,
    French GE / ETI): a bare name match in a register is too weak."""
    wd, gl, sec = res.get("wikidata"), res.get("gleif"), res.get("secedgar")
    ch, fr = res.get("companieshouse"), res.get("annuaire")
    octi = {k.split(":", 1)[1]: v for k, v in res.items() if k.startswith("opencti:") and _found(v)}
    # Registries are trusted only on an exact name (the indicator named the company).
    sec = sec if _found(sec) and sec.get("exact") else None
    ch = ch if _found(ch) and ch.get("exact") and ch.get("status") == "active" else None
    fr = fr if _found(fr) and fr.get("exact") and fr.get("status") == "active" else None

    out = {"sector": None, "sector_from": None, "sector_source": None, "country": None, "country_name": None,
           "country_source": None, "presence": []}

    # ── Headquarters country
    hq: tuple[str, str] | None = None
    if _found(wd):
        own = [p for p in wd.get("presence") or [] if isinstance(p, dict) and set(p.get("via") or []) & {"company", "headquarters"}]
        if own and _code(own[0].get("code")):
            hq = (_code(own[0]["code"]), "Wikidata")
    if not hq and _found(gl) and (c := _code((gl.get("legal_address") or {}).get("country"))):
        hq = (c, "GLEIF")
    if not hq and sec and (c := _code(sec.get("hq_country"))):
        hq = (c, "SEC EDGAR")
    if not hq:
        hq = next(((v["countries"][0], name) for name, v in octi.items() if v.get("countries")), None)
    if not hq:
        # A register alone, only for a large entity: a name match on a small one is
        # usually a namesake ("Iberia" → a French cleaning company).
        regs = [(c, label) for c, label, r in (("GB", "Companies House", ch if ch and ch.get("company_type") == "plc" else None),
                                               ("FR", "Annuaire des Entreprises", fr if fr and fr.get("category") in ("GE", "ETI") else None)) if r]
        hq = regs[0] if len(regs) == 1 else None
    if hq:
        out.update(country=hq[0], country_name=countries.name(hq[0]), country_source=hq[1])
    home = hq[0] if hq else None

    # ── Sector
    candidates: list[tuple[str | None, str | None, str]] = []
    for code, label, r in (("FR", "Annuaire des Entreprises", fr), ("GB", "Companies House", ch)):
        if r and r.get("sector") and code == home:
            raw = (" · ".join(x for x in (f"NAF {r.get('naf')}", r.get("naf_label")) if x) if code == "FR"
                   else next((" · ".join(x for x in (f"SIC {a.get('code')}", a.get("label")) if x)
                              for a in r.get("activities") or [] if isinstance(a, dict) and a.get("sector")), None))
            candidates.append((r["sector"], raw, label))
    if sec and sec.get("sector") and (home is None or _code(sec.get("hq_country")) == home):
        candidates.append((sec["sector"], f"SIC {sec['sic']} · {sec.get('sic_description') or ''}".strip(" ·"), "SEC EDGAR"))
    for name, v in octi.items():
        sector, raw = sector_map.classify(v.get("sectors") or [])
        candidates.append((sector, raw, name))
    if _found(wd):
        types = [t.get("name") for t in wd.get("types") or [] if isinstance(t, dict)]
        industries = [t.get("name") for t in wd.get("industries") or [] if isinstance(t, dict)] or (wd.get("sectors") or [])
        for texts in (industries, types, wd.get("industry_broader") or []):
            sector, raw = sector_map.classify([x for x in texts if isinstance(x, str)])
            candidates.append((sector, raw, "Wikidata"))
    best = next((c for c in candidates if c[0]), None)
    if best:
        out.update(sector=best[0], sector_from=best[1], sector_source=best[2])

    # ── Presence: other countries where the company has entities
    seen: dict[str, dict] = {}

    def add(code, source: str, subsidiaries: int | None = None):
        c = _code(code)
        if not c or c == home:
            return
        p = seen.setdefault(c, {"code": c, "name": countries.name(c), "sources": [], "subsidiaries": None})
        if source not in p["sources"]:
            p["sources"].append(source)
        if subsidiaries:
            p["subsidiaries"] = max(p["subsidiaries"] or 0, subsidiaries)

    if _found(wd):
        for p in wd.get("presence") or []:
            if isinstance(p, dict) and "subsidiary" in (p.get("via") or []):
                add(p.get("code"), "Wikidata")
    if _found(gl):
        for c, n in (gl.get("children_countries") or {}).items():
            add(c, "GLEIF", n if isinstance(n, int) else None)
        add((gl.get("hq_address") or {}).get("country"), "GLEIF")
    if sec:
        add(sec.get("hq_country"), "SEC EDGAR")
        for c, n in ((sec.get("subsidiaries") or {}).get("countries") or {}).items():
            add(c, "SEC EDGAR", n if isinstance(n, int) else None)
    for name, v in octi.items():
        for c in v.get("countries") or []:
            add(c, name)
    for code, label, r in (("GB", "Companies House", ch), ("FR", "Annuaire des Entreprises", fr)):
        if r and code != home and (code in seen or (code == "FR" and r.get("category") in ("GE", "ETI"))):
            add(code, label)
    out["presence"] = sorted(seen.values(), key=lambda p: (-len(p["sources"]), -(p["subsidiaries"] or 0), p["code"]))[:_MAX_PRESENCE]
    return out


async def _gather_profile(indicator: str) -> dict:
    """Every source that can place the company, at once. The engines that are also
    sources of their own (Wikidata, GLEIF, the registries) run once for both:
    memo.shared joins this call to the one the report made."""
    name = company.parse(indicator)["name"]
    calls = {"wikidata": wikidata.lookup(indicator), "gleif": gleif.lookup(indicator),
             "annuaire": annuaire.lookup(indicator)}
    if connectors.secret(companieshouse.KEY):
        calls["companieshouse"] = companieshouse.lookup(indicator)
    if connectors.secret(secedgar.KEY):
        calls["secedgar"] = secedgar.lookup(indicator)
    if name:
        for inst in connectors.instances("opencti"):
            calls[f"opencti:{inst['name']}"] = opencti.OpenCTIEngine(inst).organization(name)
    results = await asyncio.gather(*calls.values(), return_exceptions=True)
    return {k: (v if isinstance(v, dict) else {}) for k, v in zip(calls, results)}


async def lookup(indicator: str) -> dict:
    profile = _profile(await _gather_profile(indicator))
    if not profile["sector"] and not profile["country"]:
        return {"found": False, "profile": profile, "sectors": sector_map.SECTORS,
                "reason": "No source gives the company's sector or country: pick them in the report."}
    presence = [p["code"] for p in profile["presence"]]
    return {"profile": profile, **await compute(profile["sector"], profile["country"], presence),
            "sectors": sector_map.SECTORS}


async def dispatch(indicator: str, type: str) -> dict:
    if type != "company":
        return {"error": {"code": "UnsupportedType", "message": f"{_SOURCE} does not support type '{type}'."}}
    return await lookup(indicator)
