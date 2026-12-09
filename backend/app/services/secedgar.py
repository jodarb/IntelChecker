"""SEC EDGAR — the US Securities and Exchange Commission's register of the companies
that file with it: every company listed in the US, foreign ones included
(https://www.sec.gov/edgar). Free, no key, but the SEC requires a User-Agent that
names the operator and a contact email (SEC_EDGAR_USER_AGENT on the Connectors
page, e.g. "Acme SOC soc@acme.com") and refuses requests without one; it is never
filled in for you.

The company comes from the SEC's ticker list (company_tickers.json, ~10,000 listed
registrants, downloaded once a day) by exact name, legal form ignored. Its
submissions record gives the SIC industry code (→ sector), the state or country of
incorporation and the business address (→ headquarters country). The subsidiaries
exhibit of the latest annual report (Exhibit 21 of a 10-K, Exhibit 8 of a 20-F)
lists the group's subsidiaries with their jurisdiction: it is read for the
countries where the group has entities, best effort (formats vary). Context only:
no risk verdict.
"""
import html
import json
import re

import httpx

from app.core import company, connectors, industry, memo
from app.core import countries as country_codes
from app.core.feeds import CachedFeed

_SOURCE = "SEC EDGAR"
KEY = "SEC_EDGAR_USER_AGENT"
_TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
_SUBMISSIONS = "https://data.sec.gov/submissions/CIK{cik:010d}.json"
_ARCHIVE = "https://www.sec.gov/Archives/edgar/data/{cik}/{acc}"
_MAX_EXHIBIT = 3_000_000


def user_agent() -> str:
    contact = connectors.secret(KEY).strip()
    return f"IntelChecker/1.0 {contact}" if contact else ""


def _parse_tickers(text: str) -> list[dict]:
    raw = json.loads(text)
    out, seen = [], set()
    for v in (raw.values() if isinstance(raw, dict) else raw):
        if not isinstance(v, dict) or not isinstance(v.get("title"), str):
            continue
        cik = int(v.get("cik_str") or 0)
        if not cik:
            continue
        if cik in seen:
            next(o for o in out if o["cik"] == cik)["tickers"].append(v.get("ticker"))
            continue
        seen.add(cik)
        out.append({"cik": cik, "title": v["title"], "tickers": [v.get("ticker")],
                    "key": company.normalize_name(v["title"])})
    if not out:
        raise ValueError("empty ticker list")
    return out


_tickers = CachedFeed(f"{_SOURCE} (company tickers)", _TICKERS_URL, 24 * 3600, _parse_tickers, timeout=60,
                      persist="sec-company-tickers", rate_limit_status=(429, 403),
                      headers=lambda: {"User-Agent": user_agent()})


def _place_country(code: str | None, description: str | None) -> str | None:
    """EDGAR "stateOrCountry": a US state code, else its own country codes with a description."""
    c = (code or "").strip().upper()
    if c in country_codes.US_STATES:
        return "US"
    return country_codes.code(description)


_TAG = re.compile(r"<[^>]+>")
_CELL = re.compile(r"<t[dh][^>]*>(.*?)</t[dh]>", re.I | re.S)
_STATE_NAMES = {n.casefold() for n in country_codes.US_STATES.values()}


def _jurisdiction(text: str) -> str | None:
    t = re.sub(r"\s+", " ", html.unescape(text)).strip(" .,;:*() ").strip()
    if not t or len(t) > 60:
        return None
    if t.casefold() in _STATE_NAMES:
        return "US"
    c = country_codes.code(t)
    if c:
        return c
    # "Delaware, USA", "England and Wales", "Cayman Islands (BWI)"
    head = re.split(r"[,(/]| and ", t)[0].strip()
    if head.casefold() in _STATE_NAMES:
        return "US"
    return country_codes.code(head) if head != t else None


def exhibit_countries(text: str) -> dict[str, int]:
    """Jurisdiction → subsidiaries, from an Exhibit 21 / 8 (HTML table or plain text)."""
    found: dict[str, int] = {}
    cells = _CELL.findall(text)
    if cells:
        candidates = [_TAG.sub(" ", c) for c in cells]
    else:
        # Plain text: the jurisdiction ends the line ("Apple Operations Limited ...... Ireland").
        plain = _TAG.sub(" ", text)
        candidates = [re.split(r"\s{2,}|\t|\.{3,}| - ", line.strip())[-1] for line in plain.splitlines() if line.strip()]
    for c in candidates:
        if (code := _jurisdiction(c)):
            found[code] = found.get(code, 0) + 1
    return dict(sorted(found.items(), key=lambda kv: (-kv[1], kv[0])))


async def _subsidiaries(client: httpx.AsyncClient, cik: int, recent: dict) -> dict | None:
    forms = recent.get("form") or []
    for i, form in enumerate(forms):
        if form not in ("10-K", "20-F"):
            continue
        acc = (recent.get("accessionNumber") or [None] * len(forms))[i]
        filed = (recent.get("filingDate") or [None] * len(forms))[i]
        if not isinstance(acc, str):
            return None
        base = _ARCHIVE.format(cik=cik, acc=acc.replace("-", ""))
        r = await client.get(f"{base}/index.json")
        if not r.is_success:
            return None
        items = [x.get("name") for x in ((r.json().get("directory") or {}).get("item") or []) if isinstance(x, dict)]
        pattern = re.compile(r"ex(?:hibit)?[-_ ]?0*21" if form == "10-K" else r"ex(?:hibit)?[-_ ]?0*8(?!\d)", re.I)
        doc = next((n for n in items if isinstance(n, str) and pattern.search(n) and n.lower().endswith((".htm", ".html", ".txt"))), None)
        if not doc:
            return {"form": form, "filed": filed, "document": None, "countries": {}}
        r = await client.get(f"{base}/{doc}")
        if not r.is_success:
            return None
        return {"form": form, "filed": filed, "document": f"{base}/{doc}",
                "countries": exhibit_countries(r.text[:_MAX_EXHIBIT])}
    return None


def _pick(entries: list[dict], name: str) -> tuple[dict | None, list[dict]]:
    key = company.normalize_name(name)
    if not key:
        return None, []
    exact = [e for e in entries if e["key"] == key]
    if exact:
        # "SAP" matches "SAP SE" and "SAP Holdings Corp" once legal forms are dropped:
        # the same spelling first, then the shortest name, then the oldest registrant.
        return min(exact, key=lambda e: (e["title"].casefold() != name.casefold(), len(e["title"]), e["cik"])), []
    # "Acme" also starts "Acme Holdings": shown as candidates, never picked.
    near = [e for e in entries if e["key"].startswith(key + " ")][:5]
    return None, [{"cik": e["cik"], "name": e["title"], "tickers": e["tickers"]} for e in near]


@memo.shared
async def lookup(indicator: str) -> dict:
    ua = user_agent()
    if not ua:
        return {"error": {"code": "MissingApiKey",
                          "message": "SEC EDGAR needs a User-Agent with your organisation and a contact email (Connectors page)."}}
    parsed = company.parse(indicator)
    query = parsed["name"] or parsed["label"]
    if err := await _tickers.get():
        return err
    hit, candidates = _pick(_tickers.data, query)
    if not hit:
        return {"found": False, "query": query, "candidates": candidates}
    async with httpx.AsyncClient(timeout=30, headers={"User-Agent": ua, "Accept": "application/json"},
                                 follow_redirects=True) as client:
        try:
            r = await client.get(_SUBMISSIONS.format(cik=hit["cik"]))
            if err := company.http_error(r, _SOURCE):
                return err
            sub = r.json()
            try:
                subs = await _subsidiaries(client, hit["cik"], (sub.get("filings") or {}).get("recent") or {})
            except (httpx.HTTPError, ValueError):
                subs = None   # the exhibit is a bonus: the record stands without it
        except httpx.RequestError as e:
            return company.request_error(e, _SOURCE)
        except ValueError:
            return {"error": {"code": "InvalidResponse", "message": f"{_SOURCE} returned an invalid response."}}
    biz = ((sub.get("addresses") or {}).get("business") or {})
    sic = sub.get("sic") or None
    return {
        "found": True,
        "exact": bool(parsed["name"]),
        "cik": hit["cik"],
        "name": sub.get("name") or hit["title"],
        "tickers": [t for t in sub.get("tickers") or hit["tickers"] if isinstance(t, str)][:6],
        "exchanges": [x for x in sub.get("exchanges") or [] if isinstance(x, str)][:6],
        "sic": sic,
        "sic_description": sub.get("sicDescription") or None,
        "sector": industry.us_sic(sic),
        "entity_type": sub.get("entityType") or None,
        "category": sub.get("category") or None,
        "incorporation": sub.get("stateOfIncorporationDescription") or sub.get("stateOfIncorporation") or None,
        "incorporation_country": _place_country(sub.get("stateOfIncorporation"), sub.get("stateOfIncorporationDescription")),
        "address": {"city": biz.get("city"), "region": biz.get("stateOrCountryDescription")} if biz else None,
        "hq_country": _place_country(biz.get("stateOrCountry"), biz.get("stateOrCountryDescription")),
        "former_names": [f.get("name") for f in sub.get("formerNames") or [] if isinstance(f, dict)][:3],
        "subsidiaries": subs,
        "link": f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={hit['cik']:010d}",
    }


async def dispatch(indicator: str, type: str) -> dict:
    if type != "company":
        return {"error": {"code": "UnsupportedType", "message": f"{_SOURCE} does not support type '{type}'."}}
    return await lookup(indicator)
