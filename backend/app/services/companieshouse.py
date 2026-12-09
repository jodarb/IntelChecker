"""Companies House — the UK register of companies
(https://developer.company-information.service.gov.uk). Free with an API key
(COMPANIES_HOUSE_API_KEY).

The company is searched by name and only an exact match (legal form ignored) is
used, the active one first: "Tesco" finds TESCO PLC, never "Tesco Stores Limited".
Its profile gives the SIC 2007 activity codes (→ sector; they share the NACE
divisions), the registered office, the status and the incorporation date. Only UK
entities are registered here, so a foreign company is usually "not found" or found
through its UK subsidiary. Context only: no risk verdict.
"""
import httpx

from app.core import company, connectors, industry, memo

_SOURCE = "Companies House"
KEY = "COMPANIES_HOUSE_API_KEY"
_API = "https://api.company-information.service.gov.uk"
# Codes that say the company does not trade (dormant, non-trading, households).
_NO_ACTIVITY = {"99999", "74990", "98000", "98100", "98200"}
_TYPE_RANK = {"plc": 0, "ltd": 1, "llp": 2}


def _activities(codes: list) -> list[dict]:
    out = []
    for c in codes:
        if not isinstance(c, str):
            continue
        n = industry.nace(c) if c not in _NO_ACTIVITY else None
        out.append({"code": c, "label": n["label"] if n else None, "sector": n["sector"] if n else None})
    return out


def _pick(items: list[dict], name: str) -> tuple[dict | None, list[dict]]:
    exact = [i for i in items if company.same_company(i.get("title"), name)]
    if exact:
        exact.sort(key=lambda i: (i.get("company_status") != "active", _TYPE_RANK.get(i.get("company_type"), 9),
                                  i.get("date_of_creation") or "9999"))
        return exact[0], []
    return None, [{"number": i.get("company_number"), "name": i.get("title"), "status": i.get("company_status")}
                  for i in items[:5]]


@memo.shared
async def lookup(indicator: str) -> dict:
    key = connectors.secret(KEY)
    if not key:
        return {"error": {"code": "MissingApiKey", "message": "Companies House API key is not configured."}}
    parsed = company.parse(indicator)
    query = parsed["name"] or parsed["label"]
    async with httpx.AsyncClient(timeout=20, auth=(key, ""), headers={"User-Agent": company.UA}) as client:
        try:
            r = await client.get(f"{_API}/search/companies", params={"q": query, "items_per_page": 20})
            if r.status_code == 401:
                return {"error": {"code": "InvalidApiKey", "message": "Companies House rejected the API key."}}
            if err := company.http_error(r, _SOURCE):
                return err
            hit, candidates = _pick([i for i in r.json().get("items") or [] if isinstance(i, dict)], query)
            if not hit:
                return {"found": False, "query": query, "candidates": candidates}
            number = hit.get("company_number")
            r = await client.get(f"{_API}/company/{number}")
            if err := company.http_error(r, _SOURCE):
                return err
            p = r.json()
        except httpx.RequestError as e:
            return company.request_error(e, _SOURCE)
        except ValueError:
            return {"error": {"code": "InvalidResponse", "message": f"{_SOURCE} returned an invalid response."}}
    office = p.get("registered_office_address") or {}
    activities = _activities(p.get("sic_codes") or [])
    return {
        "found": True,
        "exact": bool(parsed["name"]),
        "number": number,
        "name": p.get("company_name") or hit.get("title"),
        "status": p.get("company_status"),
        "company_type": p.get("type"),
        "jurisdiction": p.get("jurisdiction"),
        "created": p.get("date_of_creation"),
        "ceased": p.get("date_of_cessation"),
        "activities": activities,
        "sector": next((a["sector"] for a in activities if a["sector"]), None),
        "address": {"city": office.get("locality"), "postcode": office.get("postal_code"),
                    "country": office.get("country")} if office else None,
        "country": "GB",
        "previous_names": [x.get("name") for x in p.get("previous_company_names") or [] if isinstance(x, dict)][:3],
        "insolvency": p.get("has_insolvency_history") is True,
        "link": f"https://find-and-update.company-information.service.gov.uk/company/{number}",
    }


async def dispatch(indicator: str, type: str) -> dict:
    if type != "company":
        return {"error": {"code": "UnsupportedType", "message": f"{_SOURCE} does not support type '{type}'."}}
    return await lookup(indicator)
