"""Annuaire des Entreprises — the French government's company directory (API Recherche
d'entreprises, https://recherche-entreprises.api.gouv.fr: INSEE Sirene + RNE). Free,
no key.

The company is searched by name and only an exact match (legal form ignored,
acronym accepted) is used: the active one first, then the largest (GE, ETI, PME).
Its NAF code (→ sector; NAF shares the NACE divisions), head office, size band and
creation date are returned. Holding and head-office codes (64.20Z, 70.10Z: Sanofi,
Airbus SE…) give no sector, so the threat landscape takes it from another source.
Only French entities are registered here. Context only: no risk verdict.
"""
import httpx

from app.core import company, industry, memo
from app.core import countries as country_codes

_SOURCE = "Annuaire des Entreprises"
_API = "https://recherche-entreprises.api.gouv.fr/search"
_SIZE = {"GE": 0, "ETI": 1, "PME": 2}
# INSEE "tranche d'effectif salarié" → employees
_STAFF = {
    "00": "0", "01": "1–2", "02": "3–5", "03": "6–9", "11": "10–19", "12": "20–49", "21": "50–99",
    "22": "100–199", "31": "200–249", "32": "250–499", "41": "500–999", "42": "1,000–1,999",
    "51": "2,000–4,999", "52": "5,000–9,999", "53": "10,000+",
}


def _names(r: dict) -> list[str]:
    return [n for n in (r.get("nom_raison_sociale"), r.get("nom_complet"), r.get("sigle")) if isinstance(n, str)]


def _pick(results: list[dict], name: str) -> tuple[dict | None, list[dict]]:
    exact = [r for r in results if any(company.same_company(n, name) for n in _names(r))]
    if exact:
        exact.sort(key=lambda r: (r.get("etat_administratif") != "A", _SIZE.get(r.get("categorie_entreprise"), 9),
                                  -(r.get("nombre_etablissements_ouverts") or 0)))
        return exact[0], []
    return None, [{"siren": r.get("siren"), "name": r.get("nom_complet"), "status": r.get("etat_administratif")}
                  for r in results[:5]]


@memo.shared
async def lookup(indicator: str) -> dict:
    parsed = company.parse(indicator)
    query = parsed["name"] or parsed["label"]
    async with httpx.AsyncClient(timeout=20, headers={"User-Agent": company.UA, "Accept": "application/json"}) as client:
        try:
            r = await client.get(_API, params={"q": query, "per_page": 20, "page": 1})
            if err := company.http_error(r, _SOURCE):
                return err
            results = [x for x in r.json().get("results") or [] if isinstance(x, dict)]
        except httpx.RequestError as e:
            return company.request_error(e, _SOURCE)
        except ValueError:
            return {"error": {"code": "InvalidResponse", "message": f"{_SOURCE} returned an invalid response."}}
    hit, candidates = _pick(results, query)
    if not hit:
        return {"found": False, "query": query, "candidates": candidates}
    siege = hit.get("siege") if isinstance(hit.get("siege"), dict) else {}
    naf = hit.get("activite_principale")
    nace = industry.nace(naf)
    finances = hit.get("finances") if isinstance(hit.get("finances"), dict) else {}
    year = max(finances, default=None)
    abroad = siege.get("libelle_pays_etranger")
    return {
        "found": True,
        "exact": bool(parsed["name"]),
        "siren": hit.get("siren"),
        "name": hit.get("nom_complet"),
        "acronym": hit.get("sigle"),
        "status": "active" if hit.get("etat_administratif") == "A" else "ceased",
        "naf": naf,
        "naf_label": nace["label"] if nace else None,
        "section": hit.get("section_activite_principale"),
        "sector": nace["sector"] if nace else None,
        "category": hit.get("categorie_entreprise"),
        "staff": _STAFF.get(str(hit.get("tranche_effectif_salarie") or "")),
        "establishments_open": hit.get("nombre_etablissements_ouverts"),
        "created": hit.get("date_creation"),
        "head_office": {"address": siege.get("adresse"), "city": siege.get("libelle_commune") or siege.get("libelle_commune_etranger"),
                        "country": abroad} if siege else None,
        "country": (country_codes.code(abroad) if abroad else "FR"),
        "revenue": {"year": year, "amount": (finances.get(year) or {}).get("ca")} if year else None,
        "link": f"https://annuaire-entreprises.data.gouv.fr/entreprise/{hit.get('siren')}",
    }


async def dispatch(indicator: str, type: str) -> dict:
    if type != "company":
        return {"error": {"code": "UnsupportedType", "message": f"{_SOURCE} does not support type '{type}'."}}
    return await lookup(indicator)
