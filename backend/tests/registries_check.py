"""National company registries (SEC EDGAR, Companies House, Annuaire des Entreprises),
activity codes → sectors (core/industry.py), country names (core/countries.py) and
the shared-call memo (core/memo.py). No network: HTTP is mocked.

Run from backend/:  .venv/bin/python -m unittest tests/registries_check.py
"""
import asyncio
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core import countries, industry, memo  # noqa: E402
from app.services import annuaire, companieshouse, secedgar  # noqa: E402


def mock_client(routes: dict):
    """httpx.AsyncClient whose GETs answer from `routes` (url prefix → (status, json/text))."""
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        for prefix, (status, body) in routes.items():
            if url.startswith(prefix):
                return httpx.Response(status, json=body) if not isinstance(body, str) else httpx.Response(status, text=body)
        return httpx.Response(404, json={})
    real = httpx.AsyncClient

    def factory(*a, **kw):
        kw.pop("transport", None)
        return real(*a, transport=httpx.MockTransport(handler), **kw)
    return mock.patch.object(httpx, "AsyncClient", factory)


class IndustryTest(unittest.TestCase):
    def test_nace_divisions(self):
        self.assertEqual(industry.nace("30.30Z")["sector"], "Manufacturing")
        self.assertEqual(industry.nace("61.10Z")["sector"], "Technology")
        self.assertEqual(industry.nace("86101")["sector"], "Healthcare")        # UK SIC 2007, 5 digits
        self.assertEqual(industry.nace("21.20Z")["sector"], "Healthcare")
        self.assertEqual(industry.nace("84.11Z")["sector"], "Government & Defense")
        self.assertIsNone(industry.nace("70.10Z")["sector"])                    # head office: no sector
        self.assertIsNone(industry.nace("64.20Z")["sector"])                    # holding
        self.assertIsNone(industry.nace("nonsense"))

    def test_us_sic(self):
        self.assertEqual(industry.us_sic("3571"), "Technology")                 # computers
        self.assertEqual(industry.us_sic("2834"), "Healthcare")                 # pharmaceuticals
        self.assertEqual(industry.us_sic("7372"), "Technology")                 # software
        self.assertEqual(industry.us_sic("6022"), "Financial Services")         # banks
        self.assertEqual(industry.us_sic("4512"), "Transportation")             # airlines
        self.assertEqual(industry.us_sic("4911"), "Energy & Utilities")
        self.assertIsNone(industry.us_sic("6770"))                              # blank check


class CountriesTest(unittest.TestCase):
    def test_names_and_codes(self):
        self.assertEqual(countries.code("GERMANY"), "DE")
        self.assertEqual(countries.code("Russian Federation"), "RU")
        self.assertEqual(countries.code("the Netherlands"), "NL")
        self.assertEqual(countries.code("United Kingdom"), "GB")
        self.assertIsNone(countries.code("Delaware"))
        self.assertEqual(countries.name("es"), "Spain")
        self.assertIn("USA", countries.names("US"))


class SecEdgarTest(unittest.TestCase):
    def setUp(self):
        memo.clear()

    def test_without_contact_it_is_a_missing_key(self):
        with mock.patch.object(secedgar.connectors, "secret", return_value=""):
            r = asyncio.run(secedgar.lookup.uncached("Apple"))
        self.assertEqual(r["error"]["code"], "MissingApiKey")

    def test_exhibit_21_countries(self):
        html = ("<table><tr><td>Name</td><td>Jurisdiction</td></tr>"
                "<tr><td>Apple Operations International Limited</td><td>Ireland</td></tr>"
                "<tr><td>Apple Sales International</td><td>IRELAND</td></tr>"
                "<tr><td>Braeburn Capital, Inc.</td><td>Nevada</td></tr>"
                "<tr><td>Apple Japan</td><td>Japan</td></tr>"
                "<tr><td>Apple (UK) Limited</td><td>England and Wales</td></tr></table>")
        self.assertEqual(secedgar.exhibit_countries(html), {"IE": 2, "GB": 1, "JP": 1, "US": 1})

    def test_lookup(self):
        secedgar._tickers.data, secedgar._tickers.fetched_at = secedgar._parse_tickers(json.dumps({
            "0": {"cik_str": 1000184, "ticker": "SAP", "title": "SAP SE"},
            "1": {"cik_str": 1000184, "ticker": "SAPGF", "title": "SAP SE"},
            "2": {"cik_str": 5, "ticker": "SAPX", "title": "SAP Holdings Corp"},
        })), 1e12
        secedgar._tickers._last_error = None
        sub = {"name": "SAP SE", "sic": "7372", "sicDescription": "Services-Prepackaged Software", "tickers": ["SAP"],
               "exchanges": ["NYSE"], "stateOfIncorporation": "2M", "stateOfIncorporationDescription": "Germany",
               "addresses": {"business": {"city": "WALLDORF", "stateOrCountry": "2M", "stateOrCountryDescription": "Germany"}},
               "filings": {"recent": {"form": ["6-K", "20-F"], "accessionNumber": ["0001-26-1", "0001-26-2"],
                                      "filingDate": ["2026-10-01", "2026-03-01"]}}}
        routes = {
            "https://data.sec.gov/submissions/CIK0001000184.json": (200, sub),
            "https://www.sec.gov/Archives/edgar/data/1000184/0001262/index.json":
                (200, {"directory": {"item": [{"name": "sap-20f.htm"}, {"name": "ex8-1.htm"}]}}),
            "https://www.sec.gov/Archives/edgar/data/1000184/0001262/ex8-1.htm":
                (200, "<table><tr><td>SAP America</td><td>Delaware</td></tr><tr><td>SAP France</td><td>France</td></tr></table>"),
        }
        with mock.patch.object(secedgar.connectors, "secret", return_value="Test SOC soc@example.org"), mock_client(routes):
            r = asyncio.run(secedgar.lookup.uncached("SAP"))
        self.assertTrue(r["found"])
        self.assertEqual((r["cik"], r["sector"], r["hq_country"], r["incorporation_country"]), (1000184, "Technology", "DE", "DE"))
        self.assertEqual(r["subsidiaries"]["form"], "20-F")
        self.assertEqual(r["subsidiaries"]["countries"], {"FR": 1, "US": 1})
        # Another name is never the pick.
        with mock.patch.object(secedgar.connectors, "secret", return_value="Test SOC soc@example.org"):
            r = asyncio.run(secedgar.lookup.uncached("SAP Concur"))
        self.assertFalse(r["found"])


class CompaniesHouseTest(unittest.TestCase):
    def test_exact_active_plc_first(self):
        items = [{"title": "TESCO STORES LIMITED", "company_number": "1", "company_status": "active", "company_type": "ltd"},
                 {"title": "TESCO LIMITED", "company_number": "2", "company_status": "dissolved", "company_type": "ltd"},
                 {"title": "TESCO PLC", "company_number": "445790", "company_status": "active", "company_type": "plc"}]
        profile = {"company_name": "TESCO PLC", "company_status": "active", "type": "plc", "sic_codes": ["47110", "99999"],
                   "registered_office_address": {"locality": "Welwyn Garden City", "country": "England"}}
        api = companieshouse._API
        with mock.patch.object(companieshouse.connectors, "secret", return_value="k"), \
             mock_client({f"{api}/search/companies": (200, {"items": items}), f"{api}/company/445790": (200, profile)}):
            r = asyncio.run(companieshouse.lookup.uncached("Tesco"))
        self.assertEqual((r["number"], r["sector"], r["country"]), ("445790", "Retail & E-Commerce", "GB"))
        self.assertEqual([a["sector"] for a in r["activities"]], ["Retail & E-Commerce", None])   # 99999 dormant

    def test_bad_key(self):
        with mock.patch.object(companieshouse.connectors, "secret", return_value="k"), \
             mock_client({companieshouse._API: (401, {})}):
            r = asyncio.run(companieshouse.lookup.uncached("Tesco"))
        self.assertEqual(r["error"]["code"], "InvalidApiKey")


class AnnuaireTest(unittest.TestCase):
    def test_active_large_exact_match(self):
        results = [
            {"siren": "1", "nom_complet": "SANOFI", "nom_raison_sociale": "SANOFI", "etat_administratif": "C",
             "activite_principale": "74.1J", "categorie_entreprise": None, "siege": {}},
            {"siren": "395030844", "nom_complet": "SANOFI", "nom_raison_sociale": "SANOFI", "etat_administratif": "A",
             "activite_principale": "70.10Z", "categorie_entreprise": "GE", "tranche_effectif_salarie": "53",
             "siege": {"adresse": "46 AVENUE DE LA GRANDE ARMEE 75017 PARIS", "libelle_commune": "PARIS"},
             "finances": {"2023": {"ca": 1}, "2024": {"ca": 2}}},
            {"siren": "2", "nom_complet": "SANOFI WINTHROP INDUSTRIE", "etat_administratif": "A",
             "activite_principale": "21.20Z", "categorie_entreprise": "GE", "siege": {}},
        ]
        with mock_client({annuaire._API: (200, {"results": results})}):
            r = asyncio.run(annuaire.lookup.uncached("Sanofi (Q158205)"))
        self.assertEqual((r["siren"], r["status"], r["sector"], r["country"], r["staff"]), ("395030844", "active", None, "FR", "10,000+"))
        self.assertEqual(r["revenue"], {"year": "2024", "amount": 2})
        with mock_client({annuaire._API: (200, {"results": results})}):
            r = asyncio.run(annuaire.lookup.uncached("Sanofi Pasteur"))
        self.assertFalse(r["found"])


class MemoTest(unittest.TestCase):
    def test_concurrent_calls_share_one_run_and_errors_are_not_kept(self):
        calls = []

        @memo.shared
        async def f(x):
            calls.append(x)
            await asyncio.sleep(0.01)
            return {"error": {"code": "Timeout"}} if x == "bad" else {"x": x}

        async def run():
            memo.clear()
            a, b = await asyncio.gather(f("a"), f("a"))
            await f("a")                     # within the keep window: reused
            await f("bad")
            await f("bad")                   # an error is never reused
            return a, b
        a, b = asyncio.run(run())
        self.assertEqual((a, b), ({"x": "a"}, {"x": "a"}))
        self.assertEqual(calls, ["a", "bad", "bad"])


if __name__ == "__main__":
    unittest.main()
