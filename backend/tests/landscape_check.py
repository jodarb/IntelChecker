"""Company threat landscape (app/services/landscape.py, app/core/sectors.py).
No network: the ransomware.live dump, the MISP galaxy and MITRE ATT&CK are filled by hand.

Run from backend/:  .venv/bin/python -m unittest tests/landscape_check.py
"""
import asyncio
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core import sectors  # noqa: E402
from app.services import landscape, mitreattack, ransomwarelive  # noqa: E402


def ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")


def victim(group, sector, country, days):
    return {"victim": f"v{days}", "group": group, "sector": sector, "country": country, "discovered": ago(days), "_key": "x"}


def load(feed, data):
    feed.data, feed.size, feed.fetched_at, feed._last_error, feed._disk_checked = data, len(data), time.time(), None, True


class SectorsTest(unittest.TestCase):
    def test_classify_company_industries(self):
        self.assertEqual(sectors.classify(["health care"])[0], "Healthcare")
        self.assertEqual(sectors.classify(["public transport"])[0], "Transportation")
        self.assertEqual(sectors.classify(["unrelated", "bank"]), ("Financial Services", "bank"))
        self.assertEqual(sectors.classify(["sports club"]), (None, None))

    def test_no_false_hits_in_prose(self):
        self.assertFalse(sectors.matches("Energy & Utilities", "a powerful backdoor"))
        self.assertFalse(sectors.matches("Education", "security researchers reported"))
        self.assertTrue(sectors.matches("Healthcare", "targeted hospitals and pharmaceutical companies"))


class RansomwareTest(unittest.TestCase):
    def setUp(self):
        load(ransomwarelive._feed, [
            *[victim("alpha", "Healthcare", "ES", d) for d in (5, 10, 20)],        # 3 in sector+country, active
            *[victim("alpha", "Healthcare", "US", d) for d in range(30, 50)],      # 20 sector elsewhere
            victim("beta", "Healthcare", "ES", 200),                                 # 1, last claim 200 days ago
            victim("gamma", "Healthcare", "ES", 400),                                # outside the 12-month window
            victim("delta", "Technology", "ES", 3),                                  # country only
        ])

    def test_ranking_and_tiers(self):
        r = asyncio.run(landscape._ransomware("Healthcare", "ES"))
        groups = {g["group"]: g for g in r["groups"]}
        self.assertEqual(list(groups), ["alpha", "beta"])           # delta: country only, gamma: too old
        a = groups["alpha"]
        self.assertEqual((a["sector_country"], a["sector"], a["country"]), (3, 23, 3))
        self.assertEqual((a["score"], a["tier"], a["active"]), (11, "high", True))   # 3×3 + 23//10
        b = groups["beta"]
        self.assertEqual((b["score"], b["tier"], b["active"]), (1.5, "low", False))  # 3 points, halved

    def test_country_only_when_no_sector(self):
        r = asyncio.run(landscape._ransomware(None, "ES"))
        self.assertIn("delta", [g["group"] for g in r["groups"]])


class AptTest(unittest.TestCase):
    def setUp(self):
        load(landscape._galaxy, [
            {"name": "APT-X", "aliases": ["Bear X"], "origin": "RU", "victims": ["Spain", "France"], "targets": ["Health"]},
            {"name": "APT-Y", "aliases": [], "origin": "CN", "victims": ["Japan"], "targets": ["Government, Administration"]},
        ])

    def test_sources_merge_by_alias_and_add_up(self):
        groups = [{"name": "Bear X", "aliases": ["Bear X"], "url": "https://attack.mitre.org/groups/G9",
                   "description": "Bear X has targeted hospitals in Spain."},
                  {"name": "Quiet", "aliases": [], "url": None, "description": "Targets the US."}]
        with mock.patch.object(mitreattack, "groups", mock.AsyncMock(return_value=groups)), \
             mock.patch.object(landscape.connectors, "instances", return_value=[]):
            r = asyncio.run(landscape._apt("Healthcare", "ES"))
        self.assertEqual(r["consulted"], ["MISP Galaxy", "MITRE ATT&CK"])
        [x] = r["actors"]
        self.assertEqual((x["name"], x["tier"], x["score"], x["origin"]), ("APT-X", "high", 6, "RU"))
        self.assertEqual({e["source"] for e in x["evidence"]}, {"MISP Galaxy", "MITRE ATT&CK"})
        self.assertEqual(x["link"], "https://attack.mitre.org/groups/G9")

    def test_us_is_case_sensitive(self):
        rx = landscape._country_rx(landscape.countries.names("US"))
        self.assertTrue(rx.search("victims in the US and Canada"))
        self.assertFalse(rx.search("lets us in"))


class ProfileTest(unittest.TestCase):
    def test_from_wikidata_then_gleif(self):
        wd = {"found": True, "sectors": [], "types": [{"name": "airline"}],
              "presence": [{"country": "Chile", "code": "CL", "via": ["subsidiary"]}, {"country": "Spain", "code": "ES", "via": ["headquarters"]}]}
        p = landscape._profile({"wikidata": wd})
        self.assertEqual((p["sector"], p["sector_from"], p["country"], p["country_name"]), ("Transportation", "airline", "ES", "Spain"))
        self.assertEqual([(x["code"], x["sources"]) for x in p["presence"]], [("CL", ["Wikidata"])])
        p = landscape._profile({"wikidata": {"found": False}, "gleif": {"found": True, "legal_address": {"country": "ES"}}})
        self.assertEqual((p["sector"], p["country"], p["country_name"], p["country_source"]), (None, "ES", "Spain", "GLEIF"))

    def test_broader_industry_is_the_last_resort(self):
        wd = {"found": True, "industries": [], "sectors": [], "types": [{"name": "joint-stock company"}],
              "industry_broader": ["financial institution"], "presence": []}
        p = landscape._profile({"wikidata": wd})
        self.assertEqual((p["sector"], p["sector_from"]), ("Financial Services", "financial institution"))

    def test_registry_of_the_home_country_wins_the_sector(self):
        wd = {"found": True, "industries": [{"name": "aerospace industry"}], "sectors": ["aerospace industry"], "types": [],
              "presence": [{"code": "FR", "via": ["headquarters"]}, {"code": "DE", "via": ["subsidiary"]}]}
        fr = {"found": True, "exact": True, "status": "active", "naf": "26.51A", "naf_label": "Manufacture of computer, electronic and optical products",
              "sector": "Technology", "category": "GE", "country": "FR"}
        ch = {"found": True, "exact": True, "status": "active", "company_type": "ltd", "sector": "Professional Services",
              "activities": [{"code": "70100", "label": "x", "sector": "Professional Services"}], "country": "GB"}
        p = landscape._profile({"wikidata": wd, "annuaire": fr, "companieshouse": ch})
        self.assertEqual((p["sector"], p["sector_source"]), ("Technology", "Annuaire des Entreprises"))
        self.assertTrue(p["sector_from"].startswith("NAF 26.51A"))
        # The UK namesake adds no presence: nothing else places the company in the UK.
        self.assertEqual([x["code"] for x in p["presence"]], ["DE"])

    def test_a_small_namesake_never_sets_the_country(self):
        fr = {"found": True, "exact": True, "status": "active", "naf": "81.10Z", "sector": "Professional Services",
              "category": "PME", "country": "FR"}
        p = landscape._profile({"wikidata": {"found": False}, "annuaire": fr})
        self.assertEqual((p["country"], p["sector"]), (None, None))
        p = landscape._profile({"wikidata": {"found": False}, "annuaire": {**fr, "category": "GE"}})
        self.assertEqual((p["country"], p["sector"], p["country_source"]), ("FR", "Professional Services", "Annuaire des Entreprises"))

    def test_sec_and_gleif_presence_with_counts(self):
        sec = {"found": True, "exact": True, "sic": "3571", "sic_description": "Electronic Computers", "sector": "Technology",
               "hq_country": "US", "subsidiaries": {"form": "10-K", "filed": "2026-11-01", "document": None,
                                                    "countries": {"IE": 3, "US": 9, "JP": 1}}}
        gl = {"found": True, "legal_address": {"country": "US"}, "children_countries": {"IE": 2, "GB": 1}}
        p = landscape._profile({"gleif": gl, "secedgar": sec, "opencti:Lab": {"found": True, "sectors": [], "countries": ["JP"]}})
        self.assertEqual((p["country"], p["sector"], p["sector_source"]), ("US", "Technology", "SEC EDGAR"))
        self.assertEqual([(x["code"], x["sources"], x["subsidiaries"]) for x in p["presence"]],
                         [("IE", ["GLEIF", "SEC EDGAR"], 3), ("JP", ["SEC EDGAR", "Lab"], 1), ("GB", ["GLEIF"], 1)])


class PresenceTest(unittest.TestCase):
    def test_ransomware_counts_the_sector_in_presence_countries(self):
        load(ransomwarelive._feed, [
            *[victim("alpha", "Healthcare", "DE", d) for d in (5, 6)],      # sector + presence country
            victim("alpha", "Technology", "DE", 7),                          # presence country, other sector: no
            victim("beta", "Healthcare", "IT", 5),                           # sector, unrelated country: no
        ])
        r = asyncio.run(landscape._ransomware("Healthcare", "ES", ["DE"]))
        [a] = r["groups"]
        self.assertEqual((a["group"], a["sector_presence"], a["presence_countries"], a["score"]), ("alpha", 2, ["DE"], 2))

    def test_apt_presence_counts_only_with_the_sector(self):
        load(landscape._galaxy, [
            {"name": "APT-P", "aliases": [], "origin": "CN", "victims": ["Germany"], "targets": ["Health"]},
            {"name": "APT-Q", "aliases": [], "origin": "RU", "victims": ["Germany"], "targets": ["Energy"]},
        ])
        with mock.patch.object(mitreattack, "groups", mock.AsyncMock(return_value=[])), \
             mock.patch.object(landscape.connectors, "instances", return_value=[]):
            r = asyncio.run(landscape._apt("Healthcare", "ES", ["DE"]))
        by = {a["name"]: a for a in r["actors"]}
        self.assertEqual(by["APT-P"]["score"], 2)                 # sector + a presence country
        self.assertEqual(by["APT-P"]["evidence"][0]["presence"], ["DE"])
        self.assertNotIn("APT-Q", by)                             # presence country alone: nothing


if __name__ == "__main__":
    unittest.main()
