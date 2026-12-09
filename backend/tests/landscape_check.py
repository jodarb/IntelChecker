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
            r = asyncio.run(landscape._apt("Healthcare", "ES", "Spain"))
        self.assertEqual(r["consulted"], ["MISP Galaxy", "MITRE ATT&CK"])
        [x] = r["actors"]
        self.assertEqual((x["name"], x["tier"], x["score"], x["origin"]), ("APT-X", "high", 6, "RU"))
        self.assertEqual({e["source"] for e in x["evidence"]}, {"MISP Galaxy", "MITRE ATT&CK"})
        self.assertEqual(x["link"], "https://attack.mitre.org/groups/G9")

    def test_us_is_case_sensitive(self):
        rx = landscape._country_rx(landscape._country_names("US", "United States of America"))
        self.assertTrue(rx.search("victims in the US and Canada"))
        self.assertFalse(rx.search("lets us in"))


class ProfileTest(unittest.TestCase):
    def test_from_wikidata_then_gleif(self):
        wd = {"found": True, "sectors": [], "types": [{"name": "airline"}],
              "presence": [{"country": "Chile", "code": "CL", "via": ["subsidiary"]}, {"country": "Spain", "code": "ES", "via": ["headquarters"]}]}
        p = landscape._profile(wd, {})
        self.assertEqual((p["sector"], p["sector_from"], p["country"], p["country_name"]), ("Transportation", "airline", "ES", "Spain"))
        p = landscape._profile({"found": False}, {"found": True, "legal_address": {"country": "US"}})
        self.assertEqual((p["sector"], p["country"], p["country_name"], p["country_source"]), (None, "US", "United States", "GLEIF"))


if __name__ == "__main__":
    unittest.main()
