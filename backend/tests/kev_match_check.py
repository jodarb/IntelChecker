"""CISA KEV batch match for the threat actor's CVE table (app/services/cisakev.match,
GET /cve/kev). No network: the catalog is loaded into the cached feed by hand.

Run from backend/:  .venv/bin/python -m unittest tests/kev_match_check.py
"""
import asyncio
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.services import cisakev  # noqa: E402

CATALOG = {
    "version": "2026.12.01",
    "released": "2026-12-01",
    "items": {
        "CVE-2023-4966": {"cveID": "CVE-2023-4966", "vulnerabilityName": "Citrix Bleed", "vendorProject": "Citrix",
                          "product": "NetScaler", "dateAdded": "2023-10-18", "dueDate": "2023-11-08",
                          "knownRansomwareCampaignUse": "Known"},
        "CVE-2021-44228": {"cveID": "CVE-2021-44228", "vulnerabilityName": "Log4Shell", "dateAdded": "2021-12-10",
                           "knownRansomwareCampaignUse": "Unknown"},
    },
}


class KevMatchTest(unittest.TestCase):
    def setUp(self):
        feed = cisakev._feed
        feed.data, feed.size, feed.fetched_at, feed._last_error = CATALOG, 2, time.time(), None
        feed._disk_checked = True

    def test_listed_only_with_fields(self):
        r = asyncio.run(cisakev.match(["cve-2023-4966", "CVE-2099-0001", "not a cve", "CVE-2021-44228"]))
        self.assertEqual(sorted(r["listed"]), ["CVE-2021-44228", "CVE-2023-4966"])
        bleed = r["listed"]["CVE-2023-4966"]
        self.assertEqual((bleed["date_added"], bleed["ransomware"], bleed["name"]), ("2023-10-18", "Known", "Citrix Bleed"))
        self.assertIn("CVE-2023-4966", bleed["link"])
        self.assertEqual((r["catalog_version"], r["catalog_size"]), ("2026.12.01", 2))

    def test_capped(self):
        r = asyncio.run(cisakev.match(["CVE-2099-0001"] * cisakev.MATCH_MAX + ["CVE-2023-4966"]))
        self.assertEqual(r["listed"], {})

    def test_feed_error_is_returned(self):
        feed = cisakev._feed
        feed.data, feed._last_error, feed._failed_at = None, {"code": "NetworkError", "message": "x"}, time.time()
        feed.retry_after = 3600
        try:
            r = asyncio.run(cisakev.match(["CVE-2023-4966"]))
            self.assertEqual(r["error"]["code"], "NetworkError")
        finally:
            feed.retry_after = 0


if __name__ == "__main__":
    unittest.main()
