"""What the Connectors page accepts as a key (app/core/connectors.py). Offline, on a
temporary connectors.json.
Run from backend/:  .venv/bin/python -m unittest tests/connector_values_check.py
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core import connectors  # noqa: E402

SEC = "SEC_EDGAR_USER_AGENT"


class ConnectorValues(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for p in (mock.patch.object(connectors, "_PATH", Path(tmp.name) / "connectors.json"),
                  mock.patch.dict(connectors._cache, {"mtime": None, "data": {}})):
            p.start()
            self.addCleanup(p.stop)

    def rejected(self, key, value, code):
        with self.assertRaises(HTTPException) as e:
            connectors.set_key(key, value)
        self.assertEqual(e.exception.detail["code"], code)

    def test_sec_contact_with_spaces(self):
        connectors.set_key(SEC, "  Acme SOC soc@acme.com ")
        self.assertEqual(connectors.secret(SEC), "Acme SOC soc@acme.com")
        httpx.Headers({"User-Agent": connectors.secret(SEC)})

    def test_sec_contact_rejects_what_a_header_cannot_carry(self):
        for bad in ("", "   ", "Acme\r\nX-Evil: 1", "Acme\nSOC", "Acme\tSOC", "Compañía soc@acme.com", "a" * 1025, None):
            self.rejected(SEC, bad, "InvalidContact")

    def test_real_keys_still_reject_spaces(self):
        connectors.set_key("SHODAN_API_KEY", "abc123")
        for bad in ("abc 123", "abc\n123", ""):
            self.rejected("SHODAN_API_KEY", bad, "InvalidSecret")

    def picus(self):
        return next(k for k in connectors.list_keys() if k["key"] == "PICUS_REFRESH_TOKEN")

    def test_picus_region_is_a_choice_of_the_token_row(self):
        keys = [k["key"] for k in connectors.list_keys()]
        self.assertNotIn("PICUS_API_URL", keys)
        with mock.patch.dict("os.environ", {"PICUS_API_URL": ""}):
            self.assertEqual(self.picus()["choice"]["selected"], "global")
            connectors.set_key("PICUS_API_URL", "eu")
            self.assertEqual(connectors.secret("PICUS_API_URL"), "https://api.eu.picussecurity.com")
            self.assertEqual(self.picus()["choice"]["selected"], "eu")
            connectors.set_key("PICUS_API_URL", "https://api.picussecurity.com")
            self.assertEqual(self.picus()["choice"]["selected"], "global")
        for bad in ("", "us", "https://evil.example.com", None):
            self.rejected("PICUS_API_URL", bad, "InvalidChoice")

    def test_picus_region_from_env_not_in_the_list(self):
        with mock.patch.dict("os.environ", {"PICUS_API_URL": "api.eu.picussecurity.com/"}):
            self.assertEqual(self.picus()["choice"]["selected"], "eu")
        with mock.patch.dict("os.environ", {"PICUS_API_URL": "picus.internal:8443"}):
            choice = self.picus()["choice"]
            self.assertIsNone(choice["selected"])
            self.assertEqual(choice["custom"], "https://picus.internal:8443")


if __name__ == "__main__":
    unittest.main()
