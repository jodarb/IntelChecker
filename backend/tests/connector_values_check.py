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


if __name__ == "__main__":
    unittest.main()
