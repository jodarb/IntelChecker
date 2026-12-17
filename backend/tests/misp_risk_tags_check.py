"""MISP risk tags: validation and storage (core/connectors.py), matching on attribute and
event tags (services/misp.py) and the resulting verdict. No network: HTTP is mocked.

Run from backend/:  .venv/bin/python -m unittest tests/misp_risk_tags_check.py
"""
import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core import connectors  # noqa: E402
from app.core.verdict import get_engine_subscore  # noqa: E402
from app.services import misp  # noqa: E402

INSTANCE = {"id": "misp_1", "name": "Test", "url": "https://misp.test", "key": "k", "verify_ssl": True}


def lookup(rules, attr_tags=(), event_tags=(), to_ids=False, event_status=200):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/attributes/restSearch":
            return httpx.Response(200, json={"response": {"Attribute": [
                {"id": "1", "event_id": "7", "to_ids": to_ids, "Tag": [{"name": n} for n in attr_tags]}]}})
        return httpx.Response(event_status, json={"Event": {"id": "7", "Tag": [{"name": n} for n in event_tags]}})
    real = httpx.AsyncClient
    factory = lambda **kw: real(transport=httpx.MockTransport(handler))  # noqa: E731
    with mock.patch.object(httpx, "AsyncClient", factory):
        data = asyncio.run(misp.MispEngine({**INSTANCE, "risk_tags": rules}).dispatch("1.2.3.4", "ip"))
    return data["RiskTags"], get_engine_subscore("misp_1", "ip", data)


class MatchTest(unittest.TestCase):
    def test_attribute_and_event(self):
        rules = [{"tag": "apt", "score": 6}, {"tag": "misp-galaxy:threat-actor=*", "score": 8}]
        self.assertEqual(lookup(rules, attr_tags=["APT"])[1], 6)
        tags, score = lookup(rules, attr_tags=["apt"], event_tags=['misp-galaxy:threat-actor="APT28"', "tlp:red"])
        self.assertEqual(score, 8)
        self.assertEqual([(t["scope"], t["score"]) for t in tags], [("event", 8), ("attribute", 6)])

    def test_no_match_keeps_previous_behaviour(self):
        self.assertEqual(lookup([], attr_tags=["apt"]), ([], None))
        self.assertEqual(lookup([{"tag": "apt", "score": 6}], attr_tags=["apt28"]), ([], None))
        self.assertEqual(lookup([], to_ids=True)[1], 9)

    def test_never_lowers_to_ids(self):
        self.assertEqual(lookup([{"tag": "a", "score": 3}], attr_tags=["a"], to_ids=True)[1], 9)
        self.assertEqual(lookup([{"tag": "a", "score": 10}], attr_tags=["a"], to_ids=True)[1], 10)

    def test_unreadable_event(self):
        self.assertEqual(lookup([{"tag": "a", "score": 7}], ["a"], ["a"], event_status=403)[1], 7)

    def test_only_star_is_special(self):
        self.assertTrue(misp._tag_matches("[x]?*", "[X]?abc"))
        self.assertFalse(misp._tag_matches("[x]?", "xa"))
        self.assertFalse(misp._tag_matches("a?", "ab"))


class StoreTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for p in (mock.patch.object(connectors, "_PATH", Path(tmp.name) / "connectors.json"),
                  mock.patch.dict(connectors._cache, {"mtime": None, "data": {}}),
                  mock.patch.object(connectors.config, "MISP_INSTANCES", []),
                  mock.patch.object(connectors.config, "OPENCTI_INSTANCES", [])):
            p.start()
            self.addCleanup(p.stop)

    BASE = {"name": "A", "url": "https://a.test", "key": "secret"}

    def test_roundtrip(self):
        created = connectors.create_instance("misp", {**self.BASE, "risk_tags": [{"tag": " apt ", "score": 7}]})
        self.assertEqual(created["risk_tags"], [{"tag": "apt", "score": 7}])
        self.assertEqual(connectors.get_misp(created["id"])["risk_tags"], created["risk_tags"])
        # Editing something else keeps the list; an empty list clears it.
        self.assertEqual(connectors.update_instance("misp", created["id"], {"name": "B"})["risk_tags"], created["risk_tags"])
        self.assertEqual(connectors.update_instance("misp", created["id"], {"risk_tags": []})["risk_tags"], [])

    def test_default_and_opencti(self):
        self.assertEqual(connectors.create_instance("misp", self.BASE)["risk_tags"], [])
        self.assertNotIn("risk_tags", connectors.create_instance("opencti", self.BASE))

    def test_invalid(self):
        for bad in ("x", [3], [{"tag": "", "score": 5}], [{"tag": "a", "score": 0}], [{"tag": "a", "score": 11}],
                    [{"tag": "a", "score": True}], [{"tag": "a\nb", "score": 5}],
                    [{"tag": "a", "score": 5}, {"tag": "A", "score": 6}], [{"tag": str(i), "score": 5} for i in range(201)]):
            with self.subTest(bad=str(bad)[:40]), self.assertRaises(HTTPException):
                connectors.create_instance("misp", {**self.BASE, "risk_tags": bad})


if __name__ == "__main__":
    unittest.main()
