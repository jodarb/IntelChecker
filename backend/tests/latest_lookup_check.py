"""POST /history/latest: the earlier lookup offered before running another. No network.

Run from backend/:  .venv/bin/python -m unittest tests/latest_lookup_check.py
"""
import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["LOG_DIR"] = tempfile.mkdtemp()

from app import main  # noqa: E402
from app.core import auth, db, quota, settings  # noqa: E402

OK = {"data": {"error": {"code": "NotFound"}}, "error": None}       # answered: it has nothing
FAILED = {"data": {"error": {"code": "Timeout"}}, "error": None}
DOWN = {"data": None, "error": "backend down"}
NO_KEY = {"data": {"error": {"code": "MissingApiKey"}}, "error": None}
NEEDS_DOMAIN = {"data": {"error": {"code": "NeedsDomain"}}, "error": None}
ENGINES = {e: {"label": e, "supports": ["ip", "url", "company"], "connected": True} for e in ("a", "b", "c", "d")}


class LatestLookup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for p in (mock.patch.object(auth, "_DB_PATH", Path(tmp.name) / "users.db"),
                  mock.patch.object(db, "_DB_PATH", Path(tmp.name) / "history.db"),
                  mock.patch.object(settings, "_PATH", Path(tmp.name) / "settings.json"),
                  mock.patch.object(main, "current_engines", lambda: ENGINES)):
            p.start()
            self.addCleanup(p.stop)
        auth.init_db()
        quota.init_db()
        db.init_db()
        db.init_db()   # a restart keeps everything

    def save(self, indicator="1.2.3.4", type_="ip", hours_ago=0.0, results=None, **kw):
        results = results or {"a": OK, "b": OK, "c": OK, "d": FAILED}
        entry_id = db.save_query(indicator, type_, 8, 7, "confirmed_malicious", results, {}, kw.get("user", "ana"))
        with db._connect() as conn:
            conn.execute("UPDATE history SET timestamp = datetime('now', ?) WHERE id = ?",
                         (f"-{int(hours_ago * 3600)} seconds", entry_id))
        return entry_id

    def latest(self, indicator="1.2.3.4", type_="ip", hours=24):
        req = main.LatestLookupsRequest(artifacts=[{"indicator": indicator, "type": type_}], hours=hours)
        return main.latest_lookups(req)[0]

    def test_returns_the_newest_one_in_the_window(self):
        self.save(hours_ago=5)
        newest = self.save(hours_ago=2, user="leo")
        found = self.latest()
        self.assertEqual((found["id"], found["username"], found["score"], found["knowledge_score"]), (newest, "leo", 8, 7))
        self.assertEqual((found["responded"], found["queried"]), (3, 4))
        self.assertAlmostEqual(found["age_seconds"], 7200, delta=5)
        self.assertNotIn("results", found)
        self.assertIsNone(self.latest(hours=1))

    def test_window_and_freshness_set_by_the_admin(self):
        self.save(hours_ago=40 * 24)
        self.assertIsNone(self.latest(hours=None))                  # 30 days by default
        settings.save({"notice_hours": 60 * 24, "fresh_hours": 24})
        self.assertIs(self.latest(hours=None)["fresh"], False)
        settings.save({"notice_hours": 60 * 24, "fresh_hours": 50 * 24})
        self.assertIs(self.latest(hours=None)["fresh"], True)
        settings.save({"notice_hours": 0, "fresh_hours": 24})       # off, but not for who asks for a window
        self.assertIsNone(self.latest(hours=None))
        self.assertIsNotNone(self.latest(hours=60 * 24))

    def test_settings_are_validated_and_survive_a_damaged_file(self):
        for bad in (-1, 8761, True, "24", None):
            with self.assertRaises(main.HTTPException):
                settings.save({"notice_hours": bad, "fresh_hours": 24})
        for text in ("{", "[]", '{"notice_hours": -5}'):
            settings._PATH.write_text(text)
            self.assertEqual(settings.get(), settings.DEFAULTS)

    def test_type_and_case(self):
        self.save("Example.com", "ip")
        self.save("http://x.test/AbC", "url")
        self.assertIsNotNone(self.latest("example.COM"))
        self.assertIsNone(self.latest("example.com", "url"))
        self.assertIsNotNone(self.latest("http://x.test/AbC", "url"))
        self.assertIsNone(self.latest("http://x.test/abc", "url"))

    def test_incomplete_lookups_do_not_count(self):
        good = self.save(hours_ago=3)
        self.save(hours_ago=2, results={"a": OK})                                  # only one source asked
        self.save(hours_ago=1, results={"a": OK, "b": FAILED, "c": FAILED, "d": DOWN})
        self.save(results={"a": OK, "b": NO_KEY, "c": NO_KEY, "d": NO_KEY})
        self.assertEqual(self.latest()["id"], good)

    def test_company_is_unscored_and_sources_needing_a_domain_are_no_failure(self):
        self.save("Acme", "company", results={"a": OK, "b": NEEDS_DOMAIN, "c": NEEDS_DOMAIN, "d": FAILED})
        found = self.latest("Acme", "company")
        self.assertEqual((found["score"], found["knowledge_score"], found["quadrant"]), (None, None, None))
        self.save("Beta", "company", results={e: NEEDS_DOMAIN for e in ENGINES})   # nobody answered
        self.assertIsNone(self.latest("Beta", "company"))

    def test_endpoint(self):
        self.save("2.2.2.2")
        auth.create_user("leo", "password1", "reader")
        body = {"artifacts": [{"indicator": i, "type": "ip"} for i in ("1.1.1.1", "2.2.2.2")]}

        forbidden, saved = [], []

        async def run():
            transport = httpx.ASGITransport(app=main.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
                anonymous = await c.post("/history/latest", json=body)
                main.app.dependency_overrides[auth.current_user] = lambda: {**auth.get_user(2), "auth": "session"}
                try:
                    ok = await c.post("/history/latest", json=body)
                    too_many = await c.post("/history/latest", json={"artifacts": body["artifacts"] * 101})
                    forbidden.append(await c.get("/settings"))
                    forbidden.append(await c.put("/settings", json=settings.DEFAULTS))
                    main.app.dependency_overrides[auth.current_user] = lambda: {**auth.get_user(1), "auth": "session"}
                    saved.append(await c.put("/settings", json={"notice_hours": 48, "fresh_hours": 5}))
                    saved.append(await c.get("/settings"))
                    bad_window = await c.post("/history/latest", json={**body, "hours": 0})
                finally:
                    main.app.dependency_overrides.clear()
            return anonymous, ok, too_many, bad_window

        anonymous, ok, too_many, bad_window = asyncio.run(run())
        self.assertEqual([r.status_code for r in (anonymous, ok, too_many, bad_window)], [401, 200, 422, 422])
        self.assertEqual([r.status_code for r in forbidden], [403, 403])
        self.assertEqual([r.json() for r in saved], [{"notice_hours": 48, "fresh_hours": 5}] * 2)
        self.assertEqual([e and e["indicator"] for e in ok.json()], [None, "2.2.2.2"])


if __name__ == "__main__":
    unittest.main()
