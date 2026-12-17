"""Lookup tokens (core/quota.py): renewal, carry-over, policies, spending from the UI and
the API, and tokens earned by sharing. No network: the sources are faked.

Run from backend/:  .venv/bin/python -m unittest tests/quota_check.py
"""
import asyncio
import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import httpx
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["LOG_DIR"] = tempfile.mkdtemp()

from app import main  # noqa: E402
from app.core import auth, db, quota  # noqa: E402
from app.services import misp_push  # noqa: E402

H = 3600
DAY = 24 * H
MIDNIGHT = 20_000 * DAY   # a 00:00 UTC
POLICY = {"amount": 3, "period_hours": 24, "carry_hours": 0, "share_reward": 2}


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = MIDNIGHT + 10 * H
        for p in (mock.patch.object(auth, "_DB_PATH", Path(tmp.name) / "users.db"),
                  mock.patch.object(db, "_DB_PATH", Path(tmp.name) / "history.db"),
                  mock.patch.object(quota.time, "time", lambda: self.now)):
            p.start()
            self.addCleanup(p.stop)
        auth.init_db()
        quota.init_db()
        quota.init_db()   # a restart keeps everything
        db.init_db()
        quota.set_policy(POLICY)
        self.admin = auth.get_user(1)
        self.ana = auth.create_user("ana", "password1", "analyst")
        self.leo = auth.create_user("leo", "password1", "reader")

    def spend(self, n=1, user=None):
        for _ in range(n):
            quota.spend(user or self.ana)

    def available(self, user=None):
        return quota.balance(user or self.ana)["available"]

    def fails(self, code, fn):
        with self.assertRaises(HTTPException) as e:
            fn()
        self.assertEqual(e.exception.detail["code"], code)
        return e.exception


class RenewalTest(Base):
    def test_spent_and_renewed_at_midnight_utc(self):
        self.spend(3)
        error = self.fails("NoTokensLeft", self.spend)
        self.assertEqual((error.status_code, error.headers["Retry-After"]), (429, str(14 * H)))
        self.assertEqual(quota.balance(self.ana)["renews_at"], quota._iso(MIDNIGHT + DAY))
        self.now = MIDNIGHT + DAY - 1
        self.assertEqual(self.available(), 0)
        self.now += 1
        self.assertEqual(self.available(), 3)
        self.now += 10 * DAY   # nothing piles up without carry
        self.assertEqual(self.available(), 3)

    def test_carried_for_a_time(self):
        quota.set_policy({**POLICY, "carry_hours": 48})
        self.spend()                       # 2 left of day 0, alive until the end of day 2
        self.now = MIDNIGHT + DAY
        b = quota.balance(self.ana)
        self.assertEqual((b["available"], b["carried"], b["current"]), (5, 2, 3))
        self.assertEqual(b["carried_expire_at"], quota._iso(MIDNIGHT + 3 * DAY))
        self.spend()                       # the carried ones go first
        b = quota.balance(self.ana)
        self.assertEqual((b["carried"], b["current"]), (1, 3))
        self.now = MIDNIGHT + 3 * DAY - 1  # day 0 (1) + day 1 (3) + day 2
        self.assertEqual(self.available(), 7)
        self.now += 1                      # day 0 expired: day 1 + day 2 + day 3
        self.assertEqual(self.available(), 9)
        self.now += 100 * DAY              # away for long: only what is still alive
        self.assertEqual(self.available(), 9)

    def test_extra_tokens_go_last_and_never_expire(self):
        quota.grant(self.ana["id"], 5)
        self.spend(4)
        b = quota.balance(self.ana)
        self.assertEqual((b["current"], b["extra"]), (0, 4))
        self.now += 400 * DAY
        self.assertEqual(self.available(), 7)

    def test_concurrent_lookups_never_overspend(self):
        quota.grant(self.ana["id"], 7)

        def one(_):
            try:
                quota.spend(self.ana)
                return 1
            except HTTPException:
                return 0
        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(one, range(25))), 10)


class PolicyTest(Base):
    def test_user_of_their_own(self):
        other = auth.create_user("eva", "password1", "analyst")
        self.spend(2)
        b = quota.set_user_policy(self.ana["id"], {"amount": 100, "period_hours": 72, "carry_hours": 0})
        self.assertEqual((b["available"], b["custom"], b["renews_at"]), (98, True, quota._iso(MIDNIGHT + 3 * DAY)))
        quota.set_policy({**POLICY, "amount": 10})
        self.assertEqual((self.available(), self.available(other)), (98, 10))
        self.now = MIDNIGHT + 3 * DAY
        self.assertEqual(self.available(), 100)
        b = quota.set_user_policy(self.ana["id"], None)
        self.assertEqual((b["available"], b["custom"], b["period_hours"]), (10, False, 24))

    def test_a_change_applies_at_once_but_not_backwards(self):
        self.spend(2)
        quota.set_policy({**POLICY, "amount": 1})
        self.assertEqual(self.available(), 0)
        quota.set_policy({**POLICY, "carry_hours": 240})
        self.assertEqual(self.available(), 1)
        self.now += 3 * DAY       # 1 + 3 + 3 carried, accrued under these rules…
        quota.set_policy({**POLICY, "amount": 50, "carry_hours": 240})
        self.assertEqual(self.available(), 57)   # …not at 50 a day
        quota.set_policy(POLICY)
        self.assertEqual(self.available(), 3)

    def test_invalid(self):
        for bad in ({"amount": -1}, {"period_hours": 0}, {"carry_hours": -1}, {"share_reward": -1},
                    {"amount": 1.5}, {"amount": True}, {"amount": None}):
            self.fails("InvalidQuota", lambda: quota.set_policy({**POLICY, **bad}))
        for n in (0, -3, quota.GRANT_MAX + 1):
            self.fails("InvalidQuota", lambda: quota.grant(self.ana["id"], n))
        for user in (self.admin, self.leo):
            self.fails("NotMetered", lambda: quota.grant(user["id"], 1))
            self.fails("NotMetered", lambda: quota.set_user_policy(user["id"], POLICY))
        self.fails("UserNotFound", lambda: quota.grant(99, 1))

    def test_deleted_with_the_user(self):
        quota.start_lookup(self.ana, "1.1.1.1", "ip")
        auth.delete_user(self.ana["id"], self.admin["id"])
        with auth._connect() as conn:
            for table in ("quota_accounts", "quota_carried", "started_lookups"):
                self.assertEqual(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)


class FakeSource:
    async def dispatch(self, indicator, type_):
        return {"error": {"code": "NotFound", "message": "x"}}


class ApiTest(Base):
    def setUp(self):
        super().setUp()
        engines = {"a": {"label": "A", "supports": ["ip"], "key": None}, "b": {"label": "B", "supports": ["ip"], "key": None},
                   "off": {"label": "Off", "supports": ["ip"], "key": "X"}}
        for p in (mock.patch.object(main, "current_engines", lambda: engines),
                  mock.patch.object(main, "is_connected", lambda meta: meta["key"] is None),
                  mock.patch.object(main, "_service", lambda e: FakeSource() if e in engines else None)):
            p.start()
            self.addCleanup(p.stop)

    def call(self, user, method, path, body=None):
        """As `user`, with one of their API tokens; returns (status, JSON)."""
        raw, _ = auth.create_token(user["id"], "t", None)

        async def go():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://t",
                                         headers={"Authorization": f"Bearer {raw}"}) as c:
                return await c.request(method, path, json=body)
        r = asyncio.run(go())
        return r.status_code, r.json()

    IP = {"indicator": "1.1.1.1", "type": "ip"}

    def test_ui_lookup_costs_one_token_whatever_the_sources(self):
        status, started = self.call(self.ana, "POST", "/lookup/start", self.IP)
        self.assertEqual((status, self.available()), (200, 2))
        body = {**self.IP, **started}
        for engine in ("a", "b"):
            self.assertEqual(self.call(self.ana, "POST", f"/analyze/{engine}", body)[0], 200)
        self.assertEqual(self.available(), 2)
        # The id is only good for that user, indicator and type, and for a while.
        eva = auth.create_user("eva", "password1", "analyst")
        for user, wrong in ((eva, body), (self.ana, {**body, "indicator": "2.2.2.2"}), (self.ana, {**body, "lookup_id": ""})):
            self.assertEqual(self.call(user, "POST", "/analyze/a", wrong)[0], 409)
        self.now += quota.LOOKUP_TTL
        self.assertEqual(self.call(self.ana, "POST", "/analyze/a", body)[0], 409)
        self.assertEqual(self.available(), 2)

    def test_same_account_for_the_api(self):
        self.assertEqual(self.call(self.ana, "POST", "/lookup", self.IP)[0], 200)
        self.assertEqual(self.call(self.ana, "POST", "/analyze/a", self.IP)[0], 200)
        self.assertEqual(self.available(), 1)
        # Nothing queried, nothing spent.
        self.call(self.ana, "POST", "/analyze/off", self.IP)
        self.assertEqual(self.call(self.ana, "POST", "/lookup", {**self.IP, "type": "x"})[0], 422)
        self.assertEqual(self.call(self.ana, "POST", "/lookup", {**self.IP, "exclude": ["a", "b"]})[1]["queried"], 0)
        self.assertEqual(self.available(), 1)
        self.assertEqual(self.call(self.ana, "POST", "/lookup/start", self.IP)[0], 200)
        for path in ("/lookup", "/lookup/start", "/analyze/a"):
            status, answer = self.call(self.ana, "POST", path, self.IP)
            self.assertEqual((status, answer["detail"]["code"]), (429, "NoTokensLeft"), path)
        self.assertEqual(len(db.list_history()), 1)   # the refused one isn't saved

    def test_admins_have_no_limit(self):
        for _ in range(5):
            self.assertEqual(self.call(self.admin, "POST", "/lookup", self.IP)[0], 200)
        self.assertEqual(self.call(self.admin, "POST", "/lookup/start", self.IP)[0], 200)
        self.assertEqual(self.call(self.admin, "GET", "/quota"), (200, None))

    def test_endpoints_and_roles(self):
        own = f"/users/{self.ana['id']}/quota"
        for method, path, body in (("GET", "/quota/policy", None), ("PUT", "/quota/policy", POLICY), ("PUT", own, POLICY),
                                   ("DELETE", own, None), ("POST", f"{own}/grant", {"amount": 5})):
            self.assertEqual(self.call(self.ana, method, path, body)[0], 403, path)
            self.assertEqual(self.call(self.admin, method, path, body)[0], 200, path)
        self.assertEqual(self.call(self.ana, "GET", "/quota")[1]["extra"], 5)
        listed = {u["username"]: u["quota"] for u in self.call(self.admin, "GET", "/users")[1]}
        self.assertEqual((listed["ana"]["available"], listed["leo"], listed["admin"]), (8, None, None))
        self.assertEqual(self.call(self.admin, "PUT", "/users/99/quota", POLICY)[0], 404)

    def test_sharing_earns_tokens_once(self):
        event = {"instance": "share_1", "uuid": "u", "info": "x", "date": "2026-12-17", "attributes": []}
        result = {"instance_id": "share_1", "event_id": "1", "event_uuid": "u", "attributes": 1}
        for user, repeated, earned in ((self.ana, False, 2), (self.ana, True, 0), (self.admin, False, 0)):
            async def create(*_):
                return {**result, "repeated": repeated}
            with mock.patch.object(misp_push, "create_event", create):
                status, answer = self.call(user, "POST", "/misp/events", event)
            self.assertEqual((status, answer["tokens_earned"]), (201, earned))
            self.assertNotIn("repeated", answer)
        self.assertEqual(quota.balance(self.ana)["extra"], 2)


if __name__ == "__main__":
    unittest.main()
