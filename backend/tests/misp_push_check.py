"""Uploading events to MISP: settings (core/connectors.py), the upload itself
(services/misp_push.py), its record (core/db.py), the endpoints' permissions and our own
uploads kept out of the verdict (services/misp.py). No network: a fake MISP answers.

Run from backend/:  .venv/bin/python -m unittest tests/misp_push_check.py
"""
import asyncio
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["LOG_DIR"] = tempfile.mkdtemp()

from app import main  # noqa: E402
from app.core import auth, connectors, db, quota, registry, weights  # noqa: E402
from app.core.verdict import get_engine_subscore  # noqa: E402
from app.services import misp, misp_push  # noqa: E402

UUID = "11111111-2222-4333-8444-555555555555"
REAL_CLIENT = httpx.AsyncClient


class FakeMisp:
    """Just enough of MISP's REST API; keeps the events it creates."""

    def __init__(self):
        self.events, self.calls, self.sync = {}, [], False
        self.drop, self.tags_allowed, self.fail, self.timeout_after_add = set(), True, None, False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, path, request.headers["authorization"]))
        if self.fail:
            return self.fail
        if path == "/events/add":
            ev = body["Event"]
            if ev["uuid"] in self.events:
                return httpx.Response(404, json={"name": "Event already exists"})
            errors = {str(i): {"value": ["Not valid"]} for i, a in enumerate(ev["Attribute"]) if a["value"] in self.drop}
            stored = {**ev, "id": str(len(self.events) + 1),
                      "Attribute": [a for a in ev["Attribute"] if a["value"] not in self.drop],
                      "Tag": ev["Tag"] if self.tags_allowed else []}
            self.events[ev["uuid"]] = stored
            if self.timeout_after_add:
                raise httpx.ReadTimeout("slow")
            return httpx.Response(200, json={"Event": stored, **({"errors": {"Attribute": errors}} if errors else {})})
        if path.startswith("/events/view/"):
            ref = path.rsplit("/", 1)[1]
            ev = self.events.get(ref) or next((e for e in self.events.values() if e["id"] == ref), None)
            return httpx.Response(200, json={"Event": ev}) if ev else httpx.Response(404, json={"message": "Invalid event"})
        if path.startswith("/events/publish/"):
            return httpx.Response(200, json={"saved": True, "success": True})
        if path == "/attributes/restSearch":
            values = body["value"] if isinstance(body["value"], list) else [body["value"]]
            rows = [{**a, "event_id": e["id"], "Event": {"id": e["id"], "uuid": e["uuid"], "info": e["info"]}}
                    for e in self.events.values() for a in e["Attribute"] if a["value"] in values]
            start = body.get("limit", 1000) * (body.get("page", 1) - 1)
            return httpx.Response(200, json={"response": {"Attribute": rows[start:start + body.get("limit", 1000)]}})
        if path == "/users/view/me.json":
            return httpx.Response(200, json={"User": {"email": "a@b.c"}, "Organisation": {"name": "ORG"},
                                             "Role": {"name": "User", "perm_add": True, "perm_publish": False, "perm_tagger": "1",
                                                      "perm_sync": self.sync}})
        return httpx.Response(500)


def attribute(value="1.2.3.4", type="ip-dst", category="Network activity", **kw):
    return {"type": type, "value": value, "category": category, "to_ids": True, "comment": "", "history_id": None, **kw}


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.misp = FakeMisp()
        for p in (mock.patch.object(connectors, "_PATH", Path(tmp.name) / "connectors.json"),
                  mock.patch.dict(connectors._cache, {"mtime": None, "data": {}}),
                  mock.patch.object(connectors.config, "MISP_INSTANCES", []),
                  mock.patch.object(connectors.config, "OPENCTI_INSTANCES", []),
                  mock.patch.object(db, "_DB_PATH", Path(tmp.name) / "history.db"),
                  mock.patch.object(httpx, "AsyncClient",
                                    lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(self.misp)))):
            p.start()
            self.addCleanup(p.stop)
        db.init_db()
        self.inst = connectors.create_instance("share", {
            "name": "Ours", "url": "https://misp.test", "key": "write-key-123456", "tags": ["tlp:amber"]})["id"]
        self.source = connectors.create_instance("misp", {"name": "Ours", "url": "https://misp.test", "key": "read-key"})["id"]

    def request(self, *attributes, **kw):
        return {"instance": self.inst, "uuid": UUID, "info": "Phishing", "date": "2026-12-17",
                "threat_level": 2, "analysis": 0, "tags": ["tlp:amber"],
                "attributes": list(attributes) or [attribute()], **kw}

    def create(self, *attributes, **kw):
        return asyncio.run(misp_push.create_event(self.request(*attributes, **kw), "ana"))

    def fails(self, code, fn):
        with self.assertRaises(HTTPException) as e:
            fn()
        self.assertEqual(e.exception.detail["code"], code)


class SettingsTest(Base):
    def test_destinations_are_not_sources(self):
        self.assertEqual((self.inst, self.source), ("share_1", "misp_1"))
        self.assertEqual([t["id"] for t in misp_push.targets()], ["share_1"])
        self.assertNotIn("share_1", registry.engines())
        self.assertNotIn("share_1", weights._defaults()["engines"])
        self.fails("ShareNotFound", lambda: self.create(instance="misp_1"))
        self.assertEqual(self.misp.calls, [])

    def test_defaults_and_edit(self):
        listed = connectors.list_instances("share")[0]
        self.assertEqual((listed["distribution"], listed["threat_level"], listed["tags"], listed["allow_publish"]),
                         (0, 4, [{"tag": "tlp:amber", "local": False}], False))
        self.assertNotIn("key", listed)
        self.assertNotIn("write-key", json.dumps(misp_push.targets()))
        connectors.update_instance("share", self.inst, {"allow_publish": True})
        self.assertEqual(connectors.get_instance("share", self.inst)["key"], "write-key-123456")
        self.assertEqual(misp_push.targets()[0]["tags"], ["tlp:amber"])

    def test_invalid(self):
        for bad in ({"allow_publish": 1}, {"ids_required": "yes"}, {"distribution": 4}, {"distribution": True}, {"threat_level": 0}):
            self.fails("InvalidShareSettings", lambda: connectors.update_instance("share", self.inst, bad))
        for tags in ("x", [""], ["a\nb"], ["t"] * 201, [{"tag": "a", "local": "no"}], [{"local": True}], [3]):
            self.fails("InvalidMispTags", lambda: connectors.update_instance("share", self.inst, {"tags": tags}))

    def test_a_tag_in_both_lists_is_fixed(self):
        def lists():
            t = misp_push.targets()[0]
            return t["fixed_tags"], t["tags"]
        self.assertEqual(lists(), ([], ["tlp:amber"]))
        connectors.update_instance("share", self.inst, {"fixed_tags": ["TLP:Amber"]})
        self.assertEqual(lists(), (["TLP:Amber"], []))
        connectors.update_instance("share", self.inst, {"tags": ["tlp:amber", "phishing"]})
        self.assertEqual(lists(), (["TLP:Amber"], ["phishing"]))
        self.fails("InvalidMispTags", lambda: connectors.update_instance("share", self.inst, {"fixed_tags": [""]}))

    def test_tag_groups(self):
        tlp = [{"tag": "tlp:green", "local": False}, {"tag": "tlp:amber", "local": True}, "tlp:red"]
        connectors.update_instance("share", self.inst, {
            "fixed_tags": ["tlp:red"],
            "tag_groups": [{"name": "TLP", "required": True, "tags": tlp},
                           {"name": "Kind", "tags": ["phishing", "TLP:green", "malware"]}]})
        target = misp_push.targets()[0]
        # fixed wins over a group, the first group over a later one, a group over the optional tags
        self.assertEqual((target["fixed_tags"], target["tags"]), (["tlp:red"], []))
        self.assertEqual(target["tag_groups"], [{"name": "TLP", "required": True, "tags": ["tlp:green", "tlp:amber"]},
                                                {"name": "Kind", "required": False, "tags": ["phishing", "malware"]}])
        self.assertTrue(connectors.list_instances("share")[0]["tag_groups"][0]["tags"][1]["local"])

    def test_invalid_tag_groups(self):
        for groups in ("x", [3], [{"name": "", "tags": ["a", "b"]}], [{"name": "A", "tags": ["a"]}],
                       [{"name": "A", "required": 1, "tags": ["a", "b"]}],
                       [{"name": "A", "tags": ["a", "b"]}, {"name": "a", "tags": ["c", "d"]}],
                       [{"name": "A", "tags": ["a", "b"]}, {"name": "B", "tags": ["b", "c"]}],
                       [{"name": str(i), "tags": ["a", "b"]} for i in range(21)]):
            self.fails("InvalidTagGroup", lambda: connectors.update_instance("share", self.inst, {"tag_groups": groups}))
        self.fails("InvalidMispTags", lambda: connectors.update_instance("share", self.inst, {"tag_groups": [{"name": "A"}]}))
        connectors.update_instance("share", self.inst, {"tag_groups": [{"name": "A", "tags": ["a", "b"]}]})
        # making one of its two tags fixed leaves the group with a single choice
        self.fails("InvalidTagGroup", lambda: connectors.update_instance("share", self.inst, {"fixed_tags": ["a"]}))

    def test_permissions_of_the_key(self):
        result = asyncio.run(misp_push.check_permissions(self.inst))
        self.assertEqual((result["org"], result["can_add"], result["can_publish"], result["can_tag"]), ("ORG", True, False, True))


class CreateTest(Base):
    def test_created_unpublished_and_recorded(self):
        result = self.create(attribute(history_id=7), attribute("AS13335", "AS"),
                             attribute("cve-2021-44228", "vulnerability", "External analysis"))
        event = self.misp.events[UUID]
        self.assertIs(event["published"], False)
        self.assertEqual([(a["value"], a["to_ids"]) for a in event["Attribute"]],
                         [("1.2.3.4", True), ("13335", False), ("CVE-2021-44228", False)])
        self.assertEqual(self.misp.calls[0], ("POST", "/events/add", "write-key-123456"))
        self.assertEqual((result["event_url"], result["attributes"], result["username"]),
                         ("https://misp.test/events/view/1", 3, "ana"))
        self.assertEqual((result["rejected"], result["missing_tags"]), ([], []))
        for indicator in ("1.2.3.4", "AS13335", "cve-2021-44228"):
            self.assertEqual(len(db.list_misp_exports(indicator)), 1, indicator)
        self.assertEqual(db.list_misp_exports("8.8.8.8"), [])

    def test_partly_rejected(self):
        self.misp.drop, self.misp.tags_allowed = {"5.6.7.8"}, False
        result = self.create(attribute(), attribute("5.6.7.8"))
        self.assertEqual(result["rejected"], [{"type": "ip-dst", "value": "5.6.7.8", "reason": "Not valid"}])
        self.assertEqual((result["missing_tags"], result["attributes"]), (["tlp:amber"], 1))
        self.assertEqual(db.list_misp_exports("5.6.7.8"), [])

    def test_only_the_tags_of_the_destination(self):
        self.fails("MispTagNotAllowed", lambda: self.create(tags=["tlp:amber", "tlp:red"]))
        self.assertEqual(self.misp.calls, [])
        self.create(tags=["TLP:Amber"])
        self.assertEqual(self.misp.events[UUID]["Tag"], [{"name": "tlp:amber", "local": False}])

    def test_one_tag_per_group(self):
        connectors.update_instance("share", self.inst, {"fixed_tags": ["fixed"], "tag_groups": [
            {"name": "TLP", "required": True, "tags": ["tlp:green", {"tag": "tlp:amber", "local": True}]},
            {"name": "Kind", "tags": ["phishing", "malware"]}]})
        self.fails("MispTagGroupRequired", lambda: self.create(tags=[]))
        self.fails("MispTagGroupRequired", lambda: self.create(tags=["phishing"]))
        self.fails("MispTagGroupConflict", lambda: self.create(tags=["tlp:green", "TLP:Amber"]))
        self.assertEqual(self.misp.calls, [])
        self.create(tags=["TLP:AMBER"])
        self.assertEqual(self.misp.events[UUID]["Tag"], [{"name": "fixed", "local": False}, {"name": "tlp:amber", "local": True}])
        self.create(uuid="7d1f1c0e-0000-4000-8000-000000000007", tags=["malware", "tlp:green"])

    def test_distribution_comes_from_the_destination(self):
        connectors.update_instance("share", self.inst, {"distribution": 1})
        self.fails("InvalidMispEvent", lambda: self.create(distribution=0))
        self.assertEqual(self.misp.calls, [])
        self.create()
        self.assertEqual(self.misp.events[UUID]["distribution"], "1")
        self.create(uuid="7d1f1c0e-0000-4000-8000-000000000003", distribution=1)

    def test_ids_optional_or_required(self):
        sent = [attribute(to_ids=False), attribute("evil.example", "domain"), attribute("13335", "AS")]
        flags = lambda uid: [a["to_ids"] for a in self.misp.events[uid]["Attribute"]]  # noqa: E731
        self.assertFalse(misp_push.targets()[0]["ids_required"])
        self.create(*sent)
        self.assertEqual(flags(UUID), [False, True, False])
        connectors.update_instance("share", self.inst, {"ids_required": True})
        self.assertTrue(misp_push.targets()[0]["ids_required"])
        other = "7d1f1c0e-0000-4000-8000-000000000006"
        self.create(*sent, uuid=other)
        self.assertEqual(flags(other), [True, True, False])   # an ASN never carries it

    def test_fixed_tags_are_always_on_the_event(self):
        connectors.update_instance("share", self.inst, {"fixed_tags": ["source:ic", "tlp:green"]})
        self.create(tags=[])
        self.assertEqual(self.misp.events[UUID]["Tag"], [{"name": "source:ic", "local": False}, {"name": "tlp:green", "local": False}])
        other = "7d1f1c0e-0000-4000-8000-000000000001"
        self.create(uuid=other, tags=["tlp:amber", "TLP:GREEN"])   # a fixed one sent too isn't repeated
        self.assertEqual([t["name"] for t in self.misp.events[other]["Tag"]], ["source:ic", "tlp:green", "tlp:amber"])

    def test_missing_fixed_tag_is_reported(self):
        connectors.update_instance("share", self.inst, {"fixed_tags": ["source:ic"]})
        self.misp.tags_allowed = False
        self.assertEqual(self.create(tags=[])["missing_tags"], ["source:ic"])

    def test_local_and_global_tags(self):
        connectors.update_instance("share", self.inst, {
            "fixed_tags": [{"tag": "source:ic", "local": True}, {"tag": "tlp:green"}],
            "tags": [{"tag": "triage", "local": True}, "phishing"]})
        target = misp_push.targets()[0]   # the analyst only gets the names
        self.assertEqual((target["fixed_tags"], target["tags"]), (["source:ic", "tlp:green"], ["triage", "phishing"]))
        self.assertEqual(self.create(tags=["triage", "phishing"])["missing_tags"], [])
        self.assertEqual([(t["name"], t["local"]) for t in self.misp.events[UUID]["Tag"]],
                         [("source:ic", True), ("tlp:green", False), ("triage", True), ("phishing", False)])

    def test_tags_stored_as_names_are_global(self):
        data = json.loads(connectors._PATH.read_text())
        data["share"][0]["tags"] = ["old"]
        connectors._PATH.write_text(json.dumps(data))
        connectors._cache["mtime"] = None
        self.assertEqual(connectors.list_instances("share")[0]["tags"], [{"tag": "old", "local": False}])
        connectors.update_instance("share", self.inst, {"fixed_tags": ["new"]})
        self.assertEqual(connectors.list_instances("share")[0]["tags"], [{"tag": "old", "local": False}])

    def test_local_tags_hidden_from_a_sync_user_are_not_missing(self):
        connectors.update_instance("share", self.inst, {"fixed_tags": [{"tag": "source:ic", "local": True}]})
        self.misp.tags_allowed = False
        self.assertEqual(self.create()["missing_tags"], ["source:ic", "tlp:amber"])
        self.misp.sync = True
        self.assertEqual(self.create(uuid="7d1f1c0e-0000-4000-8000-000000000002")["missing_tags"], ["tlp:amber"])

    def test_retry_after_timeout_does_not_duplicate(self):
        self.misp.timeout_after_add = True
        self.fails("MispTimeout", self.create)
        self.assertEqual(db.list_misp_exports(), [])
        self.misp.timeout_after_add = False
        self.assertEqual(self.create()["event_id"], "1")
        self.assertEqual(self.create()["event_id"], "1")   # sent twice
        self.assertEqual(sum(c[1] == "/events/add" for c in self.misp.calls), 1)
        self.assertEqual(len(db.list_misp_exports()), 1)

    def test_same_event_at_the_same_time(self):
        db.begin_misp_export(self.inst, "Ours", UUID, "Phishing", "ana", [])
        self.fails("MispUploadInProgress", self.create)

    def test_someone_elses_event_is_never_adopted(self):
        self.misp.events[UUID] = {"id": "9", "uuid": UUID, "info": "Phishing", "Attribute": [attribute()]}
        for _ in range(2):
            self.fails("MispRejected", self.create)
        self.assertEqual(db.own_misp_values([UUID]), set())

    def test_refused_key(self):
        self.misp.fail = httpx.Response(403, json={"message": "no"})
        self.fails("MispUnauthorized", self.create)
        self.misp.fail = None
        self.assertEqual(self.create()["event_id"], "1")

    def test_invalid_requests(self):
        for bad in (dict(uuid="x"), dict(info=" "), dict(info="a\nb"), dict(date="17/12/2026"), dict(distribution=4),
                    dict(threat_level=0), dict(analysis=3), dict(attributes=[])):
            self.fails("InvalidMispEvent", lambda: self.create(**bad))
        for a in (attribute("x"), attribute("1.2.3.4", "domain"), attribute("abc", "md5"), attribute(type="comment"),
                  attribute(category="Artifacts dropped"), attribute("a b", "url")):
            self.fails("InvalidMispEvent", lambda: self.create(a))
        self.fails("InvalidMispEvent", lambda: self.create(attribute(), attribute(" 1.2.3.4")))
        self.assertEqual(self.misp.calls, [])

    def test_publish(self):
        export = self.create()["id"]
        self.fails("MispPublishDisabled", lambda: asyncio.run(misp_push.publish(export)))
        connectors.update_instance("share", self.inst, {"allow_publish": True})
        self.assertTrue(asyncio.run(misp_push.publish(export))["published"])
        self.assertEqual(self.misp.calls[-1][1], "/events/publish/1")
        self.fails("MispExportNotFound", lambda: asyncio.run(misp_push.publish(99)))

    def test_events_of_the_misp_that_hold_a_value(self):
        self.create(attribute(), attribute("13335", "AS"))
        self.misp.events["x"] = {"id": "10", "uuid": "x", "info": "Other", "Attribute": [attribute(), attribute("9.9.9.9")]}
        found = asyncio.run(misp_push.find_existing(self.inst, ["1.2.3.4", "9.9.9.9", "AS13335", "8.8.8.8"]))
        self.assertEqual({v: [e["event_id"] for e in events] for v, events in found.items()},
                         {"1.2.3.4": ["10", "1"], "9.9.9.9": ["10"], "AS13335": ["1"]})
        self.assertEqual(found["9.9.9.9"][0], {"event_id": "10", "info": "Other", "url": "https://misp.test/events/view/10"})

    def test_every_page_of_the_search_is_read(self):
        for i in range(1, 6):
            self.misp.events[str(i)] = {"id": str(i), "uuid": str(i), "info": "E", "Attribute": [attribute()]}
        with mock.patch.object(misp_push, "_SEARCH_PAGE", 2):
            self.assertEqual(len(asyncio.run(misp_push.find_existing(self.inst, ["1.2.3.4"]))["1.2.3.4"]), 5)

    def test_already_uploaded(self):
        # Someone else's event on that MISP is not reported, nor is MISP asked.
        self.misp.events["x"] = {"id": "1", "uuid": "x", "info": "Other", "Attribute": [attribute("9.9.9.9")]}
        self.create(attribute(), attribute("13335", "AS"), attribute("2001:db8::1"))
        self.create(uuid="7d1f1c0e-0000-4000-8000-000000000004", info="Second")
        calls = len(self.misp.calls)
        found = misp_push.already_uploaded(self.inst, ["1.2.3.4", "9.9.9.9", "as13335", "2001:DB8:0::1"])
        self.assertEqual(len(self.misp.calls), calls)
        self.assertEqual({v: [e["info"] for e in events] for v, events in found.items()},
                         {"1.2.3.4": ["Second", "Phishing"], "as13335": ["Phishing"], "2001:DB8:0::1": ["Phishing"]})
        event = found["1.2.3.4"][1]
        self.assertEqual((event["event_id"], event["url"], event["username"]),
                         ("2", "https://misp.test/events/view/2", "ana"))

    def test_already_uploaded_is_per_destination_and_only_what_was_created(self):
        other = connectors.create_instance("share", {"name": "B", "url": "https://b.test", "key": "other-key-123456"})["id"]
        self.misp.drop = {"5.6.7.8"}
        self.create(attribute(), attribute("5.6.7.8"))
        self.assertEqual(misp_push.already_uploaded(other, ["1.2.3.4"]), {})
        self.assertEqual(list(misp_push.already_uploaded(self.inst, ["1.2.3.4", "5.6.7.8"])), ["1.2.3.4"])
        self.misp.fail = httpx.Response(403, json={"message": "no"})
        self.fails("MispUnauthorized", lambda: self.create(attribute("6.6.6.6"), uuid="7d1f1c0e-0000-4000-8000-000000000005"))
        self.assertEqual(misp_push.already_uploaded(self.inst, ["6.6.6.6"]), {})


class OwnUploadsTest(Base):
    def test_not_evidence(self):
        self.create()
        data = asyncio.run(misp.engine_for(self.source).dispatch("1.2.3.4", "ip"))
        self.assertEqual((data["Attribute"], len(data["OwnAttribute"])), ([], 1))
        self.assertIsNone(get_engine_subscore(self.source, "ip", data))
        # The same value in someone else's event still counts.
        self.misp.events["x"] = {"id": "2", "uuid": "x", "info": "Other", "Attribute": [attribute()]}
        data = asyncio.run(misp.engine_for(self.source).dispatch("1.2.3.4", "ip"))
        self.assertEqual((len(data["Attribute"]), len(data["OwnAttribute"])), (1, 1))
        self.assertEqual(get_engine_subscore(self.source, "ip", data), 9)


class UsersTest(unittest.TestCase):
    """users.db: the per-analyst permission to share."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = mock.patch.object(auth, "_DB_PATH", Path(tmp.name) / "users.db")
        p.start()
        self.addCleanup(p.stop)

    def test_set_per_analyst(self):
        auth.init_db()
        ana = auth.create_user("ana", "password1", "analyst")
        self.assertIn("share", auth.permissions(ana))
        ana = auth.update_user(ana["id"], 1, can_share=False)
        self.assertEqual(auth.permissions(ana), {"history:read", "analyze", "check"})
        raw, _ = auth.create_token(ana["id"], "t", None)
        self.assertNotIn("share", auth.permissions(auth._user_for_api_token(raw)))
        ana = auth.update_user(ana["id"], 1, role="admin")
        self.assertIn("share", auth.permissions(ana))
        self.assertNotIn("share", auth.permissions(auth.update_user(ana["id"], 1, role="analyst")))   # remembered
        self.assertFalse(auth.create_user("eva", "password1", "analyst", can_share=False)["can_share"])
        self.assertNotIn("share", auth.permissions(auth.create_user("leo", "password1", "reader")))

    def test_existing_database_keeps_its_analysts_sharing(self):
        with sqlite3.connect(auth._DB_PATH) as conn:
            conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT, "
                         "active INTEGER DEFAULT 1, must_change_password INTEGER DEFAULT 0, created_at TEXT, last_login TEXT)")
            conn.execute("INSERT INTO users (username, password_hash, role) VALUES ('old', 'x', 'analyst')")
        conn.close()
        auth.init_db()
        auth.init_db()
        self.assertIn("share", auth.permissions(auth.get_user(1)))


class ApiTest(Base):
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = mock.patch.object(auth, "_DB_PATH", Path(tmp.name) / "users.db")
        p.start()
        self.addCleanup(p.stop)
        auth.init_db()   # creates user 1, whose role call() overrides
        quota.init_db()

    def call(self, role, method, path, can_share=True, **kw):
        user = {"id": 1, "username": "u", "role": role, "auth": "session", "must_change_password": False,
                "can_share": can_share}

        async def go():
            async with REAL_CLIENT(transport=httpx.ASGITransport(app=main.app), base_url="http://t") as c:
                return await c.request(method, path, **kw)
        main.app.dependency_overrides[auth.current_user] = lambda: user
        self.addCleanup(main.app.dependency_overrides.clear)
        return asyncio.run(go())

    def test_roles(self):
        body = self.request()
        self.assertEqual(self.call("reader", "POST", "/misp/events", json=body).status_code, 403)
        self.assertEqual(self.call("reader", "GET", "/misp/targets").status_code, 403)
        self.assertEqual(self.call("analyst", "POST", f"/connectors/share/{self.inst}/check").status_code, 403)
        created = self.call("analyst", "POST", "/misp/events", json=body)
        self.assertEqual(created.status_code, 201, created.text)
        self.assertEqual(self.call("analyst", "POST", f"/misp/events/{created.json()['id']}/publish").status_code, 403)
        self.assertEqual(len(self.call("reader", "GET", "/misp/events", params={"indicator": "1.2.3.4"}).json()), 1)

    def test_analyst_not_allowed_to_share(self):
        for method, path, body in (("GET", "/misp/targets", None), ("POST", "/misp/events", self.request()),
                                   ("POST", "/misp/check", {"instance": self.inst, "values": ["1.2.3.4"]}),
                                   ("POST", "/misp/uploaded", {"instance": self.inst, "values": ["1.2.3.4"]}),
                                   ("POST", "/misp/events/1/publish", None)):
            self.assertEqual(self.call("analyst", method, path, can_share=False, json=body).status_code, 403, path)
        self.assertEqual(self.misp.calls, [])
        self.assertEqual(self.call("analyst", "GET", "/misp/events", can_share=False).status_code, 200)
        self.assertEqual(self.call("admin", "GET", "/misp/targets", can_share=False).status_code, 200)   # analysts only
        self.assertEqual(self.call("reader", "GET", "/misp/targets").status_code, 403)

    def test_history_ids(self):
        ids = [db.save_query(f"1.1.1.{i}", "ip", 8, 5, None, {}, [], "u") for i in range(3)]
        got = self.call("reader", "GET", f"/history?ids={ids[0]},{ids[2]},x").json()
        self.assertEqual({e["id"] for e in got}, {ids[0], ids[2]})
        self.assertEqual(self.call("reader", "GET", "/history?ids=").json(), [])

    def test_history_search(self):
        for i in ("evil.example", "a_b.example", "axb.example", "50%.example"):
            db.save_query(i, "domain", 1, 1, None, {}, [], "u")
        found = lambda q: sorted(e["indicator"] for e in self.call("reader", "GET", "/history", params={"q": q}).json())  # noqa: E731
        self.assertEqual(found("EVIL"), ["evil.example"])
        self.assertEqual((found("a_b"), found("0%")), (["a_b.example"], ["50%.example"]))
        self.assertEqual(found("nothing"), [])

    def test_admin_manages_destinations(self):
        for role in ("analyst", "reader"):
            self.assertEqual(self.call(role, "POST", "/connectors/share", json={}).status_code, 403)
        body = {"name": "Second", "url": "https://two.test", "key": "another-key-9999", "distribution": 1}
        created = self.call("admin", "POST", "/connectors/share", json=body)
        self.assertEqual((created.status_code, created.json()["distribution"]), (201, 1), created.text)
        path = f"/connectors/share/{created.json()['id']}"
        self.assertEqual(self.call("admin", "PATCH", path, json={"tags": [{"tag": "x", "local": True}]}).json()["tags"],
                         [{"tag": "x", "local": True}])
        self.assertEqual(len(self.call("admin", "GET", "/connectors").json()["share"]), 2)
        self.assertEqual(self.call("admin", "GET", f"{path}/reveal").json()["value"], "another-key-9999")
        self.assertEqual(self.call("admin", "DELETE", path).status_code, 204)
        self.assertEqual(len(self.call("analyst", "GET", "/misp/targets").json()), 1)


if __name__ == "__main__":
    unittest.main()
