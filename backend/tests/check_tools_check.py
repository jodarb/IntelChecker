"""Check tab: groups and tools (core/checks.py), the four tools (services/checktools/) against
fake APIs, the history of checks (core/db.py) and who can use what (main.py).
No network: each fake answers like the real API.

Run from backend/:  .venv/bin/python -m unittest tests/check_tools_check.py
"""
import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs

import httpx
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["LOG_DIR"] = tempfile.mkdtemp()

from app import main  # noqa: E402
from app.core import auth, checks, db  # noqa: E402
from app.services.checktools import akamai, common, crowdstrike, defender, imperva  # noqa: E402

REAL_CLIENT = httpx.AsyncClient
SHA256 = "a" * 64
ADMIN = {"id": 1, "username": "root", "role": "admin", "auth": "session", "can_share": True}
ANNA = {"id": 2, "username": "anna", "role": "analyst", "auth": "session", "can_share": True}
BOB = {"id": 3, "username": "bob", "role": "analyst", "auth": "session", "can_share": True}

CS = {"type": "crowdstrike", "name": "Falcon", "settings": {"client_id": "0" * 32},
      "secrets": {"client_secret": "s3cr3t-value-1234"}}
MDE = {"type": "defender", "name": "MDE", "settings": {"tenant_id": "11111111-2222-3333-4444-555555555555",
                                                       "client_id": "11111111-2222-3333-4444-666666666666"},
       "secrets": {"client_secret": "app-secret-abcdefgh"}}
AK = {"type": "akamai", "name": "Edge", "settings": {"host": "akab-abc-123.luna.akamaiapis.net"},
      "secrets": {"client_token": "ct", "client_secret": "cs", "access_token": "at"}}
IMP = {"type": "imperva", "name": "WAF", "settings": {"api_id": "12345", "account_id": "999"},
       "secrets": {"api_key": "imperva-key-0000"}}


def run(coro):
    return asyncio.run(coro)


def fake(handler):
    """common.client() answering with `handler(request)`."""
    return mock.patch.object(common, "client", lambda timeout=20: REAL_CLIENT(transport=httpx.MockTransport(handler)))


def cfg(spec: dict, tool_id="tool_x") -> dict:
    module = {"crowdstrike": crowdstrike, "defender": defender, "akamai": akamai, "imperva": imperva}[spec["type"]]
    defaults = {f["name"]: f.get("default") for f in module.FIELDS if f["kind"] != "secret"}
    return {**defaults, **spec["settings"], **spec["secrets"], "id": tool_id}


class Base(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(checks, "_PATH", tmp / "checks.json"),
                        mock.patch.object(db, "_DB_PATH", tmp / "history.db"),
                        mock.patch.object(auth, "list_users", lambda: [{"id": u["id"], "username": u["username"]}
                                                                       for u in (ADMIN, ANNA, BOB)])]
        for p in self.patches:
            p.start()
        checks._cache.update(mtime=None, data={})
        db.init_db()
        for t in (crowdstrike._tokens, defender._tokens):
            t._tokens.clear()

    def tearDown(self):
        for p in self.patches:
            p.stop()


class StoreTest(Base):
    def test_groups_tools_and_visibility(self):
        g = checks.create_group({"name": "ACME", "kind": "client", "members": [2]})
        with self.assertRaises(HTTPException) as e:
            checks.create_group({"name": "acme"})
        self.assertEqual(e.exception.detail["code"], "CheckGroupExists")
        with self.assertRaises(HTTPException):
            checks.create_group({"name": "X", "kind": "planet"})

        with self.assertRaises(HTTPException) as e:   # the secret is required
            checks.create_tool(g["id"], {**CS, "secrets": {}})
        self.assertEqual(e.exception.detail["code"], "InvalidCheckSecret")
        with self.assertRaises(HTTPException) as e:   # not a Falcon client id
            checks.create_tool(g["id"], {**CS, "settings": {"client_id": "nope"}})
        self.assertEqual(e.exception.detail["code"], "InvalidCheckSetting")

        tool = checks.create_tool(g["id"], CS)
        self.assertEqual(tool["settings"]["base_url"], crowdstrike.CLOUDS[0])   # the default
        self.assertEqual(tool["secrets"], {"client_secret": "1234"})            # only a hint
        # Editing without the secret keeps it.
        _, after = checks.update_tool(tool["id"], {"name": "Falcon EU", "settings": {"base_url": crowdstrike.CLOUDS[2]}})
        self.assertEqual(checks.get_tool(tool["id"])[1]["cfg"]["client_secret"], "s3cr3t-value-1234")
        self.assertEqual(after["settings"]["base_url"], crowdstrike.CLOUDS[2])

        # Members see their groups and only the enabled tools, never settings or secrets.
        seen = checks.list_groups(ANNA)
        self.assertEqual([x["name"] for x in seen], ["ACME"])
        self.assertNotIn("settings", seen[0]["tools"][0])
        self.assertNotIn("members", seen[0])
        self.assertEqual(checks.list_groups(BOB), [])
        self.assertEqual(len(checks.list_groups(ADMIN)), 1)
        checks.update_tool(tool["id"], {"enabled": False})
        self.assertEqual(checks.list_groups(ANNA)[0]["tools"], [])
        self.assertEqual(len(checks.list_groups(ADMIN)[0]["tools"]), 1)

        # The file holds the secret, readable only by its owner.
        self.assertEqual(checks._PATH.stat().st_mode & 0o777, 0o600)

    def test_outcome(self):
        self.assertEqual(checks.outcome({"error": {"code": "NotApplicable"}}), "na")
        self.assertEqual(checks.outcome({"error": {"code": "CheckTimeout"}}), "error")
        self.assertEqual(checks.outcome({"sections": [{"kind": "seen", "status": "none"}]}), "none")
        self.assertEqual(checks.outcome({"sections": [
            {"kind": "policy", "status": "found", "items": [{"effect": "detect"}, {"effect": "block"}]},
            {"kind": "seen", "status": "found", "items": []},
            {"kind": "alerts", "status": "error"}]}), "seen,block,partial")

    def test_artifacts(self):
        self.assertEqual(common.artifact("https://Evil.example.com/x?a=1", "url")["host"], "evil.example.com")
        self.assertEqual(common.artifact("http://10.0.0.1/a", "url")["kind"], "ipv4")
        self.assertEqual(common.artifact("A" * 40, "hash")["kind"], "sha1")
        for value, type_ in (("1.2.3", "ip"), ("zz" * 32, "hash"), ("http://a/\"x", "url"), ("-bad-", "domain")):
            with self.assertRaises(common.ToolError):
                common.artifact(value, type_)
        self.assertTrue(common.ip_in("10.1.2.3", "10.0.0.0/8"))
        self.assertTrue(common.ip_in("10.1.2.3", "10.1.2.1-10.1.2.9"))
        self.assertFalse(common.ip_in("10.1.2.3", "2001:db8::/32"))


class CrowdStrikeTest(Base):
    def handler(self, request: httpx.Request) -> httpx.Response:
        path, q = request.url.path, parse_qs(request.url.query.decode())
        self.calls.append(path)
        if path == "/oauth2/token":
            return httpx.Response(201, json={"access_token": "tok", "expires_in": 1799})
        assert request.headers["authorization"] == "Bearer tok"
        if path == "/indicators/aggregates/devices-count/v1":
            return httpx.Response(200, json={"resources": [{"id": q["value"][0], "device_count": 2}]})
        if path == "/indicators/queries/devices/v1":
            return httpx.Response(200, json={"resources": ["d1", "d2"]})
        if path == "/devices/entities/devices/v2":
            return httpx.Response(403, json={"errors": [{"message": "access denied"}]})   # no Hosts: Read
        if path == "/iocs/combined/indicator/v1":
            assert q["filter"] == [f"type:'sha256'+value:'{SHA256}'"]
            return httpx.Response(200, json={"resources": [{"value": SHA256, "action": "prevent", "severity": "high",
                                                            "applied_globally": True, "platforms": ["windows"]}]})
        if path == "/alerts/queries/alerts/v2":
            return httpx.Response(403, json={"errors": [{"message": "access denied"}]})
        return httpx.Response(404)

    def test_hash(self):
        self.calls = []
        with fake(self.handler):
            result = run(crowdstrike.check(cfg(CS), SHA256.upper(), "hash"))
        seen, policy, alerts = result["sections"]
        self.assertEqual((seen["count"], [i["name"] for i in seen["items"]]), (2, ["d1", "d2"]))  # ids without Hosts: Read
        self.assertEqual(policy["items"][0]["effect"], "block")
        self.assertEqual((alerts["status"], alerts["error"]["code"]), ("error", "CheckForbidden"))
        self.assertEqual(checks.outcome(result), "seen,block,partial")
        # The token is reused.
        with fake(self.handler):
            run(crowdstrike.check(cfg(CS), SHA256, "hash"))
        self.assertEqual(self.calls.count("/oauth2/token"), 1)

    def test_sha1(self):
        # Falcon has no SHA-1 IOCs: only the token is asked for.
        self.calls = []
        with fake(self.handler):
            result = run(crowdstrike.check(cfg(CS), "b" * 40, "hash"))
        self.assertEqual([s["note"] for s in result["sections"]], ["HashTypeUnsupported"] * 2)
        self.assertEqual(self.calls, ["/oauth2/token"])

    def test_bad_client(self):
        with fake(lambda r: httpx.Response(401, json={"errors": [{"message": "access denied, invalid bearer token"}]})):
            result = run(checks.run_tool({"type": "crowdstrike", "id": "t", "cfg": cfg(CS)}, "8.8.8.8", "ip"))
        self.assertEqual(result["error"]["code"], "CheckAuthFailed")


class DefenderTest(Base):
    def test_kql(self):
        q = defender.kql(common.artifact(SHA256, "hash"), 7)
        self.assertIn(f'let v = "{SHA256}"', q)
        self.assertIn("SHA256 =~ v", q)
        self.assertIn("ago(7d)", q)
        self.assertIn("RemoteIP == v", defender.kql(common.artifact("1.2.3.4", "ip"), 30))
        q = defender.kql(common.artifact("https://evil.example.com/a", "url"), 30)
        self.assertIn('let v = "evil.example.com"', q)
        self.assertIn("RemoteUrl has v", q)

    def test_documented_kql(self):
        # The Docs page shows the queries word for word (frontend/src/i18n/docs/checkQueries.ts).
        import re
        src = (Path(__file__).resolve().parents[2] / "frontend/src/i18n/docs/checkQueries.ts").read_text()
        doc = {k: v.replace("\\\\", "\\") for k, v in re.findall(r"(KQL_\w+): `([^`]*)`", src)}
        for key, value, type_, placeholder in (("KQL_HASH", SHA256, "hash", "<hash>"), ("KQL_IP", "203.0.113.9", "ip", "<ip>"),
                                                ("KQL_DOMAIN", "evil.example.com", "domain", "<domain>")):
            q = defender.kql(common.artifact(value, type_), 7).replace(value, placeholder).replace("ago(7d)", "ago(<N>d)")
            self.assertEqual(doc[key], q, key)

    def test_check(self):
        def handler(request):
            if request.url.host == "login.microsoftonline.com":
                return httpx.Response(200, json={"access_token": "tok", "expires_in": 3599})
            if request.url.path == "/api/advancedqueries/run":
                return httpx.Response(200, json={"Results": [
                    {"DeviceName": "pc-1", "Events": 4, "FirstSeen": "2026-12-01T00:00:00Z",
                     "LastSeen": "2026-12-20T00:00:00Z", "Actions": ["ConnectionSuccess"]}]})
            if request.url.path == "/api/indicators":
                assert "indicatorValue eq 'https://evil.example.com/a'" in request.url.params["$filter"]
                return httpx.Response(200, json={"value": [{"indicatorValue": "evil.example.com", "action": "AlertAndBlock",
                                                            "indicatorType": "DomainName", "title": "C2"}]})
            return httpx.Response(404)
        with fake(handler):
            result = run(defender.check(cfg(MDE), "https://evil.example.com/a", "url"))
        seen, policy = result["sections"]
        self.assertEqual((seen["items"][0]["name"], seen["note"]), ("pc-1", "UrlByHost"))
        self.assertEqual(policy["items"][0]["effect"], "block")

    def test_bad_secret(self):
        with fake(lambda r: httpx.Response(401, json={"error": "invalid_client",
                                                      "error_description": "AADSTS7000215: Invalid client secret.\r\nTrace ID: x"})):
            result = run(checks.run_tool({"type": "defender", "id": "t", "cfg": cfg(MDE)}, "1.2.3.4", "ip"))
        self.assertEqual(result["error"]["code"], "CheckAuthFailed")


class AkamaiTest(Base):
    def test_signing_key(self):
        # Akamai's edgegrid-python test data: sign_key_test.
        secret, ts = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=", "20140321T19:34:21+0000"
        header = akamai.sign({"client_token": "c", "access_token": "a", "client_secret": secret, "host": "h"},
                             "GET", "/", timestamp=ts, nonce="n")
        self.assertTrue(header.startswith(f"EG1-HMAC-SHA256 client_token=c;access_token=a;timestamp={ts};nonce=n;signature="))
        import base64, hashlib, hmac
        self.assertEqual(base64.b64encode(hmac.new(secret.encode(), ts.encode(), hashlib.sha256).digest()).decode(),
                         "znsRMDBRqTXGJ7Ojip3/h2FGPu3LuoMYWgv9PKEnE/o=")

    def handler(self, request):
        assert request.headers["authorization"].startswith("EG1-HMAC-SHA256 client_token=ct;access_token=at;")
        if request.url.path == "/network-list/v2/network-lists":
            return httpx.Response(200, json={"networkLists": [
                {"name": "WAF blocklist", "uniqueId": "1-AB", "list": ["203.0.113.0/24"], "productionActivationStatus": "ACTIVE"},
                {"name": "Partners", "uniqueId": "2-CD", "list": ["198.51.100.7"]}]})
        if request.url.path == "/papi/v1/search/find-by-value":
            assert json.loads(request.content) == {"hostname": "www.example.com"}
            return httpx.Response(200, json={"versions": {"items": [
                {"propertyName": "www", "propertyId": "prp_1", "propertyVersion": 3, "productionStatus": "ACTIVE"}]}})
        return httpx.Response(404)

    def test_check(self):
        with fake(self.handler):
            ip = run(akamai.check(cfg(AK), "203.0.113.9", "ip"))
            host = run(akamai.check(cfg(AK), "https://www.example.com/login", "url"))
            hashed = run(checks.run_tool({"type": "akamai", "id": "t", "cfg": cfg(AK)}, SHA256, "hash"))
        self.assertEqual([i["name"] for i in ip["sections"][0]["items"]], ["WAF blocklist"])
        self.assertEqual(checks.outcome(ip), "listed")
        self.assertEqual(host["sections"][0]["items"][0]["name"], "www")
        self.assertEqual(checks.outcome(hashed), "na")


class ImpervaTest(Base):
    def handler(self, request):
        assert request.headers["x-api-key"] == "imperva-key-0000"
        path = request.url.path
        if path == "/api/prov/v1/sites/list":
            return httpx.Response(200, json={"res": 0, "sites": [{
                "site_id": 7, "domain": "shop.example.com", "status": "fully_configured",
                "security": {"acls": {"rules": [{"id": "api.acl.blacklisted_ips", "ips": ["192.0.2.0/24"]},
                                                {"id": "api.acl.blacklisted_urls",
                                                 "urls": [{"value": "/admin", "pattern": "prefix"}]}]}}}]})
        if path == "/policies/v2/policies":
            return httpx.Response(200, json={"value": [{"name": "Allow office", "policyType": "WHITELIST", "policySettings": [
                {"policySettingType": "IP", "settingsAction": "ALLOW", "data": {"ips": ["192.0.2.5"]}}]}]})
        if path == "/analytics/v1/incidents":
            return httpx.Response(200, json=[{"id": "i1", "main_sentence": "SQLi from one IP", "events_count": 120,
                                              "dominant_attack_ip": {"ip": "192.0.2.5"}, "first_event_time": 1766000000000}])
        return httpx.Response(404)

    def test_check(self):
        with fake(self.handler):
            ip = run(imperva.check(cfg(IMP), "192.0.2.5", "ip"))
            url = run(imperva.check(cfg(IMP), "https://shop.example.com/admin/x", "url"))
            other = run(imperva.check(cfg(IMP), "https://elsewhere.example.org/admin", "url"))
            domain = run(imperva.check(cfg(IMP), "example.com", "domain"))
        policy, seen = ip["sections"]
        self.assertEqual(sorted(i["effect"] for i in policy["items"]), ["allow", "block"])
        self.assertEqual(seen["items"][0]["count"], 120)
        self.assertEqual(checks.outcome(ip), "seen,block")
        self.assertEqual(checks.outcome(url), "block,asset")
        self.assertEqual(other["sections"][1]["note"], "NotOurSite")
        self.assertEqual(domain["sections"][0]["items"][0]["name"], "shop.example.com")   # a subdomain of it

    def test_v1_auth_error(self):
        with fake(lambda r: httpx.Response(200, json={"res": 9411, "res_message": "Authentication missing or invalid"})):
            result = run(checks.run_tool({"type": "imperva", "id": "t", "cfg": cfg(IMP)}, "192.0.2.5", "ip"))
        self.assertEqual(result["error"]["code"], "CheckAuthFailed")


class EndpointsTest(Base):
    def setUp(self):
        super().setUp()
        self.acme = checks.create_group({"name": "ACME", "kind": "client", "members": [ANNA["id"]]})
        self.other = checks.create_group({"name": "Other", "kind": "infra"})
        self.tool = checks.create_tool(self.acme["id"], AK)
        self.hidden = checks.create_tool(self.other["id"], AK)

    def test_permissions(self):
        self.assertIn("check", auth.permissions(ANNA))
        self.assertNotIn("check", auth.permissions({**ANNA, "role": "reader"}))

    def test_run_and_history(self):
        r = main.start_check_run(main.CheckRunRequest(indicator=" 203.0.113.9 ", type="ip"), ANNA)
        with fake(AkamaiTest.handler.__get__(self)):
            answer = run(main.check_with_tool(r["id"], self.tool["id"], ANNA))
            self.assertEqual(answer["outcome"], "listed")
            # Not in her groups; not her run.
            for user, tool in ((ANNA, self.hidden["id"]), (BOB, self.tool["id"])):
                with self.assertRaises(HTTPException) as e:
                    run(main.check_with_tool(r["id"], tool, user))
                self.assertEqual(e.exception.status_code, 404)
            admin_run = main.start_check_run(main.CheckRunRequest(indicator="203.0.113.9", type="ip"), ADMIN)
            run(main.check_with_tool(admin_run["id"], self.hidden["id"], ADMIN))

        with self.assertRaises(HTTPException) as e:
            main.start_check_run(main.CheckRunRequest(indicator="AS123", type="asn"), ANNA)
        self.assertEqual(e.exception.detail["code"], "InvalidType")
        with self.assertRaises(HTTPException):
            main.start_check_run(main.CheckRunRequest(indicator="not an ip", type="ip"), ANNA)

        # Anna reads only her groups' results; the admin's run in "Other" isn't listed for her.
        self.assertEqual([x["id"] for x in main.list_check_runs(None, ANNA)], [r["id"]])
        self.assertEqual(len(main.list_check_runs(None, ADMIN)), 2)
        self.assertEqual(main.get_check_run(r["id"], ANNA)["results"][0]["result"]["queried"], "203.0.113.9")
        with self.assertRaises(HTTPException):
            main.get_check_run(admin_run["id"], ANNA)
        self.assertEqual(main.list_check_runs(None, BOB), [])

    def test_global_checker(self):
        # check_all: every group and its results, as a member of none.
        gina = {**BOB, "check_all": True}
        self.assertEqual({g["name"] for g in checks.list_groups(gina)}, {"ACME", "Other"})
        self.assertNotIn("settings", checks.list_groups(gina)[0]["tools"][0])   # still an analyst's view
        r = main.start_check_run(main.CheckRunRequest(indicator="203.0.113.9", type="ip"), ANNA)
        with fake(AkamaiTest.handler.__get__(self)):
            run(main.check_with_tool(r["id"], self.tool["id"], ANNA))
            mine = main.start_check_run(main.CheckRunRequest(indicator="203.0.113.9", type="ip"), gina)
            self.assertEqual(run(main.check_with_tool(mine["id"], self.hidden["id"], gina))["outcome"], "listed")
        self.assertEqual(len(main.list_check_runs(None, gina)), 2)
        self.assertEqual(len(main.get_check_run(r["id"], gina)["results"]), 1)

    def test_check_all_is_stored(self):
        tmp = Path(tempfile.mkdtemp()) / "users.db"
        with mock.patch.object(auth, "_DB_PATH", tmp):
            # A users.db from before the flag: the column is added, off.
            import sqlite3
            conn = sqlite3.connect(tmp)
            conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, "
                         "password_hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, "
                         "must_change_password INTEGER NOT NULL DEFAULT 0, can_share INTEGER NOT NULL DEFAULT 1, "
                         "created_at TEXT NOT NULL DEFAULT (datetime('now')), last_login TEXT)")
            conn.execute("INSERT INTO users (username, password_hash, role) VALUES ('old', 'x', 'analyst')")
            conn.commit()
            conn.close()
            auth.init_db()
            self.assertFalse(auth.get_user(1)["check_all"])
            u = auth.create_user("gina", "password1", "analyst", check_all=True)
            self.assertTrue(u["check_all"])
            self.assertFalse(auth.update_user(u["id"], 1, check_all=False)["check_all"])
            self.assertTrue(auth.update_user(u["id"], 1, check_all=True)["check_all"])

    def test_expired_run(self):
        r = main.start_check_run(main.CheckRunRequest(indicator="203.0.113.9", type="ip"), ANNA)
        with db._connect() as conn:
            conn.execute("UPDATE check_runs SET timestamp = datetime('now', '-1 hour') WHERE id = ?", (r["id"],))
        with self.assertRaises(HTTPException) as e:
            run(main.check_with_tool(r["id"], self.tool["id"], ANNA))
        self.assertEqual(e.exception.detail["code"], "CheckRunExpired")


if __name__ == "__main__":
    unittest.main()
