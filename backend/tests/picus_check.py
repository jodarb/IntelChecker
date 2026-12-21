"""Picus Threat Library source (app/services/picus.py) against a fake API: token exchange,
actor matched by name or alias, paging, the CVE index and its errors. No network.

Run from backend/:  .venv/bin/python -m unittest tests/picus_check.py
"""
import asyncio
import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.services import mitreattack, picus  # noqa: E402

_claims = base64.urlsafe_b64encode(json.dumps({"account_id": 7}).encode()).decode().rstrip("=")
TOKEN = f"x.{_claims}.sig"

ACTORS = [{"id": 3, "name": "APT29", "aka": "Cozy Bear, The Dukes"}, {"id": 1, "name": "Lazarus Group", "aka": ""}]


def threat(i: int, name: str, actor: str | None = None, desc: str = "", action: str = "Step", sev: str = "High") -> dict:
    return {"id": i, "display_id": 1000 + i, "name": name, "severity": sev, "release_date": 1700000000000,
            "description": desc, "attack_modules": [{"id": 4, "name": "Email"}], "affected_os": ["Windows"],
            "flows": [{"type": "objective", "actions": [{"id": i, "name": action}]}], "_actor": actor}


# 150 threats: two pages of the library.
_scenario = threat(203, "APT29 Threat Group Campaign", "APT29", action="Take Screen Capture using Nircmdc Tool",
                   desc="APT29, also known as Cozy Bear, is a Russian state-sponsored group.")
_scenario["mitre_attack"] = [{"tactic": "Collection", "techniques": ["Screen Capture"]},
                             {"tactic": "Discovery", "techniques": ["Process Discovery", "Account Discovery"]}]
LIBRARY = [threat(i, f"Filler {i}") for i in range(1, 146)] + [
    threat(200, "APT29 Email Threat", "APT29", sev="Medium",
           desc="KANDYKORN steals data from the victim's computer, a longer text that names no actor at all.",
           action="WINELOADER Backdoor used by APT29 Threat Group in Operation Diplomat .ZIP Email Attack Variant-1"),
    _scenario,
    threat(201, "Log4j Web Attack Campaign", desc="Exploits CVE-2021-44228 in Apache Log4j."),
    threat(202, "PAN-OS Campaign", "APT29", action="PAN-OS GlobalProtect cve-2024-3400 Command Injection"),
    threat(204, "APT29 Download Threat", "APT29",
           action="Wineloader Malware used by APT29 Threat Group .EXE Download Attack Variant-2"),
]


class FakePicus:
    def __init__(self, auth_status: int = 200):
        self.auth_status, self.calls = auth_status, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request.url.path)
        if request.url.path == "/v1/auth/token":
            if self.auth_status != 200:
                return httpx.Response(self.auth_status, json={"message": "token is already deleted"})
            assert json.loads(request.content)["refresh_token"] == TOKEN
            return httpx.Response(200, json={"token": "access", "expire_at": 4102444800})
        assert request.headers["Authorization"] == "Bearer access"
        if request.url.path == "/v1/threat-library/threat-actors":
            return httpx.Response(200, json={"threat_actors": ACTORS})
        if request.url.path == "/v1/threat-library/threats":
            q = request.url.params
            rows = [t for t in LIBRARY if not q.get("threat_actors") or t["_actor"] == q["threat_actors"]]
            off, lim = int(q["offset"]), int(q["limit"])
            return httpx.Response(200, json={"threats": rows[off:off + lim],
                                             "pages": {"total_count": len(rows), "limit": lim, "offset": off}})
        return httpx.Response(404)


class PicusTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fake = FakePicus()
        values = {"PICUS_REFRESH_TOKEN": TOKEN, "PICUS_API_URL": "api.eu.picussecurity.com"}
        transport = httpx.MockTransport(lambda r: self.fake(r))
        self.patches = [
            mock.patch.object(picus, "secret", lambda name: values.get(name, "")),
            mock.patch.object(picus, "_client", lambda: httpx.AsyncClient(transport=transport)),
            mock.patch.object(picus, "_FILE", Path(self.tmp.name) / "picus-library.json.gz"),
            # The ATT&CK dataset (technique ids), never downloaded here.
            mock.patch.object(picus.mitreattack, "technique_ids", self.fake_ids),
        ]
        for p in self.patches:
            p.start()
        picus._access.update(fp=None, token=None, exp=0.0)
        picus._actors.update(key=None, at=0.0, list=[])
        picus._library.update(key=None, at=0.0, failed_at=0.0, error=None, index=None, threats=None, size=0, task=None)

    @staticmethod
    async def fake_ids():
        return {"screencapture": "T1113", "accountdiscovery": "T1087"}

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def run_(self, indicator, type_):
        return asyncio.run(picus.dispatch(indicator, type_))

    def test_actor_by_alias(self):
        d = self.run_("cozy bear", "threat-actor")
        self.assertEqual((d["found"], d["exact"], d["actor"]["name"]), (True, False, "APT29"))
        self.assertEqual(d["actor"]["aliases"], ["Cozy Bear", "The Dukes"])
        self.assertEqual(d["threats_total"], 4)
        self.assertNotIn("threats", d)
        self.assertTrue(all(c.startswith("/v1/") for c in self.fake.calls))

    def test_actor_intelligence(self):
        d = self.run_("APT29", "threat-actor")
        # Families from "<name> <kind> used by …", merged ignoring case; the first spelling wins.
        self.assertEqual(d["families"], [{"name": "WINELOADER", "count": 2}])
        self.assertEqual(d["tools"], [{"name": "Nircmdc", "count": 1}])
        self.assertEqual(d["campaigns"], [{"name": "Operation Diplomat", "count": 1}])
        self.assertEqual(d["cves"], ["CVE-2024-3400"])
        self.assertEqual(d["techniques"], [{"tactic": "Collection", "techniques": ["Screen Capture"]},
                                           {"tactic": "Discovery", "techniques": ["Account Discovery", "Process Discovery"]}])
        # The description that names the actor, not the longer one about a malware.
        self.assertTrue(d["description"].startswith("APT29, also known as Cozy Bear"))
        self.assertEqual(d["os"], ["Windows"])
        # Names only in Picus: the ids MITRE knows them by (Process Discovery isn't in the fake).
        self.assertEqual(d["attack_ids"], {"Account Discovery": "T1087", "Screen Capture": "T1113"})

    def test_technique_names(self):
        bundle = {"objects": [
            {"type": "attack-pattern", "id": "a1", "name": "Impair Defenses",
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1562"}]},
            {"type": "attack-pattern", "id": "a2", "name": "Disable or Modify Tools",
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1562.001"}]},
            {"type": "attack-pattern", "id": "a3", "name": "Domain Accounts",
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1078.002"}]},
            {"type": "attack-pattern", "id": "a4", "name": "Domain Accounts",
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1136.002"}]},
        ]}
        ids = mitreattack._build_index(bundle)[2]
        key = mitreattack.technique_key
        self.assertEqual(ids[key("Impair Defenses")], "T1562")
        self.assertEqual(ids[key("Disable or Modify Tools")], "T1562.001")
        self.assertEqual(ids[key("Impair Defenses: Disable or Modify Tools")], "T1562.001")
        # A sub-technique name shared by two techniques is ambiguous: no id.
        self.assertNotIn(key("Domain Accounts"), ids)

    def test_actor_unknown(self):
        self.assertEqual(self.run_("Nobody", "threat-actor"), {"found": False, "query": "Nobody"})

    def test_cve_index_from_text_and_actions(self):
        d = self.run_("cve-2021-44228", "cve")
        self.assertEqual((d["cve"], d["found"], d["threats_total"], d["library_size"]), ("CVE-2021-44228", True, 1, 150))
        self.assertEqual(d["threats"][0]["cve_actions"], [])
        d = self.run_("CVE-2024-3400", "cve")
        self.assertEqual(d["threats"][0]["cve_actions"], ["PAN-OS GlobalProtect cve-2024-3400 Command Injection"])
        self.assertFalse(self.run_("CVE-2099-0001", "cve")["found"])
        # The library was downloaded once (two pages) and saved to disk.
        self.assertEqual(self.fake.calls.count("/v1/threat-library/threats"), 2)
        self.assertTrue(picus._FILE.exists())

    def test_index_reloaded_from_disk(self):
        self.run_("CVE-2021-44228", "cve")
        picus._library.update(key=None, index=None, threats=None, at=0.0)
        calls = len(self.fake.calls)
        self.assertTrue(self.run_("CVE-2021-44228", "cve")["found"])
        self.assertEqual(len(self.fake.calls), calls)

    def test_rejected_token_names_the_region(self):
        self.fake.auth_status = 401
        d = self.run_("APT29", "threat-actor")
        self.assertEqual(d["error"]["code"], "Unauthorized")
        self.assertIn("region", d["error"]["message"])
        self.assertEqual(self.run_("CVE-2021-44228", "cve")["error"]["code"], "Unauthorized")

    def test_missing_key_and_bad_input(self):
        with mock.patch.object(picus, "secret", lambda name: ""):
            self.assertEqual(self.run_("APT29", "threat-actor")["error"]["code"], "MissingApiKey")
        self.assertEqual(self.run_("not a cve", "cve")["error"]["code"], "BadRequest")
        self.assertEqual(self.run_("8.8.8.8", "ip")["error"]["code"], "UnsupportedType")


if __name__ == "__main__":
    unittest.main()
