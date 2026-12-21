"""MITRE ATT&CK index (app/services/mitreattack.py) built from a small STIX bundle: the
CVEs a group exploits, read from its procedures, its description and the campaigns
attributed to it, each with the sentence naming it. No network.

Run from backend/:  .venv/bin/python -m unittest tests/mitre_check.py
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.services import mitreattack  # noqa: E402


def _ref(xid):
    return [{"source_name": "mitre-attack", "external_id": xid}]


BUNDLE = {"objects": [
    {"type": "intrusion-set", "id": "g1", "name": "APT28", "aliases": ["APT28", "Fancy Bear"],
     "external_references": _ref("G0007"),
     "description": "APT28 is a Russian group. It used CVE-2015-4902 in 2015.(Citation: X)"},
    {"type": "intrusion-set", "id": "g2", "name": "Quiet", "aliases": ["Quiet"], "external_references": _ref("G0002"),
     "description": "No vulnerabilities here."},
    {"type": "attack-pattern", "id": "t1", "name": "Exploitation for Privilege Escalation",
     "external_references": _ref("T1068")},
    {"type": "malware", "id": "s1", "name": "CHOPSTICK", "external_references": _ref("S0023")},
    {"type": "campaign", "id": "c1", "name": "Operation X", "description": "Operation X exploited CVE-2023-23397 in Outlook."},
    {"type": "relationship", "relationship_type": "uses", "source_ref": "g1", "target_ref": "t1",
     "description": "[APT28](https://attack.mitre.org/groups/G0007) has exploited CVE-2014-4076 and "
                    "cve-2017-0263 to escalate privileges. Other text."},
    {"type": "relationship", "relationship_type": "uses", "source_ref": "g1", "target_ref": "s1", "description": "Uses it."},
    {"type": "relationship", "relationship_type": "uses", "source_ref": "g2", "target_ref": "t1", "description": "Nothing."},
    {"type": "relationship", "relationship_type": "attributed-to", "source_ref": "c1", "target_ref": "g1"},
]}


class MitreCveTest(unittest.TestCase):
    def setUp(self):
        self.index = mitreattack._build_index(BUNDLE)[0]

    def test_cves_with_evidence(self):
        cves = {c["id"]: c for c in self.index["apt28"]["cves"]}
        self.assertEqual(sorted(cves), ["CVE-2014-4076", "CVE-2015-4902", "CVE-2017-0263", "CVE-2023-23397"])
        # The sentence naming it, links and citations cleaned, and where it was read.
        self.assertEqual(cves["CVE-2017-0263"]["context"],
                         "APT28 has exploited CVE-2014-4076 and cve-2017-0263 to escalate privileges.")
        self.assertEqual(cves["CVE-2017-0263"]["where"], "T1068 Exploitation for Privilege Escalation")
        self.assertEqual(cves["CVE-2015-4902"]["context"], "It used CVE-2015-4902 in 2015.")
        self.assertEqual(cves["CVE-2015-4902"]["where"], "APT28")
        # From a campaign attributed to the group.
        self.assertEqual(cves["CVE-2023-23397"]["where"], "Operation X")

    def test_group_without_cves(self):
        self.assertEqual(self.index["quiet"]["cves"], [])


if __name__ == "__main__":
    unittest.main()
