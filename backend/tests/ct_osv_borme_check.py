"""ThreatFox matching, BORME (index and entries), Certificate Transparency and OSV.
No network: HTTP is mocked and the BORME index is a temporary file.

Run from backend/:  .venv/bin/python -m unittest tests/ct_osv_borme_check.py
"""
import asyncio
import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core import industry  # noqa: E402
from app.core.verdict import get_engine_assessment  # noqa: E402
from app.services import abusech, borme, certs, osv  # noqa: E402


def mock_client(handler):
    real = httpx.AsyncClient

    def factory(*a, **kw):
        return real(*a, transport=httpx.MockTransport(handler), **kw)
    return mock.patch.object(httpx, "AsyncClient", factory)


def ioc(kind, value):
    return {"id": value, "ioc_type": kind, "ioc": value, "confidence_level": 100}


class ThreatFoxTest(unittest.TestCase):
    def ask(self, type_, indicator, *iocs):
        answer = {"query_status": "ok", "data": list(iocs)} if iocs else {"query_status": "no_result", "data": "Your search…"}
        with mock.patch.object(abusech, "secret", return_value="k"), mock_client(lambda r: httpx.Response(200, json=answer)):
            r = asyncio.run(abusech.dispatch(indicator, type_))
        return r, get_engine_assessment("abusech", type_, {"data": r, "error": None})["outcome"]

    def test_domain(self):
        r, outcome = self.ask("domain", "Evil.com", ioc("domain", "evil.com"), ioc("domain", "notevil.com"),
                              ioc("domain", "a.evil.com"), ioc("url", "http://evil.com/x"))
        self.assertEqual([i["ioc"] for i in r["data"]], ["evil.com"])
        self.assertEqual(([i["ioc"] for i in r["related"]], outcome), (["http://evil.com/x"], "hit"))

    def test_hosting_platform_is_not_malicious(self):
        r, outcome = self.ask("domain", "github.com", *(ioc("url", f"https://github.com/x/{n}.exe") for n in range(30)))
        self.assertEqual((r["data"], r["related_total"], len(r["related"]), outcome), ([], 30, 10, "no_data"))

    def test_url(self):
        url = "https://github.com/x/1.exe"
        r, outcome = self.ask("url", url, ioc("url", "http://GitHub.com/x/1.exe/"), ioc("url", "https://github.com/x/2.exe"))
        self.assertEqual((len(r["data"]), r["related_total"], outcome), (1, 1, "hit"))
        # Its host is a known C2
        self.assertEqual(self.ask("url", "http://c2.example/gate", ioc("domain", "c2.example"))[1], "hit")
        self.assertEqual(self.ask("url", "http://1.2.3.4/gate", ioc("ip:port", "1.2.3.4:443"))[1], "hit")

    def test_ip(self):
        r, _ = self.ask("ip", "1.2.3.4", ioc("ip:port", "1.2.3.4:443"), ioc("ip:port", "1.2.3.45:443"), ioc("url", "http://1.2.3.4/a"))
        self.assertEqual([i["ioc"] for i in r["data"]], ["1.2.3.4:443", "http://1.2.3.4/a"])

    def test_nothing_and_errors(self):
        self.assertEqual(self.ask("domain", "a.com")[1], "no_data")
        with mock.patch.object(abusech, "secret", return_value=None):
            self.assertEqual(asyncio.run(abusech.dispatch("a.com", "domain"))["error"]["code"], "MissingApiKey")


def index_row(name, doc, num):
    return f'<tr>\n<td>{name}</td>\n<td>\n<p class="cuerpo_tabla_izq">{doc}</p>\n</td>\n<td>\n ({num})\n </td>\n</tr>'


MADRID = """<documento><titulo>MADRID</titulo><texto>
<p class="articulo">10 - ACME &amp; HIJOS SA.</p>
<p class="parrafo">Ceses/Dimisiones. Adm. Unico: PEREZ LOPEZ JUAN. Situación concursal. Procedimiento concursal 1/2026. Cambio de domicilio social. C/ MAYOR 1 (MADRID).  Datos registrales. S 8 , H M 100, I/A 5 ( 4.12.26).</p>
<p class="articulo">11 - ACME &amp; HIJOS SL.</p>
<p class="parrafo">Disolución. Voluntaria. Extinción.  Datos registrales. S 8 , H M 200, I/A 2 ( 4.12.26).</p>
<p class="articulo">9 - ACME &amp; HIJOS SA.</p>
<p class="parrafo">Constitución. Comienzo de operaciones: 1.11.26. Objeto social: Programación. CNAE 6210. Domicilio: C/ SOL 2 (GETAFE). Capital: 3.000,50 Euros. Nombramientos. Adm. Unico: PEREZ LOPEZ JUAN.  Datos registrales. S 8 , H M 100, I/A 1 ( 2.11.26).</p>
</texto></documento>"""


class BormeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        patch = mock.patch.object(borme, "_DB", Path(tmp.name) / "borme.db")
        patch.start()
        self.addCleanup(patch.stop)
        # A working day inside the window, whatever today is.
        day = dt.date.today() - dt.timedelta(days=3)
        while day.weekday() > 4:
            day -= dt.timedelta(days=1)
        self.day = day.isoformat()

    def lookup(self, indicator, handler=lambda r: httpx.Response(200, text=MADRID)):
        with mock_client(handler):
            return asyncio.run(borme.lookup.uncached(indicator))

    def fill(self):
        doc = "BORME-A-2026-1-28"
        xml = "".join([index_row("ACME &amp; HIJOS SA.", doc, 10), index_row("ACME &amp; HIJOS SL.", doc, 11),
                       index_row("ACME &amp; HIJOS SA.", doc, 9), index_row("ACME LOGISTICA SL.", doc, 13)])
        borme._store(self.day, borme.parse_index(xml))

    def test_name_key(self):
        keys = {borme.name_key(n) for n in ("Vidrala", "VIDRALA SA.", "Vidrala, S.A.U.", "VIDRALA SOCIEDAD ANONIMA UNIPERSONAL", "Vidrala S.L. Laboral")}
        self.assertEqual(keys, {"vidrala"})

    def test_company(self):
        self.fill()
        r = self.lookup("Acme & Hijos (acme.es)")
        self.assertEqual((r["sheet"], r["status"], r["address"], r["capital"]), ("M 100", None, "C/ MAYOR 1 (MADRID)", 3000.5))
        self.assertEqual((r["incorporated"], r["insolvency"], r["purpose"]), ("2026-11-02", self.day, "Programación. CNAE 6210"))
        self.assertEqual((r["cnae"], r["sector"]), ("6210", "Technology"))
        self.assertEqual([o["sheet"] for o in r["others"]], ["M 200"])
        self.assertNotIn("PEREZ", str(r))      # directors are private individuals

    def test_legal_form_picks_the_company(self):
        self.fill()
        r = self.lookup("ACME & HIJOS SL")
        self.assertEqual((r["sheet"], r["status"]), ("M 200", "extinct"))

    def test_not_found_and_errors(self):
        self.assertEqual(self.lookup("Acme")["error"]["code"], "ServiceUnavailable")     # no index yet
        self.fill()
        r = self.lookup("Acme")
        self.assertEqual((r["found"], len(r["candidates"])), (False, 3))
        self.assertEqual(self.lookup("Acme Logistica", lambda q: httpx.Response(503))["error"]["code"], "ServiceUnavailable")

    def test_refresh_skips_what_it_has(self):
        self.assertIn(self.day, borme._pending(dt.date.today()))
        self.fill()
        self.assertNotIn(self.day, borme._pending(dt.date.today()))
        borme._store("2001-01-02", [("VIEJA SA", "BORME-A-2001-1-28", 1)])
        borme._prune(dt.date.today())
        self.assertEqual(borme._search("vieja")[0], [])

    def test_holding_code_2025(self):
        self.assertIsNone(industry.nace("6421")["sector"])


class CertsTest(unittest.TestCase):
    CRT = [{"issuer_ca_id": 1, "serial_number": "a", "id": n, "issuer_name": "C=US, O=Let's Encrypt, CN=R1",
            "name_value": "evil.com\n*.evil.com", "not_before": "2020-01-01T00:00:00", "not_after": "2020-04-01T00:00:00"} for n in (1, 2)]
    SPOTTER = [{"dns_names": ["login.evil.com", "other.org"], "issuer": {"friendly_name": "DigiCert"}, "cert_sha256": "f",
                "not_before": "2026-01-01T00:00:00Z", "not_after": "2099-01-01T00:00:00Z"}]

    def ask(self, crt, spotter, indicator="https://evil.com/x", type_="url"):
        with mock_client(lambda r: crt if r.url.host == "crt.sh" else spotter):
            return asyncio.run(certs.dispatch(indicator, type_))

    def test_crtsh(self):
        r = self.ask(httpx.Response(200, json=self.CRT), httpx.Response(500))
        self.assertEqual((r["total"], r["active"], r["first_issued"], r["partial"]), (1, 0, "2020-01-01T00:00:00Z", False))
        self.assertEqual((r["issuers"], r["subdomains"], r["wildcard"]), ({"Let's Encrypt": 1}, ["*.evil.com"], True))

    def test_fallback(self):
        r = self.ask(httpx.Response(502), httpx.Response(200, json=self.SPOTTER))
        self.assertEqual((r["partial"], r["active"], r["subdomains"], r["truncated"]), (True, 1, ["login.evil.com"], False))
        r = self.ask(httpx.Response(502), httpx.Response(200, json=self.SPOTTER * 100))
        self.assertEqual((r["truncated"], r["last_issued"]), (True, None))
        self.assertEqual(self.ask(httpx.Response(502), httpx.Response(429))["error"]["code"], "RateLimitExceeded")

    def test_no_host(self):
        self.assertFalse(self.ask(httpx.Response(500), httpx.Response(500), "http://1.2.3.4/x")["applicable"])


class OsvTest(unittest.TestCase):
    def ask(self, records):
        def handler(r):
            rec = records.get(r.url.path.rsplit("/", 1)[-1], 404)
            return httpx.Response(rec, json={}) if isinstance(rec, int) else httpx.Response(200, json=rec)
        with mock_client(handler):
            return asyncio.run(osv.dispatch("cve-2024-0001", "cve"))

    GIT = {"ranges": [{"type": "GIT", "repo": "https://github.com/a/b.git",
                       "database_specific": {"extracted_events": [{"range": [{"introduced": "1.0"}, {"fixed": "1.2"}]}]}}]}

    def test_packages_from_the_advisory(self):
        rng = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.1"}, {"introduced": "3.0"}, {"last_affected": "3.4"}]}
        r = self.ask({"CVE-2024-0001": {"id": "CVE-2024-0001", "aliases": ["PYSEC-1", "GHSA-x"], "affected": [self.GIT]},
                      "GHSA-x": {"id": "GHSA-x", "summary": "Bad", "database_specific": {"severity": "HIGH"},
                                 "affected": [{"package": {"ecosystem": "PyPI", "name": "p"}, "ranges": [rng]}]},
                      "PYSEC-1": {"id": "PYSEC-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "p"}, "ranges": [rng]}]}})
        self.assertEqual((r["severity"], r["packages_total"], [a["id"] for a in r["advisories"]]), ("HIGH", 1, ["GHSA-x", "PYSEC-1"]))
        self.assertEqual(r["packages"][0]["ranges"], [{"introduced": "0", "fixed": "2.1", "last_affected": None},
                                                      {"introduced": "3.0", "fixed": None, "last_affected": "3.4"}])

    def test_repository_only(self):
        r = self.ask({"CVE-2024-0001": {"id": "CVE-2024-0001", "affected": [self.GIT]}})
        self.assertEqual((r["packages"][0]["name"], r["packages"][0]["fixed"]), ("github.com/a/b", ["1.2"]))

    def test_unknown_and_failing(self):
        self.assertFalse(self.ask({})["found"])
        r = self.ask({"CVE-2024-0001": {"id": "CVE-2024-0001", "aliases": ["GHSA-x"]}, "GHSA-x": 503})
        self.assertEqual(r["error"]["code"], "ServiceUnavailable")


if __name__ == "__main__":
    unittest.main()
