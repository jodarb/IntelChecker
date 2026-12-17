"""Certificate Transparency — every certificate publicly trusted CAs have issued for a
host and its subdomains. Free, no key.

Two search engines over the same public logs:
  * crt.sh (Sectigo): the whole history, but often overloaded (502, timeouts).
  * Cert Spotter (SSLMate), only when crt.sh fails: reliable, but without a key it has
    a small hourly quota, pages its results and only knows unexpired certificates — so
    its answer is marked `partial` and its first certificate is not the host's first.

Gives the subdomains that have had a certificate, when the first one was issued and by
which CAs. Context only: phishing sites and banks get their certificates from the same
CAs, so having (or lacking) one is never a verdict.
"""
import datetime as dt
import json
import logging

import httpx

from app.core.company import http_error, request_error
from app.core.domains import host_of, is_ip

_CRTSH = "https://crt.sh/"
_SPOTTER = "https://api.certspotter.com/v1/issuances"
_HEADERS = {"User-Agent": "IntelChecker/1.0 (internal CTI triage tool)", "Accept": "application/json"}
_MAX_BYTES = 25_000_000     # crt.sh answers for huge domains: give up, use Cert Spotter
_SPOTTER_PAGE = 100        # oldest first: a full page means there are newer ones
_MAX_NAMES, _MAX_CERTS = 200, 25
_log = logging.getLogger(__name__)


def _issuer(name: str | None) -> str | None:
    """Organisation of an issuer DN: "C=US, O=Let's Encrypt, CN=R11" → "Let's Encrypt"."""
    parts = [p.strip() for p in (name or "").replace('"', "").split(", ")]
    return next((p[2:] for p in parts if p.startswith("O=")), None) or (name or None)


async def _crtsh(client: httpx.AsyncClient, host: str) -> list[dict] | dict:
    error: dict = {}
    for _ in range(2):      # its 502s are usually gone on a second try
        try:
            async with client.stream("GET", _CRTSH, params={"q": host, "output": "json"}, timeout=15) as r:
                if err := http_error(r, "crt.sh"):
                    error = err
                    if r.status_code >= 500:
                        continue
                    return error
                body = bytearray()
                async for chunk in r.aiter_bytes():
                    body += chunk
                    if len(body) > _MAX_BYTES:
                        return {"error": {"code": "InvalidResponse", "message": "crt.sh has too many certificates for this host."}}
            rows = json.loads(body)
        except httpx.RequestError as e:
            return request_error(e, "crt.sh")
        except ValueError:
            return {"error": {"code": "InvalidResponse", "message": "crt.sh returned an invalid response."}}
        # The precertificate and the final certificate are two rows with one serial number.
        certs = {}
        for x in rows if isinstance(rows, list) else []:
            if isinstance(x, dict):
                certs[(x.get("issuer_ca_id"), x.get("serial_number"))] = {
                    "names": str(x.get("name_value") or "").split("\n"),
                    "issuer": _issuer(x.get("issuer_name")),
                    "not_before": x.get("not_before"), "not_after": x.get("not_after"),
                    "link": f"https://crt.sh/?id={x.get('id')}",
                }
        return list(certs.values())
    return error


async def _spotter(client: httpx.AsyncClient, host: str) -> list[dict] | dict:
    try:
        r = await client.get(_SPOTTER, timeout=20, params=[
            ("domain", host), ("include_subdomains", "true"), ("expand", "dns_names"), ("expand", "issuer")])
        if err := http_error(r, "Cert Spotter"):
            return err
        rows = r.json()
    except httpx.RequestError as e:
        return request_error(e, "Cert Spotter")
    except ValueError:
        return {"error": {"code": "InvalidResponse", "message": "Cert Spotter returned an invalid response."}}
    return [{
        "names": x.get("dns_names") or [],
        "issuer": (x.get("issuer") or {}).get("friendly_name") or _issuer((x.get("issuer") or {}).get("name")),
        "not_before": x.get("not_before"), "not_after": x.get("not_after"),
        "link": f"https://crt.sh/?q={x.get('cert_sha256')}",
    } for x in rows if isinstance(x, dict)] if isinstance(rows, list) else []


def summarize(host: str, certs: list[dict], now: dt.datetime | None = None) -> dict:
    # Both engines give ISO dates in UTC: they compare as text once cut to the second.
    today = (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S")
    certs = [c for c in certs if isinstance(c["not_before"], str) and isinstance(c["not_after"], str)]
    for c in certs:
        c["not_before"], c["not_after"] = c["not_before"][:19], c["not_after"][:19]
        c["names"] = sorted({n.strip().lower() for n in c["names"] if isinstance(n, str) and n.strip()})
    certs.sort(key=lambda c: c["not_before"], reverse=True)
    names = {n for c in certs for n in c["names"] if n == host or n.endswith(f".{host}")}
    issuers: dict[str, int] = {}
    for c in certs:
        if c["issuer"]:
            issuers[c["issuer"]] = issuers.get(c["issuer"], 0) + 1
    subdomains = sorted(n for n in names if n != host)
    return {
        "found": bool(certs),
        "host": host,
        "total": len(certs),
        "active": sum(c["not_after"] > today for c in certs),
        "first_issued": certs[-1]["not_before"] + "Z" if certs else None,
        "last_issued": certs[0]["not_before"] + "Z" if certs else None,
        "issuers": dict(sorted(issuers.items(), key=lambda i: -i[1])[:10]),
        "wildcard": any(n.startswith("*.") for n in names),
        "subdomains_total": len(subdomains),
        "subdomains": subdomains[:_MAX_NAMES],
        "certificates": [{**c, "names": c["names"][:10], "not_before": c["not_before"] + "Z", "not_after": c["not_after"] + "Z"}
                         for c in certs[:_MAX_CERTS]],
    }


async def lookup(indicator: str, type: str) -> dict:
    host = host_of(indicator, type).removeprefix("*.")
    if not host or is_ip(host) or "." not in host:
        return {"found": False, "host": host, "total": 0, "applicable": False}
    async with httpx.AsyncClient(headers=_HEADERS, follow_redirects=True) as client:
        certs, source = await _crtsh(client, host), "crt.sh"
        if isinstance(certs, dict):
            _log.info("crt.sh failed for a lookup (%s), using Cert Spotter", certs["error"]["code"])
            certs, source = await _spotter(client, host), "Cert Spotter"
    if isinstance(certs, dict):
        return certs
    out = {**summarize(host, certs), "source": source, "partial": source != "crt.sh",
           "truncated": source != "crt.sh" and len(certs) >= _SPOTTER_PAGE, "link": f"https://crt.sh/?q={host}"}
    if out["truncated"]:
        out["last_issued"] = None       # the newest of the first page, not of the host
    return out


async def dispatch(indicator: str, type: str) -> dict:
    if type not in ("domain", "url"):
        return {"error": {"code": "UnsupportedType", "message": f"Certificate Transparency does not support type '{type}'."}}
    return await lookup(indicator, type)
