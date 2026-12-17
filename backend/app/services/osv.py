"""OSV (https://osv.dev) — security advisories of open source software for a CVE: which
packages are affected and which version fixes it. Free, no key, no quota.

OSV aggregates the GitHub Advisory Database and the ecosystems' own ones (PyPA, Go,
RustSec, curl…) in a single format. The CVE's record names its aliases (GHSA-…,
PYSEC-…); each of those is read for its packages and version ranges. Distribution
advisories (Debian, Ubuntu, SUSE…) are only listed.

Proprietary products (Windows, Cisco…) are not covered: not found means "not open
source, or no advisory", never "not vulnerable". Context only: severity and
exploitation are scored by NVD, EPSS and the KEV catalogs.
"""
import asyncio

import httpx

from app.core.company import http_error, request_error
from app.core.cve import bad_cve, normalize_cve

_API = "https://api.osv.dev/v1/vulns/"
_SOURCE = "OSV"
_MAX_ADVISORIES, _MAX_PACKAGES, _MAX_RANGES, _MAX_RELATED = 8, 40, 12, 40


async def _get(client: httpx.AsyncClient, vuln_id: str) -> dict | None:
    """The record, None if OSV has none, or {"error": …}."""
    try:
        r = await client.get(_API + vuln_id)
        if r.status_code == 404:
            return None
        if err := http_error(r, _SOURCE):
            return err
        data = r.json()
    except httpx.RequestError as e:
        return request_error(e, _SOURCE)
    except ValueError:
        data = None
    return data if isinstance(data, dict) else {"error": {"code": "InvalidResponse", "message": "OSV returned an invalid response."}}


def _ranges(events: list) -> list[dict]:
    """OSV's event list → [{"introduced", "fixed" | "last_affected"}]."""
    out: list[dict] = []
    for e in events or []:
        if not isinstance(e, dict):
            continue
        if "introduced" in e:
            out.append({"introduced": e["introduced"], "fixed": None, "last_affected": None})
        for k in ("fixed", "last_affected"):
            if k in e:
                if not out or out[-1]["fixed"] or out[-1]["last_affected"]:
                    out.append({"introduced": None, "fixed": None, "last_affected": None})
                out[-1][k] = e[k]
    return out


def _affected(record: dict) -> list[tuple[str, str, list[dict]]]:
    """(ecosystem, package, ranges). Records made from the CVE itself have no package,
    only the project's repository, with the versions in `extracted_events`."""
    out = []
    for a in record.get("affected") or []:
        pkg = a.get("package") or {}
        for rng in a.get("ranges") or []:
            if pkg.get("name") and rng.get("type") != "GIT":
                out.append((pkg.get("ecosystem") or "", pkg["name"], _ranges(rng.get("events"))))
            elif not pkg.get("name") and rng.get("repo"):
                found = [r for x in (rng.get("database_specific") or {}).get("extracted_events") or []
                         if isinstance(x, dict) for r in _ranges(x.get("range"))]
                out.append(("Git", rng["repo"].removeprefix("https://").removesuffix(".git"), found))
    return out


def build(cve_id: str, record: dict, advisories: list[dict]) -> dict:
    packages: dict[tuple[str, str], list[dict]] = {}
    # Packages from the advisories; the project's repository only when none names one.
    rows = [x for a in [*advisories, record] for x in _affected(a)]
    rows = [x for x in rows if x[0] != "Git"] or rows
    for eco, name, ranges in rows:
        known = packages.setdefault((eco, name), [])
        for r in ranges:
            if r not in known:
                known.append(r)
    severity = next((s for a in advisories if isinstance(s := (a.get("database_specific") or {}).get("severity"), str)), None)
    listed = [{
        "ecosystem": eco, "name": name, "ranges": ranges[:_MAX_RANGES],
        "fixed": list(dict.fromkeys(r["fixed"] for r in ranges if r["fixed"])),
    } for (eco, name), ranges in packages.items()]
    return {
        "found": True,
        "cve": cve_id,
        "summary": next((a["summary"] for a in [*advisories, record] if a.get("summary")), None),
        "severity": severity.upper() if severity else None,
        "published": record.get("published"),
        "modified": record.get("modified"),
        "advisories": [{"id": a["id"], "summary": a.get("summary"), "published": a.get("published"),
                        "link": f"https://github.com/advisories/{a['id']}" if a["id"].startswith("GHSA-")
                        else f"https://osv.dev/vulnerability/{a['id']}"} for a in advisories],
        "packages_total": len(listed),
        "packages": listed[:_MAX_PACKAGES],
        "patched": any(p["fixed"] for p in listed),
        "related": [x for x in record.get("related") or [] if isinstance(x, str)][:_MAX_RELATED],
        "link": f"https://osv.dev/vulnerability/{cve_id}",
    }


async def lookup(value: str) -> dict:
    cve_id = normalize_cve(value)
    if not cve_id:
        return bad_cve(value, _SOURCE)
    async with httpx.AsyncClient(timeout=20) as client:
        record = await _get(client, cve_id)
        if record is None:
            return {"found": False, "cve": cve_id}
        if "error" in record:
            return record
        aliases = [a for a in record.get("aliases") or [] if isinstance(a, str) and not a.startswith("CVE-")]
        # GitHub's first: reviewed, with the severity.
        aliases.sort(key=lambda a: not a.startswith("GHSA-"))
        found = await asyncio.gather(*(_get(client, a) for a in aliases[:_MAX_ADVISORIES]))
    # An advisory that can't be read would silently hide its packages: report the failure.
    if err := next((a for a in found if a and "error" in a), None):
        return err
    return build(cve_id, record, [a for a in found if a and not a.get("withdrawn") and isinstance(a.get("id"), str)])


async def dispatch(indicator: str, type: str) -> dict:
    if type != "cve":
        return {"error": {"code": "UnsupportedType", "message": f"{_SOURCE} does not support type '{type}'."}}
    return await lookup(indicator)
