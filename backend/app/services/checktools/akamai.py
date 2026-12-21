"""Akamai: whether an IP is in a network list (the lists the WAF / App & API Protector
policies block or allow), and whether a domain is a hostname of one of the account's
properties (served and protected by Akamai).

API client (Akamai Control Center → Identity and access → API clients) with read access to:
  * Network Lists (READ) — IPs ("policy").
  * Property Manager (PAPI, READ) — hostnames ("asset").
Partners managing several accounts set the account switch key of the customer.

Akamai has no API to search past traffic for one value, so nothing is "seen" here; hashes
don't apply. A network list's own name says what it is for: whether it blocks or allows
depends on the security policy that uses it.
"""
import base64
import hashlib
import hmac
import json
import uuid
from datetime import datetime, timezone
from urllib.parse import urlencode

from app.services.checktools import common
from app.services.checktools.common import ToolError, item, request, run_section, section

TYPE = "akamai"
LABEL = "Akamai"
SUPPORTS = ("ip", "domain", "url")
FIELDS = [
    {"name": "host", "kind": "text", "required": True, "pattern": r"^akab-[a-z0-9-]+\.luna(-dev)?\.akamaiapis\.net$"},
    {"name": "client_token", "kind": "secret", "required": True},
    {"name": "client_secret", "kind": "secret", "required": True},
    {"name": "access_token", "kind": "secret", "required": True},
    {"name": "account_switch_key", "kind": "text", "required": False, "pattern": r"^[A-Za-z0-9:_-]{1,64}$"},
]
_MAX_BODY = 131072


def sign(cfg: dict, method: str, path_and_query: str, body: bytes = b"",
         timestamp: str | None = None, nonce: str | None = None) -> str:
    """The EdgeGrid (EG1-HMAC-SHA256) Authorization header of a request."""
    timestamp = timestamp or datetime.now(timezone.utc).strftime("%Y%m%dT%H:%M:%S+0000")
    nonce = nonce or str(uuid.uuid4())
    auth = (f"EG1-HMAC-SHA256 client_token={cfg['client_token']};access_token={cfg['access_token']};"
            f"timestamp={timestamp};nonce={nonce};")
    content_hash = base64.b64encode(hashlib.sha256(body[:_MAX_BODY]).digest()).decode() \
        if method == "POST" and body else ""
    data = "\t".join([method, "https", cfg["host"], path_and_query, "", content_hash, auth])
    key = base64.b64encode(hmac.new(cfg["client_secret"].encode(), timestamp.encode(), hashlib.sha256).digest())
    signature = base64.b64encode(hmac.new(key, data.encode(), hashlib.sha256).digest()).decode()
    return f"{auth}signature={signature}"


async def _call(c, cfg: dict, method: str, path: str, permission: str, params: dict | None = None,
                body: dict | None = None) -> dict:
    params = dict(params or {})
    if cfg.get("account_switch_key"):
        params["accountSwitchKey"] = cfg["account_switch_key"]
    target = path + (f"?{urlencode(params)}" if params else "")
    content = json.dumps(body).encode() if body is not None else b""
    headers = {"Authorization": sign(cfg, method, target, content), "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    r = await request(c, LABEL, method, f"https://{cfg['host']}{target}", permission=permission,
                      headers=headers, content=content or None)
    return common.json_body(r, LABEL)


async def _lists(c, cfg: dict, ip: str) -> dict:
    body = await _call(c, cfg, "GET", "/network-list/v2/network-lists", "Network Lists (READ)",
                       {"listType": "IP", "includeElements": "true", "extended": "true"})
    items = []
    for nl in body.get("networkLists") or []:
        if not isinstance(nl, dict):
            continue
        matched = [e for e in nl.get("list") or [] if isinstance(e, str) and common.ip_in(ip, e)]
        if matched:
            active = nl.get("productionActivationStatus")
            items.append(item(nl.get("name") or nl.get("uniqueId"), effect="listed",
                              action=f"production: {active.lower()}" if isinstance(active, str) else None,
                              last=nl.get("updateDate"),
                              info=" · ".join(filter(None, [", ".join(matched[:5]), nl.get("uniqueId"),
                                                            (nl.get("description") or "")[:120]]))))
    return section("policy", items)


async def _properties(c, cfg: dict, host: str) -> dict:
    body = await _call(c, cfg, "POST", "/papi/v1/search/find-by-value", "Property Manager (READ)",
                       body={"hostname": host})
    by_property: dict[str, dict] = {}
    for v in ((body.get("versions") or {}).get("items") or []):
        if not isinstance(v, dict):
            continue
        name = v.get("propertyName") or v.get("propertyId")
        live = "ACTIVE" in (v.get("productionStatus"), v.get("stagingStatus"))
        if name not in by_property or live:
            by_property[name] = item(name, action=f"production: {str(v.get('productionStatus') or '-').lower()}",
                                     last=v.get("updatedDate"),
                                     info=f"v{v.get('propertyVersion')} · {v.get('propertyId')}")
    return section("asset", list(by_property.values()), note="ExactHostname")


async def check(cfg: dict, indicator: str, type_: str) -> dict:
    if type_ not in SUPPORTS:
        return common.not_applicable(LABEL, type_)
    a = common.artifact(indicator, type_)
    async with common.client() as c:
        sections = []
        if a["kind"] in ("ipv4", "ipv6"):
            sections.append(run_section("policy", _lists(c, cfg, a["host"])))
        if a["kind"] == "domain":
            sections.append(run_section("asset", _properties(c, cfg, a["host"])))
        return await common.finish(a["host"], sections)


async def test(cfg: dict) -> list[dict]:
    async with common.client() as c:
        return [await common.probe("Network Lists (READ)", _call(c, cfg, "GET", "/network-list/v2/network-lists",
                                                                  "Network Lists (READ)", {"listType": "IP"})),
                await common.probe("Property Manager (READ)", _call(c, cfg, "POST", "/papi/v1/search/find-by-value",
                                                                     "Property Manager (READ)", body={"hostname": "example.com"}))]
