"""CrowdStrike Falcon: which hosts have seen the artifact, whether it is a custom IOC (and
with which action), and the alerts about a hash.

API client (Falcon console → Support and resources → API clients and keys) with read scopes:
  * IOCs (Indicators of Compromise): Read — hosts that ran / contacted it ("seen").
  * Hosts: Read — those hosts' names (otherwise only their ids).
  * IOC Management: Read — custom IOCs ("policy").
  * Alerts: Read — alerts about a hash.
MSSP (Flight Control): member_cid targets one child CID with the parent's client.

Falcon's IOC types are sha256, md5, domain, ipv4 and ipv6: a SHA-1 can't be checked (both
sections say so, nothing is asked). A URL is searched by its host.
"""
import hashlib

from app.services.checktools import common
from app.services.checktools.common import ToolError, item, request, run_section, section

TYPE = "crowdstrike"
LABEL = "CrowdStrike Falcon"
SUPPORTS = ("ip", "domain", "url", "hash")
CLOUDS = ("https://api.crowdstrike.com", "https://api.us-2.crowdstrike.com",
          "https://api.eu-1.crowdstrike.com", "https://api.laggar.gcw.crowdstrike.com")
FIELDS = [
    {"name": "base_url", "kind": "select", "choices": list(CLOUDS), "default": CLOUDS[0], "required": True},
    {"name": "client_id", "kind": "text", "required": True, "pattern": r"^[0-9a-fA-F]{32}$"},
    {"name": "client_secret", "kind": "secret", "required": True},
    {"name": "member_cid", "kind": "text", "required": False, "pattern": r"^[0-9a-fA-F]{32}(-[0-9a-fA-F]{2})?$"},
]

_tokens = common.TokenCache()
# IOC types of the devices-count API and of IOC Management
_DEVICE_TYPES = {"sha256", "md5", "domain", "ipv4", "ipv6"}
_EFFECT = {"prevent": "block", "prevent_no_ui": "block", "detect": "detect", "allow": "allow", "no_action": "listed"}


def _key(cfg: dict) -> tuple:
    return (cfg["id"], hashlib.sha256(f"{cfg['base_url']}|{cfg['client_id']}|{cfg['client_secret']}|"
                                      f"{cfg.get('member_cid') or ''}".encode()).hexdigest())


async def _token(c, cfg: dict) -> str:
    key = _key(cfg)
    token = _tokens.get(key)
    if token:
        return token
    data = {"client_id": cfg["client_id"], "client_secret": cfg["client_secret"]}
    if cfg.get("member_cid"):
        data["member_cid"] = cfg["member_cid"]
    r = await request(c, LABEL, "POST", f"{cfg['base_url']}/oauth2/token", data=data)
    body = common.json_body(r, LABEL) if r.status_code < 400 else {}
    if r.status_code >= 400 or not body.get("access_token"):
        raise ToolError("CheckAuthFailed", f"{LABEL} refused the API client: {common.detail(r)}")
    _tokens.put(key, body["access_token"], body.get("expires_in"))
    return body["access_token"]


class _Api:
    def __init__(self, c, cfg: dict, token: str):
        self.c, self.base, self.headers = c, cfg["base_url"], {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    async def get(self, path: str, permission: str, ok_404: bool = False, **params) -> dict:
        r = await request(self.c, LABEL, "GET", f"{self.base}{path}", permission=permission, ok_404=ok_404,
                          headers=self.headers, params=params)
        return common.json_body(r, LABEL) if r.status_code != 404 else {}

    async def post(self, path: str, permission: str, body: dict) -> dict:
        r = await request(self.c, LABEL, "POST", f"{self.base}{path}", permission=permission,
                          headers=self.headers, json=body)
        return common.json_body(r, LABEL)


def _search(a: dict) -> tuple[str, str]:
    """(IOC type, value) as Falcon names them."""
    if a["type"] == "hash":
        return a["kind"], a["value"]
    return a["kind"], a["host"]


async def _seen(api: _Api, ioc_type: str, value: str) -> dict:
    if ioc_type not in _DEVICE_TYPES:
        return section("seen", [], note="HashTypeUnsupported")
    perm = "IOCs (Indicators of Compromise): Read"
    body = await api.get("/indicators/aggregates/devices-count/v1", perm, ok_404=True, type=ioc_type, value=value)
    total = sum(int(r.get("device_count") or 0) for r in body.get("resources") or [] if isinstance(r, dict))
    if not total:
        return section("seen", [])
    ids = (await api.get("/indicators/queries/devices/v1", perm, ok_404=True, type=ioc_type, value=value,
                         limit=common.MAX_ITEMS)).get("resources") or []
    hosts = {}
    if ids:
        try:
            found = await api.get("/devices/entities/devices/v2", "Hosts: Read", ids=ids[:common.MAX_ITEMS])
            hosts = {d.get("device_id"): d for d in found.get("resources") or [] if isinstance(d, dict)}
        except ToolError as e:
            if e.fatal:
                raise
    items = [item(hosts.get(i, {}).get("hostname") or i,
                  info=" · ".join(filter(None, [hosts.get(i, {}).get("platform_name"), hosts.get(i, {}).get("os_version")])) or None,
                  first=hosts.get(i, {}).get("first_seen"), last=hosts.get(i, {}).get("last_seen"))
             for i in ids]
    return section("seen", items, count=total)


async def _policy(api: _Api, ioc_type: str, value: str) -> dict:
    if ioc_type not in _DEVICE_TYPES:   # IOC Management takes the same types: no SHA-1
        return section("policy", [], note="HashTypeUnsupported")
    # Both values are validated (hex, an address or a host name): no quote can reach the filter.
    body = await api.get("/iocs/combined/indicator/v1", "IOC Management: Read",
                         filter=f"type:'{ioc_type}'+value:'{value}'", limit=common.MAX_ITEMS)
    items = []
    for ioc in body.get("resources") or []:
        if not isinstance(ioc, dict):
            continue
        scope = "global" if ioc.get("applied_globally") else f"{len(ioc.get('host_groups') or [])} host groups"
        items.append(item(ioc.get("description") or ioc.get("value") or value, action=ioc.get("action"),
                          effect=_EFFECT.get(str(ioc.get("action") or "").lower(), "listed"),
                          first=ioc.get("created_on"), last=ioc.get("expiration"),
                          info=" · ".join(filter(None, [ioc.get("severity"), scope, ", ".join(ioc.get("platforms") or [])]))))
    return section("policy", items)


async def _alerts(api: _Api, hash_kind: str, value: str) -> dict:
    perm = "Alerts: Read"
    body = await api.get("/alerts/queries/alerts/v2", perm, filter=f"{hash_kind}:'{value}'",
                         limit=20, sort="timestamp.desc")
    ids = body.get("resources") or []
    total = ((body.get("meta") or {}).get("pagination") or {}).get("total") or len(ids)
    if not ids:
        return section("alerts", [])
    found = await api.post("/alerts/entities/alerts/v2", perm, {"composite_ids": ids})
    items = [item(al.get("display_name") or al.get("name") or al.get("id"),
                  action=al.get("status"), effect="detect",
                  last=al.get("timestamp") or al.get("created_timestamp"),
                  info=" · ".join(filter(None, [(al.get("device") or {}).get("hostname"), al.get("severity_name")])))
             for al in found.get("resources") or [] if isinstance(al, dict)]
    return section("alerts", items, count=total)


async def check(cfg: dict, indicator: str, type_: str) -> dict:
    a = common.artifact(indicator, type_)
    ioc_type, value = _search(a)
    async with common.client() as c:
        api = _Api(c, cfg, await _token(c, cfg))
        sections = [run_section("seen", _seen(api, ioc_type, value)),
                    run_section("policy", _policy(api, ioc_type, value))]
        if a["type"] == "hash" and a["kind"] in ("sha256", "md5"):
            sections.append(run_section("alerts", _alerts(api, a["kind"], value)))
        try:
            return await common.finish(value, sections)
        except ToolError as e:
            if e.code == "CheckAuthFailed":
                _tokens.drop(_key(cfg))
            raise


async def test(cfg: dict) -> list[dict]:
    """Each permission the checks use, tried with a harmless query."""
    async with common.client() as c:
        api = _Api(c, cfg, await _token(c, cfg))
        probes = [
            ("IOCs (Indicators of Compromise): Read", api.get("/indicators/aggregates/devices-count/v1",
                                                              "IOCs (Indicators of Compromise): Read", ok_404=True,
                                                              type="domain", value="example.com")),
            ("Hosts: Read", api.get("/devices/queries/devices/v1", "Hosts: Read", limit=1)),
            ("IOC Management: Read", api.get("/iocs/queries/indicators/v1", "IOC Management: Read", limit=1)),
            ("Alerts: Read", api.get("/alerts/queries/alerts/v2", "Alerts: Read", limit=1)),
        ]
        return [await common.probe(name, coro) for name, coro in probes]
