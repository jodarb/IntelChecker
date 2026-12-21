"""Microsoft Defender for Endpoint / XDR: which devices have seen the artifact (Advanced
Hunting over the last days) and whether it is a custom indicator (and with which action).

Entra ID app registration (client credentials) with application permissions of the API
"WindowsDefenderATP", admin consent granted:
  * AdvancedQuery.Read.All — Advanced Hunting ("seen").
  * Ti.Read.All — custom indicators ("policy").

Advanced Hunting keeps 30 days. A URL is searched in the telemetry by its host, and in the
indicators both as the full URL and by its host.
"""
import hashlib
import re

from app.services.checktools import common
from app.services.checktools.common import ToolError, item, request, run_section, section

TYPE = "defender"
LABEL = "Microsoft Defender XDR"
SUPPORTS = ("ip", "domain", "url", "hash")
APIS = ("https://api.securitycenter.microsoft.com", "https://api-eu.securitycenter.microsoft.com",
        "https://api-us.securitycenter.microsoft.com", "https://api-uk.securitycenter.microsoft.com")
_GUID = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
FIELDS = [
    {"name": "tenant_id", "kind": "text", "required": True, "pattern": _GUID},
    {"name": "client_id", "kind": "text", "required": True, "pattern": _GUID},
    {"name": "client_secret", "kind": "secret", "required": True},
    {"name": "api_base", "kind": "select", "choices": list(APIS), "default": APIS[0], "required": True},
    {"name": "lookback_days", "kind": "number", "min": 1, "max": 30, "default": 30, "required": True},
]

_SCOPE = "https://api.securitycenter.microsoft.com/.default"
_tokens = common.TokenCache()
_EFFECT = {"block": "block", "alertandblock": "block", "blockandremediate": "block", "alert": "detect",
           "audit": "detect", "warn": "detect", "allowed": "allow", "allow": "allow"}
_HASH_COLUMN = {"md5": "MD5", "sha1": "SHA1", "sha256": "SHA256"}


def _key(cfg: dict) -> tuple:
    return (cfg["id"], hashlib.sha256(f"{cfg['tenant_id']}|{cfg['client_id']}|{cfg['client_secret']}".encode()).hexdigest())


async def _token(c, cfg: dict) -> str:
    key = _key(cfg)
    token = _tokens.get(key)
    if token:
        return token
    try:
        r = await request(c, LABEL, "POST", f"https://login.microsoftonline.com/{cfg['tenant_id']}/oauth2/v2.0/token",
                          data={"grant_type": "client_credentials", "client_id": cfg["client_id"],
                                "client_secret": cfg["client_secret"], "scope": _SCOPE})
    except ToolError as e:
        # An unknown app or tenant is a 400, which request() leaves to the section.
        if e.fatal:
            raise
        raise ToolError("CheckAuthFailed", f"Entra ID refused the app: {_first_line(e.message)}")
    body = common.json_body(r, LABEL)
    if not isinstance(body, dict) or not body.get("access_token"):
        raise ToolError("CheckAuthFailed", "Entra ID gave no access token for the app.")
    _tokens.put(key, body["access_token"], body.get("expires_in"))
    return body["access_token"]


def _first_line(message: str) -> str:
    # Entra ID's description starts with a code (AADSTS7000215: …) and goes on with trace ids.
    return message.splitlines()[0][:300]


def kql(a: dict, days: int) -> str:
    """The Advanced Hunting query: per device, how many events, first and last. Values are
    validated before (hex, an address, a host name): none can hold a quote."""
    since = f"Timestamp > ago({int(days)}d)"
    if a["type"] == "hash":
        col = _HASH_COLUMN[a["kind"]]
        tables = ("DeviceProcessEvents", "DeviceFileEvents", "DeviceImageLoadEvents", "DeviceEvents")
        source = "union " + ", ".join(f"({t} | where {since} and {col} =~ v)" for t in tables)
    elif a["kind"] in ("ipv4", "ipv6"):
        source = (f"union (DeviceNetworkEvents | where {since} and (RemoteIP == v or LocalIP == v)), "
                  f"(DeviceLogonEvents | where {since} and RemoteIP == v)")
    else:
        source = f"DeviceNetworkEvents | where {since} and RemoteUrl has v"
    value = a["value"] if a["type"] == "hash" else a["host"]
    if not re.fullmatch(r"[0-9A-Za-z.:_-]+", value):   # never reached: artifact() validated it
        raise ToolError("InvalidIndicator", "That value can't be searched in Advanced Hunting.")
    return (f'let v = "{value}";\n{source}\n'
            "| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), "
            "Actions = make_set(ActionType, 5) by DeviceName\n"
            f"| order by LastSeen desc\n| take {common.MAX_ITEMS + 1}")


class _Api:
    def __init__(self, c, cfg: dict, token: str):
        self.c, self.base = c, cfg["api_base"]
        self.headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    async def hunt(self, query: str) -> list[dict]:
        r = await request(self.c, LABEL, "POST", f"{self.base}/api/advancedqueries/run",
                          permission="AdvancedQuery.Read.All", headers=self.headers, json={"Query": query})
        return common.json_body(r, LABEL).get("Results") or []

    async def indicators(self, values: list[str]) -> list[dict]:
        flt = " or ".join(f"indicatorValue eq '{v.replace(chr(39), chr(39) * 2)}'" for v in values)
        r = await request(self.c, LABEL, "GET", f"{self.base}/api/indicators", permission="Ti.Read.All",
                          headers=self.headers, params={"$filter": flt, "$top": common.MAX_ITEMS})
        return common.json_body(r, LABEL).get("value") or []


async def _seen(api: _Api, a: dict, days: int) -> dict:
    rows = await api.hunt(kql(a, days))
    items = [item(r.get("DeviceName") or "?", count=r.get("Events"), first=r.get("FirstSeen"), last=r.get("LastSeen"),
                  info=", ".join(r.get("Actions") or []) or None) for r in rows if isinstance(r, dict)]
    # One row more than shown: there are more devices than the ones listed.
    note = "MoreDevices" if len(items) > common.MAX_ITEMS else "UrlByHost" if a["type"] == "url" else None
    return section("seen", items, note=note)


async def _policy(api: _Api, a: dict) -> dict:
    if a["type"] == "hash":
        values = [a["value"], a["value"].upper()]
    elif a["type"] == "url":
        values = [a["value"], a["host"]]
    else:
        values = [a["value"]]
    items = [item(i.get("title") or i.get("indicatorValue"), action=i.get("action"),
                  effect=_EFFECT.get(str(i.get("action") or "").lower(), "listed"),
                  first=i.get("creationTimeDateTimeUtc"), last=i.get("expirationTime"),
                  info=" · ".join(filter(None, [i.get("indicatorType"), i.get("indicatorValue"), i.get("severity"),
                                                ", ".join(i.get("rbacGroupNames") or [])])))
             for i in await api.indicators(values) if isinstance(i, dict)]
    return section("policy", items)


async def check(cfg: dict, indicator: str, type_: str) -> dict:
    a = common.artifact(indicator, type_)
    async with common.client(30) as c:
        api = _Api(c, cfg, await _token(c, cfg))
        try:
            return await common.finish(a["value"],
                                       [run_section("seen", _seen(api, a, int(cfg.get("lookback_days") or 30))),
                                        run_section("policy", _policy(api, a))])
        except ToolError as e:
            if e.code == "CheckAuthFailed":
                _tokens.drop(_key(cfg))
            raise


async def test(cfg: dict) -> list[dict]:
    async with common.client(30) as c:
        api = _Api(c, cfg, await _token(c, cfg))
        return [await common.probe("AdvancedQuery.Read.All", api.hunt("DeviceInfo | take 1")),
                await common.probe("Ti.Read.All", api.indicators(["example.com"]))]
