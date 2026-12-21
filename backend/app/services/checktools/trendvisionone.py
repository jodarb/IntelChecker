"""Trend Vision One (Trend Micro XDR): which endpoints have seen the artifact (Search API,
endpoint activity data over the last days) and whether it is a suspicious object (block or
log) or an exception (allow).

API key from Administration → API Keys (it is a long token, sent as "Authorization: Bearer"),
whose role can, in Search, "View, filter, and search" (endpoint activity) and, in Threat
Intelligence → Suspicious Object Management, "View, filter, and search" (the lists).

Endpoint activity is searched by exact value ("field:\"value\"") in every field that can hold
it; a URL by its full value in "request". Suspicious objects can't be MD5 (only SHA-1 /
SHA-256), so an MD5 is only searched in the telemetry.
"""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from app.services.checktools import common
from app.services.checktools.common import ToolError, item, request, run_section, section

TYPE = "trendvisionone"
LABEL = "Trend Vision One"
SUPPORTS = ("ip", "domain", "url", "hash")
# Trend's regional API domains: US, EU, Japan, Singapore, Australia, India, Middle East & Africa.
REGIONS = ("https://api.xdr.trendmicro.com", "https://api.eu.xdr.trendmicro.com",
           "https://api.xdr.trendmicro.co.jp", "https://api.sg.xdr.trendmicro.com",
           "https://api.au.xdr.trendmicro.com", "https://api.in.xdr.trendmicro.com",
           "https://api.mea.xdr.trendmicro.com")
FIELDS = [
    {"name": "api_base", "kind": "select", "choices": list(REGIONS), "default": REGIONS[0], "required": True},
    {"name": "api_key", "kind": "secret", "required": True},
    {"name": "lookback_days", "kind": "number", "min": 1, "max": 30, "default": 30, "required": True},
]

SEARCH = "Search: View, filter, and search"
OBJECTS = "Threat Intelligence → Suspicious Object Management: View, filter, and search"
TOP = 500          # endpoint activity records read (one page)
MAX_PAGES = 20     # list pages followed when the list can't be filtered
_WAIT = 60         # a search over the telemetry takes longer than a list

# Endpoint activity fields that can hold each kind of value.
ACTIVITY_FIELDS = {
    "sha256": ("objectFileHashSha256", "processFileHashSha256", "parentFileHashSha256", "srcFileHashSha256"),
    "sha1": ("objectFileHashSha1", "processFileHashSha1", "parentFileHashSha1", "srcFileHashSha1"),
    "md5": ("objectFileHashMd5", "processFileHashMd5", "parentFileHashMd5", "srcFileHashMd5"),
    "ip": ("dst", "src", "objectIp", "objectIps"),
    "domain": ("hostName", "objectHostName"),
    "url": ("request",),
}
_OBJECT_TYPE = {"sha256": "fileSha256", "sha1": "fileSha1", "ipv4": "ip", "ipv6": "ip", "domain": "domain"}
_EFFECT = {"block": "block", "log": "detect"}


def activity_query(a: dict) -> str:
    """The TMV1-Query: an exact match on every field that can hold the value. Values are
    validated before (hex, an address, a host name, a URL without quotes or backslashes)."""
    if a["type"] == "hash":
        fields, value = ACTIVITY_FIELDS[a["kind"]], a["value"]
    elif a["type"] == "url":
        fields, value = ACTIVITY_FIELDS["url"], a["value"]
    elif a["kind"] in ("ipv4", "ipv6"):
        fields, value = ACTIVITY_FIELDS["ip"], a["value"]
    else:
        fields, value = ACTIVITY_FIELDS["domain"], a["value"]
    if '"' in value or "\\" in value:   # never reached: artifact() validated it
        raise ToolError("InvalidIndicator", "That value can't be searched in Trend Vision One.")
    return " or ".join(f'{f}:"{value}"' for f in fields)


def objects(a: dict) -> list[tuple[str, str]]:
    """(object type, value) pairs to look for in the suspicious object lists."""
    if a["type"] == "hash":
        kind = _OBJECT_TYPE.get(a["kind"])
        return [(kind, a["value"])] if kind else []
    if a["type"] == "url":
        return [("url", a["value"]), (_OBJECT_TYPE[a["kind"]], a["host"])]
    return [(_OBJECT_TYPE[a["kind"]], a["value"])]


def object_filter(pairs: list[tuple[str, str]]) -> str:
    return " or ".join(f"{k} eq '{v}'" for k, v in pairs)


def _when(days: int) -> tuple[str, str]:
    end = datetime.now(timezone.utc).replace(microsecond=0)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return (end - timedelta(days=days)).strftime(fmt), end.strftime(fmt)


class _Api:
    def __init__(self, c, cfg: dict):
        self.c, self.base = c, cfg["api_base"]
        self.headers = {"Authorization": f"Bearer {cfg['api_key']}", "Accept": "application/json"}

    async def get(self, path_or_url: str, permission: str, headers: dict | None = None, wait: float = 25,
                  **params) -> dict:
        url = path_or_url if path_or_url.startswith("https://") else f"{self.base}/v3.0{path_or_url}"
        r = await request(self.c, LABEL, "GET", url, permission=permission, wait=wait,
                          headers={**self.headers, **(headers or {})}, params=params or None)
        body = common.json_body(r, LABEL)
        return body if isinstance(body, dict) else {}

    def next_link(self, body: dict) -> str | None:
        """The next page, only on the same API host (the key never goes anywhere else)."""
        link = body.get("nextLink")
        if isinstance(link, str) and urlsplit(link).netloc == urlsplit(self.base).netloc \
                and link.startswith("https://"):
            return link
        return None

    async def activities(self, query: str, days: int, top: int = TOP, mode: str | None = None) -> dict:
        start, end = _when(days)
        params = {"startDateTime": start, "endDateTime": end, "top": top}
        if mode:
            params["mode"] = mode
        return await self.get("/search/endpointActivities", SEARCH, {"TMV1-Query": query}, wait=_WAIT, **params)

    async def listed(self, path: str, pairs: list[tuple[str, str]]) -> tuple[list[dict], bool]:
        """The list's objects matching the pairs, and whether all of it was read. Filtered on
        the server (TMV1-Filter); if the filter is refused, the list is read page by page."""
        wanted = {(k, v.lower()) for k, v in pairs}

        def matching(items) -> list[dict]:
            out = []
            for o in items if isinstance(items, list) else []:
                kind = o.get("type") if isinstance(o, dict) else None
                value = o.get(kind) if kind else None
                if isinstance(value, str) and (kind, value.lower()) in wanted:
                    out.append(o)
            return out

        try:
            body = await self.get(path, OBJECTS, {"TMV1-Filter": object_filter(pairs)})
            return matching(body.get("items")), True
        except ToolError as e:
            if e.fatal or e.code != "CheckHttpError":
                raise
        found, url = [], path
        for _ in range(MAX_PAGES):
            body = await self.get(url, OBJECTS)
            found += matching(body.get("items"))
            url = self.next_link(body)
            if not url:
                return found, True
        return found, False


async def _seen(api: _Api, a: dict, days: int) -> dict:
    body = await api.activities(activity_query(a), days)
    hosts: dict[str, dict] = {}
    for e in body.get("items") or []:
        if not isinstance(e, dict):
            continue
        name = e.get("endpointHostName") or e.get("endpointGuid") or "?"
        when = common.iso(e.get("eventTime"))
        h = hosts.setdefault(name, {"count": 0, "first": when, "last": when, "info": None})
        h["count"] += 1
        if when:
            h["first"] = min(filter(None, (h["first"], when)))
            h["last"] = max(filter(None, (h["last"], when)))
        h["info"] = h["info"] or e.get("processFilePath") or e.get("objectFilePath") or e.get("request")
    items = sorted((item(n, count=h["count"], first=h["first"], last=h["last"], info=h["info"])
                    for n, h in hosts.items()), key=lambda i: i["last"] or "", reverse=True)
    return section("seen", items, note="MoreEvents" if api.next_link(body) else None)


async def _policy(api: _Api, a: dict) -> dict:
    pairs = objects(a)
    if not pairs:
        return section("policy", [], note="NoMd5Objects")
    suspicious, whole = await api.listed("/threatintel/suspiciousObjects", pairs)
    exceptions, whole_ex = await api.listed("/threatintel/suspiciousObjectExceptions", pairs)
    items = [item(o.get(o["type"]), action=o.get("scanAction"),
                  effect=_EFFECT.get(str(o.get("scanAction") or "").lower(), "listed"),
                  first=o.get("lastModifiedDateTime"), last=o.get("expiredDateTime"),
                  info=" · ".join(filter(None, [o.get("type"), o.get("riskLevel"), o.get("description"),
                                                "in exception list" if o.get("inExceptionList") else None])))
             for o in suspicious]
    items += [item(o.get(o["type"]), action="exception", effect="allow", first=o.get("lastModifiedDateTime"),
                   info=" · ".join(filter(None, [o.get("type"), o.get("description")])))
              for o in exceptions]
    return section("policy", items, note=None if whole and whole_ex else "ListPartial")


async def check(cfg: dict, indicator: str, type_: str) -> dict:
    a = common.artifact(indicator, type_)
    async with common.client(_WAIT) as c:
        api = _Api(c, cfg)
        return await common.finish(a["value"],
                                   [run_section("seen", _seen(api, a, int(cfg.get("lookback_days") or 30))),
                                    run_section("policy", _policy(api, a))])


async def test(cfg: dict) -> list[dict]:
    async with common.client(_WAIT) as c:
        api = _Api(c, cfg)
        await api.get("/healthcheck/connectivity", "")
        return [await common.probe(SEARCH, api.activities('endpointHostName:"intelchecker-test"', 1, 1,
                                                          mode="countOnly")),
                await common.probe(OBJECTS, api.listed("/threatintel/suspiciousObjects",
                                                       [("domain", "intelchecker-test.invalid")]))]

