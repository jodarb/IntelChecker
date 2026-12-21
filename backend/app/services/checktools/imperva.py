"""Imperva Cloud WAF: whether an IP or URL is in an ACL (site rules or account policies),
whether an IP led an Attack Analytics incident, and whether a domain is one of the
account's sites.

API key (Cloud Security Console → Account → API Keys) with a role that can read sites,
policies and Attack Analytics. account_id: the account (or sub-account) to look in;
empty = the key's own.

"Seen" comes from Attack Analytics: the incidents of the last days whose main attacking
IP is that one (Imperva gives no search of every request). URL rules only apply to the
URL's host when it is one of the sites.
"""
import time

from app.services.checktools import common
from app.services.checktools.common import ToolError, item, request, run_section, section

TYPE = "imperva"
LABEL = "Imperva Cloud WAF"
SUPPORTS = ("ip", "domain", "url")
FIELDS = [
    {"name": "api_id", "kind": "text", "required": True, "pattern": r"^[0-9]{1,20}$"},
    {"name": "api_key", "kind": "secret", "required": True},
    {"name": "account_id", "kind": "text", "required": False, "pattern": r"^[0-9]{1,20}$"},
    {"name": "lookback_days", "kind": "number", "min": 1, "max": 90, "default": 30, "required": True},
]
_MY = "https://my.imperva.com"
_API = "https://api.imperva.com"
_MAX_SITE_PAGES = 10
_SITE_PAGE = 100
# Imperva's v1 API answers HTTP 200 with its own result code: these mean the key or account.
_AUTH_CODES = {9403, 9411, 9415}
_EFFECT = {"block": "block", "block_ip": "block", "block_user": "block", "block_request": "block",
           "allow": "allow", "whitelist": "allow", "alert": "detect"}


def _headers(cfg: dict) -> dict:
    return {"x-API-Id": cfg["api_id"], "x-API-Key": cfg["api_key"], "Accept": "application/json"}


async def _v1(c, cfg: dict, path: str, permission: str, **params) -> dict:
    if cfg.get("account_id"):
        params.setdefault("account_id", cfg["account_id"])
    r = await request(c, LABEL, "POST", f"{_MY}{path}", permission=permission, headers=_headers(cfg), data=params)
    body = common.json_body(r, LABEL)
    res = body.get("res") if isinstance(body, dict) else None
    if res not in (0, "0", None):
        message = body.get("res_message") or f"result {res}"
        if int(res) in _AUTH_CODES:
            raise ToolError("CheckAuthFailed", f"{LABEL} refused the key or account: {message}")
        raise ToolError("CheckHttpError", f"{LABEL}: {message}", fatal=False)
    return body


async def _v2(c, cfg: dict, path: str, permission: str, **params) -> dict | list:
    r = await request(c, LABEL, "GET", f"{_API}{path}", permission=permission, headers=_headers(cfg), params=params)
    return common.json_body(r, LABEL)


async def _account(c, cfg: dict) -> str:
    if cfg.get("account_id"):
        return cfg["account_id"]
    body = await _v1(c, cfg, "/api/prov/v1/account", "Account: read")
    acc = (body.get("account") or {}).get("account_id")
    if not acc:
        raise ToolError("CheckBadConfig", f"{LABEL} didn't say which account the key belongs to: set the account id.")
    return str(acc)


async def _sites(c, cfg: dict) -> list[dict]:
    sites = []
    for page in range(_MAX_SITE_PAGES):
        body = await _v1(c, cfg, "/api/prov/v1/sites/list", "Sites: read", page_size=_SITE_PAGE, page_num=page)
        batch = [s for s in body.get("sites") or [] if isinstance(s, dict)]
        sites.extend(batch)
        if len(batch) < _SITE_PAGE:
            break
    return sites


def _acl(site: dict, rule_id: str) -> dict:
    rules = (((site.get("security") or {}).get("acls") or {}).get("rules")) or []
    return next((r for r in rules if isinstance(r, dict) and r.get("id") == rule_id), {})


def url_matches(path: str, rule_url: str, pattern: str) -> bool:
    """Imperva's URL patterns: equals, prefix, suffix, contains (and their negations, never
    a match here: they are exceptions, not rules about this URL)."""
    pattern = (pattern or "equals").lower()
    rule_url = rule_url or ""
    return {"equals": path == rule_url, "prefix": path.startswith(rule_url), "suffix": path.endswith(rule_url),
            "contains": rule_url in path}.get(pattern, False)


def _hosted_on(sites: list[dict], host: str) -> list[dict]:
    """The sites serving that host, or its subdomains when it is a domain."""
    return [s for s in sites if isinstance(s.get("domain"), str)
            and (s["domain"].lower() == host or s["domain"].lower().endswith("." + host))]


async def _policies(c, cfg: dict, account: str) -> list[dict]:
    body = await _v2(c, cfg, "/policies/v2/policies", "Policies: read", extended="true", caid=account)
    return [p for p in (body.get("value") if isinstance(body, dict) else body) or [] if isinstance(p, dict)]


def _policy_items(policies: list[dict], match) -> list[dict]:
    """Items for each setting of the account policies whose data matches."""
    out = []
    for p in policies:
        for s in p.get("policySettings") or []:
            if not isinstance(s, dict):
                continue
            hit = match(s.get("policySettingType"), s.get("data") or {})
            if hit:
                action = s.get("settingsAction") or p.get("policyType")
                effect = "allow" if p.get("policyType") == "WHITELIST" else _EFFECT.get(str(action or "").lower(), "listed")
                out.append(item(p.get("name") or p.get("id"), action=action, effect=effect,
                                info=" · ".join(filter(None, [hit, p.get("policyType"),
                                                              None if p.get("enabled", True) else "disabled"]))))
    return out


async def _ip_policy(c, cfg: dict, ip: str, sites: list[dict], policies: list[dict] | None) -> dict:
    items = []
    for s in sites:
        for rule_id, effect in (("api.acl.blacklisted_ips", "block"), ("api.acl.whitelisted_ips", "allow")):
            hits = [e for e in _acl(s, rule_id).get("ips") or [] if isinstance(e, str) and common.ip_in(ip, e)]
            if hits:
                items.append(item(s.get("domain") or s.get("site_id"), action=rule_id.rsplit(".", 1)[1], effect=effect,
                                  info=", ".join(hits[:5])))

    def match(kind, data):
        hits = [e for e in data.get("ips") or [] if isinstance(e, str) and common.ip_in(ip, e)] if kind == "IP" else []
        return ", ".join(hits[:5]) if hits else None
    return section("policy", items + _policy_items(policies or [], match),
                   note="PoliciesUnreadable" if policies is None else None)


async def _url_policy(c, cfg: dict, a: dict, sites: list[dict], policies: list[dict] | None) -> dict:
    mine = [s for s in sites if str(s.get("domain") or "").lower() == a["host"]]
    if not mine:
        return section("policy", [], note="NotOurSite")
    items = []
    for s in mine:
        for u in _acl(s, "api.acl.blacklisted_urls").get("urls") or []:
            if isinstance(u, dict) and url_matches(a["path"], u.get("value"), u.get("pattern")):
                items.append(item(s.get("domain"), action="blacklisted_urls", effect="block",
                                  info=f"{u.get('pattern')}: {u.get('value')}"))

    def match(kind, data):
        if kind != "URL":
            return None
        hits = [f"{u.get('pattern')}: {u.get('url')}" for u in data.get("urls") or []
                if isinstance(u, dict) and url_matches(a["path"], u.get("url"), u.get("pattern"))]
        return ", ".join(hits[:5]) if hits else None
    return section("policy", items + _policy_items(policies or [], match),
                   note="PoliciesUnreadable" if policies is None else "PolicyScope")


async def _incidents(c, cfg: dict, account: str, ip: str) -> dict:
    now = int(time.time() * 1000)
    days = int(cfg.get("lookback_days") or 30)
    body = await _v2(c, cfg, "/analytics/v1/incidents", "Attack Analytics: read", caid=account,
                     from_timestamp=now - days * 86_400_000, to_timestamp=now)
    incidents = body if isinstance(body, list) else (body.get("incidents") or body.get("value") or [])
    items = []
    for inc in incidents:
        if not isinstance(inc, dict):
            continue
        main = inc.get("dominant_attack_ip")
        main = main.get("ip") if isinstance(main, dict) else main
        if isinstance(main, str) and common.ip_in(ip, main):
            items.append(item(inc.get("main_sentence") or inc.get("id"), count=inc.get("events_count"),
                              first=common.iso(inc.get("first_event_time")), last=common.iso(inc.get("last_event_time")),
                              info=" · ".join(filter(None, [inc.get("severity"), inc.get("dominant_attacked_host", {}).get("value")
                                                            if isinstance(inc.get("dominant_attacked_host"), dict) else None]))))
    return section("seen", items, note="MainAttackerOnly")


def _asset(a: dict, sites: list[dict]) -> dict:
    items = [item(s.get("domain"), action=s.get("status"), info=f"site {s.get('site_id')}")
             for s in _hosted_on(sites, a["host"])]
    return section("asset", items)


async def check(cfg: dict, indicator: str, type_: str) -> dict:
    if type_ not in SUPPORTS:
        return common.not_applicable(LABEL, type_)
    a = common.artifact(indicator, type_)
    async with common.client(30) as c:
        account = await _account(c, cfg)
        sites = await _sites(c, cfg)
        if a["kind"] in ("ipv4", "ipv6"):
            policies = await _optional_policies(c, cfg, account)
            sections = [run_section("policy", _ip_policy(c, cfg, a["host"], sites, policies)),
                        run_section("seen", _incidents(c, cfg, account, a["host"]))]
        else:
            sections = [_done(_asset(a, sites))]
            if a["type"] == "url":
                policies = await _optional_policies(c, cfg, account)
                sections.append(run_section("policy", _url_policy(c, cfg, a, sites, policies)))
        return await common.finish(a["host"] if a["type"] != "url" else a["value"], sections)


async def _optional_policies(c, cfg: dict, account: str) -> list[dict] | None:
    """The account policies, or None when the key can't read them (site ACLs still count)."""
    try:
        return await _policies(c, cfg, account)
    except ToolError as e:
        if e.fatal:
            raise
        return None


async def _done(value):
    return value


async def test(cfg: dict) -> list[dict]:
    async with common.client(30) as c:
        account = await _account(c, cfg)
        now = int(time.time() * 1000)
        return [await common.probe("Sites: read", _v1(c, cfg, "/api/prov/v1/sites/list", "Sites: read", page_size=1, page_num=0)),
                await common.probe("Policies: read", _policies(c, cfg, account)),
                await common.probe("Attack Analytics: read", _v2(c, cfg, "/analytics/v1/incidents", "Attack Analytics: read",
                                                                 caid=account, from_timestamp=now - 86_400_000, to_timestamp=now))]
