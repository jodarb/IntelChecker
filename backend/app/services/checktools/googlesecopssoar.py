"""Google SecOps SOAR (formerly Siemplify): the cases in which the artifact is an involved
entity (alerts), and the entity itself as the SOAR knows it — in which environments, in how
many cases, whether suspicious or an internal asset (seen).

Two ways in, same searches:

  * "appkey": the SOAR's own API (https://<tenant>.siemplify-soar.com/api/external/v1) with
    an API key of Settings → Advanced → API Keys whose permission group can use Search.
    Google turns that API and its keys off on March 31, 2027.
  * "service_account": the same searches through the Chronicle API (v1alpha,
    legacySearches:*), with a Google Cloud service account mapped to a SOAR permission group
    (Settings → Advanced → Group Mappings) and the IAM permissions
    chronicle.legacySearches.searchCases / searchEntities. Its token is the one of the
    Google SecOps tool.

SOAR keeps entity identifiers in upper case, so the value is searched in upper case.
"""
from datetime import datetime, timedelta, timezone

from app.services.checktools import common, googlesecops
from app.services.checktools.common import ToolError, item, request, run_section, section

TYPE = "googlesecopssoar"
LABEL = "Google SecOps SOAR"
SUPPORTS = ("ip", "domain", "url", "hash")
AUTH = ("appkey", "service_account")
PERMISSION_CASES = {"appkey": "a permission group with access to Search (cases)",
                    "service_account": "chronicle.legacySearches.searchCases"}
PERMISSION_ENTITIES = {"appkey": "a permission group with access to Search (entities)",
                       "service_account": "chronicle.legacySearches.searchEntities"}
PAGE = 50          # cases read
ENTITY_PAGE = 100  # entities read: the search matches parts of identifiers too
_WAIT = 60         # the entity search of a big tenant takes ~30 s

FIELDS = [
    {"name": "auth", "kind": "select", "required": True, "default": "appkey", "choices": list(AUTH)},
    {"name": "soar_url", "kind": "text", "required": False, "when": ["auth", "appkey"],
     "pattern": r"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$"},
    {"name": "app_key", "kind": "secret", "required": False, "when": ["auth", "appkey"]},
    {"name": "region", "kind": "text", "required": False, "default": "us", "when": ["auth", "service_account"],
     "pattern": googlesecops._REGION},
    {"name": "project_id", "kind": "text", "required": False, "when": ["auth", "service_account"],
     "pattern": googlesecops._PROJECT},
    {"name": "customer_id", "kind": "text", "required": False, "when": ["auth", "service_account"],
     "pattern": googlesecops._CUSTOMER},
    {"name": "service_account", "kind": "secret", "required": False, "multiline": True,
     "when": ["auth", "service_account"], "check": googlesecops._check_service_account},
    # Names as the SOAR shows them, comma-separated; empty = every environment the key sees.
    {"name": "environments", "kind": "text", "required": False, "pattern": r"^[^\"\\\x00-\x1f\x7f]*$"},
    {"name": "lookback_days", "kind": "number", "min": 1, "max": 365, "default": 90, "required": True},
]


def validate(settings: dict, secrets: dict) -> str | None:
    """What the chosen way in still lacks, or None (checked when the tool is saved)."""
    need = (("soar_url", "app_key") if settings.get("auth") == "appkey"
            else ("region", "project_id", "customer_id", "service_account"))
    missing = [n for n in need if not (settings.get(n) or secrets.get(n))]
    return f"{', '.join(missing)} {'is' if len(missing) == 1 else 'are'} required with this authentication." if missing else None


def environments(cfg: dict) -> list[str]:
    return [e.strip() for e in str(cfg.get("environments") or "").split(",") if e.strip()]


# ── The two ways in ───────────────────────────────────────────────────────────

async def _call(c, cfg: dict, method: str, body: dict, permission: dict) -> dict:
    """POST one search, by the AppKey API or the Chronicle API. method: "cases" / "entities"."""
    mode = cfg.get("auth") or "appkey"
    if mode == "appkey":
        path = {"cases": "CaseSearchEverything", "entities": "EntitySearchEverything"}[method]
        url = f"{str(cfg['soar_url']).rstrip('/')}/api/external/v1/search/{path}"
        headers = {"AppKey": cfg["app_key"]}
    else:
        path = {"cases": "legacyCaseSearchEverything", "entities": "legacyEntitySearchEverything"}[method]
        url = f"{googlesecops.instance_url(cfg, 'v1alpha')}/legacySearches:{path}"
        headers = {"Authorization": f"Bearer {await googlesecops.access_token(c, cfg)}"}
    r = await request(c, LABEL, "POST", url, permission=permission[mode], wait=_WAIT, json=body,
                      headers={**headers, "Accept": "application/json"})
    out = common.json_body(r, LABEL)
    return out if isinstance(out, dict) else {}


def case_body(value: str, cfg: dict, days: int, page_size: int = PAGE) -> dict:
    end = datetime.now(timezone.utc).replace(microsecond=0)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    body = {"involvedEntity": value, "timeRangeFilter": 0,   # CUSTOM: startTime / endTime, by creation time
            "startTime": (end - timedelta(days=days)).strftime(fmt), "endTime": end.strftime(fmt),
            "requestedPage": 0, "pageSize": page_size, "sortBy": {"sortBy": "Time", "sortOrder": 0}}
    if environments(cfg):
        body["environments"] = environments(cfg)
    return body


def entity_body(value: str, cfg: dict, page_size: int = ENTITY_PAGE) -> dict:
    body = {"term": value, "requestedPage": 0, "pageSize": page_size}
    if environments(cfg):
        body["environmentsName"] = environments(cfg)
    return body


# ── Results ───────────────────────────────────────────────────────────────────

_PRIORITY = {-1: "Informative", 0: None, 40: "Low", 60: "Medium", 80: "High", 100: "Critical"}
_CLOSE_REASON = {0: "Malicious", 1: "Not malicious", 2: "Maintenance", 3: "Inconclusive", 4: "Unknown"}


def _enum(value, names: dict, prefix: str = "") -> str | None:
    """An enum as the AppKey API (numbers) or the Chronicle API (names) gives it."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return names.get(value)
    text = str(value)
    if text.lstrip("-").isdigit():
        return names.get(int(text))
    text = text.removeprefix(prefix).replace("_", " ").strip().capitalize()
    return text or None


def _status(case: dict) -> str:
    if not case.get("isCaseClosed"):
        return "Open"
    reason = _enum(case.get("closeReason"), _CLOSE_REASON, "CLOSE_REASON_")
    return f"Closed: {reason}" if reason else "Closed"


def _case(case: dict) -> dict:
    names = [str(n) for n in case.get("alertNames") or [] if n][:3]
    products = [str(p) for p in case.get("products") or [] if p][:3]
    info = " · ".join(filter(None, [case.get("environment"),
                                    _enum(case.get("priority"), _PRIORITY, "PRIORITY_"),
                                    case.get("stage"), ", ".join(names), ", ".join(products)]))
    return item(f"#{case.get('id')} {case.get('title') or ''}".strip(), action=_status(case),
                count=case.get("alertsCount"), first=common.iso(case.get("time")),
                last=common.iso(case.get("closingTime")) if case.get("isCaseClosed") else None, info=info or None)


async def _cases(c, cfg: dict, value: str) -> dict:
    body = await _call(c, cfg, "cases", case_body(value, cfg, int(cfg.get("lookback_days") or 90)), PERMISSION_CASES)
    items = [_case(x) for x in body.get("results") or [] if isinstance(x, dict)]
    try:
        total = int(body.get("totalCount"))
    except (TypeError, ValueError):
        total = len(items)
    return section("alerts", items, count=max(total, len(items)))


async def _entities(c, cfg: dict, value: str) -> dict:
    body = await _call(c, cfg, "entities", entity_body(value, cfg), PERMISSION_ENTITIES)
    items = []
    for x in body.get("results") or []:
        e = x.get("entity") if isinstance(x, dict) else None
        if not isinstance(e, dict) or str(e.get("identifier") or "").upper() != value:
            continue    # the search also matches parts of identifiers
        flags = [f for f, on in (("suspicious", e.get("isSuspicious")), ("internal asset", e.get("isInternal")),
                                 ("enriched", e.get("isEnriched"))) if on]
        items.append(item(e.get("environment") or "?", action=e.get("entityType"), count=x.get("casesCount"),
                          info=", ".join(flags) or None))
    note = "MoreEntities" if _more(body, ENTITY_PAGE) else None
    return section("seen", items, note=note)


def _more(body: dict, page_size: int) -> bool:
    try:
        return int(body.get("totalCount")) > page_size
    except (TypeError, ValueError):
        return False


async def check(cfg: dict, indicator: str, type_: str) -> dict:
    a = common.artifact(indicator, type_)
    value = a["value"].upper()
    async with common.client(_WAIT) as c:
        try:
            return await common.finish(a["value"], [run_section("seen", _entities(c, cfg, value)),
                                                    run_section("alerts", _cases(c, cfg, value))])
        except ToolError as e:
            if e.code == "CheckAuthFailed" and cfg.get("auth") == "service_account":
                googlesecops.drop_token(cfg)
            raise


async def test(cfg: dict) -> list[dict]:
    mode = cfg.get("auth") or "appkey"
    probe = "192.0.2.1"    # documentation address: never in a case
    async with common.client(_WAIT) as c:
        return [await common.probe(PERMISSION_CASES[mode], _call(c, cfg, "cases", case_body(probe, cfg, 1, 1),
                                                                  PERMISSION_CASES)),
                await common.probe(PERMISSION_ENTITIES[mode], _call(c, cfg, "entities", entity_body(probe, cfg, 1),
                                                                     PERMISSION_ENTITIES))]
