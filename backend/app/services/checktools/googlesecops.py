"""Google Security Operations (Google SecOps SIEM, formerly Chronicle): which assets appear in
events with the artifact (UDM search over the last days, every log source ingested).

A Google Cloud service account of the project the SecOps instance is bound to, with a role
that has chronicle.events.udmSearch (e.g. Chronicle API Viewer); its JSON key is pasted
whole. The instance is found by region, project and customer ID (SecOps → Settings → SIEM
Settings → Profile). Uses the Chronicle API (v1), not the Backstory API Google is retiring.

A SIEM has no block lists: only "seen". Each value is matched exactly (nocase) in every UDM
field that can hold it.
"""
import base64
import hashlib
import json
import time
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.services.checktools import common
from app.services.checktools.common import ToolError, item, request, run_section, section

TYPE = "googlesecops"
LABEL = "Google SecOps"
SUPPORTS = ("ip", "domain", "url", "hash")
TOKEN_URL = "https://oauth2.googleapis.com/token"     # fixed: never the token_uri of the pasted file
SCOPE = "https://www.googleapis.com/auth/cloud-platform"
PERMISSION = "chronicle.events.udmSearch (e.g. role Chronicle API Viewer)"
LIMIT = 1000       # events read
_WAIT = 60         # a search over the SIEM takes longer than a list

# Values pasted by the admin: the region is a DNS label, the rest single path segments.
_REGION = r"^[a-z](?:[a-z0-9-]{0,51}[a-z0-9])?$"
_PROJECT = r"^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$"
_CUSTOMER = r"^[A-Za-z0-9-]{1,64}$"


def service_account(text: str) -> dict:
    """The service account key file, checked: raises ValueError saying what is wrong."""
    try:
        sa = json.loads(text)
    except ValueError:
        raise ValueError("it isn't the JSON of a key file.")
    if not isinstance(sa, dict) or sa.get("type") != "service_account":
        raise ValueError('it isn\'t a service account key file ("type": "service_account").')
    if not isinstance(sa.get("client_email"), str) or "@" not in sa["client_email"]:
        raise ValueError("the key file has no client_email.")
    try:
        key = serialization.load_pem_private_key(str(sa.get("private_key") or "").encode(), password=None)
    except (ValueError, TypeError):
        raise ValueError("the key file's private_key can't be read.")
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("the key file's private_key isn't an RSA key.")
    return {"client_email": sa["client_email"], "private_key_id": sa.get("private_key_id"), "key": key}


def _check_service_account(text: str) -> str | None:
    try:
        service_account(text)
    except ValueError as e:
        return str(e)
    return None


FIELDS = [
    {"name": "region", "kind": "text", "required": True, "default": "us", "pattern": _REGION},
    {"name": "project_id", "kind": "text", "required": True, "pattern": _PROJECT},
    {"name": "customer_id", "kind": "text", "required": True, "pattern": _CUSTOMER},
    {"name": "service_account", "kind": "secret", "required": True, "multiline": True,
     "check": _check_service_account},
    {"name": "lookback_days", "kind": "number", "min": 1, "max": 90, "default": 30, "required": True},
]

# UDM fields that can hold each kind of value.
UDM_FIELDS = {
    "ip": ("principal.ip", "target.ip", "src.ip"),
    "domain": ("target.hostname", "network.dns.questions.name"),
    "url": ("target.url",),
    "hash": ("target.file.{k}", "principal.process.file.{k}", "target.process.file.{k}", "src.file.{k}"),
}
_tokens = common.TokenCache()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def assertion(sa: dict, now: int | None = None) -> str:
    """The signed JWT (RS256) exchanged for an access token."""
    now = int(time.time()) if now is None else now
    header = {"alg": "RS256", "typ": "JWT", **({"kid": sa["private_key_id"]} if sa.get("private_key_id") else {})}
    claims = {"iss": sa["client_email"], "scope": SCOPE, "aud": TOKEN_URL, "iat": now, "exp": now + 3600}
    signing = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    signature = sa["key"].sign(signing.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing}.{_b64(signature)}"


def _key(cfg: dict) -> tuple:
    return (cfg["id"], hashlib.sha256(cfg["service_account"].encode()).hexdigest())


async def access_token(c, cfg: dict) -> str:
    """An access token for the service account of cfg["service_account"] (also used by
    the SOAR tool), cached per tool and key."""
    key = _key(cfg)
    token = _tokens.get(key)
    if token:
        return token
    try:
        sa = service_account(cfg["service_account"])
    except ValueError as e:
        raise ToolError("CheckAuthFailed", f"The service account key: {e}")
    try:
        r = await request(c, LABEL, "POST", TOKEN_URL,
                          data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion(sa)})
    except ToolError as e:
        # A refused key is a 400 (invalid_grant), which request() leaves to the section.
        if e.fatal:
            raise
        raise ToolError("CheckAuthFailed", f"Google refused the service account: {e.message}")
    body = common.json_body(r, LABEL)
    if not isinstance(body, dict) or not body.get("access_token"):
        raise ToolError("CheckAuthFailed", "Google gave no access token for the service account.")
    _tokens.put(key, body["access_token"], body.get("expires_in"))
    return body["access_token"]


def drop_token(cfg: dict) -> None:
    _tokens.drop(_key(cfg))


def instance_url(cfg: dict, version: str = "v1") -> str:
    region = cfg["region"]
    return (f"https://{region}-chronicle.googleapis.com/{version}/projects/{cfg['project_id']}"
            f"/locations/{region}/instances/{cfg['customer_id']}")


def udm_query(a: dict) -> str:
    """The UDM search: an exact, case-insensitive match on every field that can hold the
    value. Values are validated before: none can hold a quote or a backslash."""
    if a["type"] == "hash":
        fields = [f.format(k=a["kind"]) for f in UDM_FIELDS["hash"]]
    elif a["type"] == "url":
        fields = list(UDM_FIELDS["url"])
    elif a["kind"] in ("ipv4", "ipv6"):
        fields = list(UDM_FIELDS["ip"])
    else:
        fields = list(UDM_FIELDS["domain"])
    value = a["value"]
    if '"' in value or "\\" in value:   # never reached: artifact() validated it
        raise ToolError("InvalidIndicator", "That value can't be searched in Google SecOps.")
    # IP fields aren't strings: nocase only where the value is text.
    mod = "" if a["kind"] in ("ipv4", "ipv6") and a["type"] != "url" else " nocase"
    return " OR ".join(f'{f} = "{value}"{mod}' for f in fields)


async def _search(c, cfg: dict, token: str, query: str, days: int, limit: int = LIMIT) -> dict:
    end = datetime.now(timezone.utc).replace(microsecond=0)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    r = await request(c, LABEL, "GET", f"{instance_url(cfg)}:udmSearch", permission=PERMISSION, wait=_WAIT,
                      headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                      params={"query": query, "timeRange.start_time": (end - timedelta(days=days)).strftime(fmt),
                              "timeRange.end_time": end.strftime(fmt), "limit": limit})
    body = common.json_body(r, LABEL)
    return body if isinstance(body, dict) else {}


def _asset(udm: dict) -> str:
    principal = udm.get("principal") or {}
    ips = principal.get("ip") or []
    return (principal.get("hostname") or (principal.get("asset") or {}).get("hostname")
            or (ips[0] if isinstance(ips, list) and ips else None) or "?")


async def _seen(c, cfg: dict, token: str, a: dict, days: int) -> dict:
    body = await _search(c, cfg, token, udm_query(a), days)
    assets: dict[str, dict] = {}
    for e in body.get("events") or []:
        udm = e.get("udm") if isinstance(e, dict) else None
        if not isinstance(udm, dict):
            continue
        meta = udm.get("metadata") or {}
        when = meta.get("eventTimestamp")
        h = assets.setdefault(_asset(udm), {"count": 0, "first": when, "last": when, "products": set()})
        h["count"] += 1
        if when:
            h["first"] = min(filter(None, (h["first"], when)))
            h["last"] = max(filter(None, (h["last"], when)))
        if meta.get("productName"):
            h["products"].add(str(meta["productName"]))
    items = sorted((item(n, count=h["count"], first=h["first"], last=h["last"],
                         info=", ".join(sorted(h["products"])[:5]) or None) for n, h in assets.items()),
                   key=lambda i: i["last"] or "", reverse=True)
    return section("seen", items, note="MoreEvents" if body.get("moreDataAvailable") else None)


async def check(cfg: dict, indicator: str, type_: str) -> dict:
    a = common.artifact(indicator, type_)
    async with common.client(_WAIT) as c:
        token = await access_token(c, cfg)
        try:
            return await common.finish(a["value"], [run_section(
                "seen", _seen(c, cfg, token, a, int(cfg.get("lookback_days") or 30)))])
        except ToolError as e:
            if e.code == "CheckAuthFailed":
                drop_token(cfg)
            raise


async def test(cfg: dict) -> list[dict]:
    async with common.client(_WAIT) as c:
        token = await access_token(c, cfg)
        return [await common.probe(PERMISSION, _search(c, cfg, token, 'principal.ip = "192.0.2.1"', 1, 1))]
