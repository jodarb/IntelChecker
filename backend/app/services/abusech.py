"""ThreatFox (abuse.ch) — malware indicators: C2 servers, payload URLs, samples.

`search_ioc` matches substrings: "evil.com" also returns "notevil.com", "1.2.3.4" also
"1.2.3.45:443", and "github.com" hundreds of payload URLs hosted there. So the answer
is filtered: only indicators that *are* what was asked stay in `data` (the verdict);
for a domain or a URL, others on the same host go to `related`, which is context — a
malware URL on GitHub doesn't make GitHub malicious.
"""
import httpx
from app.core.connectors import secret
from app.core.domains import host_of

_URL = "https://threatfox-api.abuse.ch/api/v1/"


async def _query(search_term: str) -> dict:
    if not secret("ABUSECH_AUTH_KEY"):
        return {"error": {"code": "MissingApiKey", "message": "abuse.ch API key is not configured."}}

    async with httpx.AsyncClient(timeout=15) as client:
        try:
            r = await client.post(
                _URL,
                json={"query": "search_ioc", "search_term": search_term},
                headers={"Auth-Key": secret("ABUSECH_AUTH_KEY")},
            )
        except httpx.TimeoutException:
            return {"error": {"code": "Timeout", "message": "ThreatFox request timed out after 15 s."}}
        except httpx.RequestError:
            return {"error": {"code": "NetworkError", "message": "Could not reach ThreatFox."}}

    if r.status_code == 401:
        return {"error": {"code": "Unauthorized", "message": "Invalid abuse.ch API key."}}
    if r.status_code == 429:
        return {"error": {"code": "RateLimitExceeded", "message": "ThreatFox rate limit exceeded."}}
    if not r.is_success:
        return {"error": {"code": "HttpError", "message": f"ThreatFox returned HTTP {r.status_code}."}}

    data = r.json()
    query_status = data.get("query_status", "")

    if query_status == "no_result":
        return {"query_status": "no_result", "data": []}
    if query_status != "ok":
        return {"error": {"code": "ApiError", "message": f"ThreatFox error: {query_status}"}}

    return data


_MAX_RELATED = 10


def _ioc_host(ioc: dict) -> str:
    """Host of an IOC: "1.2.3.4:443" → "1.2.3.4", a URL → its hostname, "" for hashes."""
    kind, value = str(ioc.get("ioc_type") or ""), str(ioc.get("ioc") or "").strip()
    if kind == "ip:port":
        return value.rsplit(":", 1)[0].strip("[]").lower()
    return host_of(value, kind) if kind in ("domain", "url") else ""


def _same_url(a: str, b: str) -> bool:
    """Same URL, whatever the scheme, the case of the host or a trailing slash."""
    def key(url: str) -> tuple[str, str]:
        rest = url.strip().split("://", 1)[-1]
        host, _, path = rest.partition("/")
        return host.lower(), path.rstrip("/")
    return key(a) == key(b)


def _split(result: dict, host: str, is_match) -> dict:
    if "error" in result:
        return result
    same_host = [i for i in result.get("data") or [] if isinstance(i, dict) and _ioc_host(i) == host]
    matches = [i for i in same_host if is_match(i)]
    related = [i for i in same_host if not is_match(i)]
    return {**result, "query_status": "ok" if matches else "no_result", "data": matches,
            "related_total": len(related), "related": related[:_MAX_RELATED]}


async def check_ip(ip: str) -> dict:
    # Anything on the address (its ports, URLs served from it) is about the address.
    host = ip.strip().lower()
    return _split(await _query(host), host, lambda i: True)


async def check_domain(domain: str) -> dict:
    host = host_of(domain, "domain")
    return _split(await _query(host), host, lambda i: i.get("ioc_type") == "domain")


async def check_url(url: str) -> dict:
    # By host, not by URL: it also finds the URL's domain or address listed as C2.
    host = host_of(url, "url")
    if not host:
        return {"query_status": "no_result", "data": []}
    return _split(await _query(host), host,
                  lambda i: i.get("ioc_type") != "url" or _same_url(str(i.get("ioc") or ""), url))


async def check_hash(hash_value: str) -> dict:
    return await _query(hash_value)


async def dispatch(indicator: str, type: str) -> dict:
    handlers = {"ip": check_ip, "domain": check_domain, "url": check_url, "hash": check_hash}
    handler = handlers.get(type)
    if not handler:
        return {"error": {"code": "UnsupportedType", "message": f"ThreatFox does not support type '{type}'."}}
    return await handler(indicator)
