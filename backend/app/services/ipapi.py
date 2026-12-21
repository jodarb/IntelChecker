"""ipapi.is — whether an IP is a VPN, proxy, Tor exit, hosting / datacenter, mobile or
satellite address, and who runs it (https://ipapi.is/developers.html).

Context only: a VPN or a cloud server is not malicious by itself, it tells the
analyst what kind of address it is (a sign-in from a commercial VPN, a scanner in a
datacenter…). Needs a key: since 2026-09-01 keyless answers no longer carry the
detection flags. A free account gives 1,000 lookups a day.
"""
import httpx

from app.core.connectors import secret

_URL = "https://api.ipapi.is/"
_KEY = "IPAPI_IS_API_KEY"

# Flags shown as "what this address is", in display order.
FLAGS = ("is_vpn", "is_proxy", "is_tor", "is_datacenter", "is_abuser", "is_crawler", "is_mobile", "is_satellite", "is_anycast")


async def lookup(ip: str) -> dict:
    key = secret(_KEY)
    if not key:
        return {"error": {"code": "MissingApiKey", "message": "ipapi.is API key is not configured."}}
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.get(_URL, params={"q": ip}, headers={"Authorization": f"Bearer {key}"})
    except httpx.TimeoutException:
        return {"error": {"code": "Timeout", "message": "ipapi.is request timed out after 15 s."}}
    except httpx.RequestError:
        return {"error": {"code": "NetworkError", "message": "Could not reach ipapi.is."}}

    code = ""
    try:
        body = r.json()
        code = body.get("error_code", "") if isinstance(body, dict) else ""
    except ValueError:
        body = None
    if r.status_code == 403:
        if code == "ERR_FORBIDDEN_NOT_ALLOWED":
            return {"error": {"code": "Forbidden", "message": "The ipapi.is account may not make requests: contact ipapi.is support."}}
        if code == "ERR_FORBIDDEN_INVALID_API_KEY":
            return {"error": {"code": "Unauthorized", "message": "Invalid ipapi.is API key."}}
        # Empty body: blocked at ipapi.is' firewall for too many refused requests.
        return {"error": {"code": "Forbidden", "message": "ipapi.is refused the request (HTTP 403)."}}
    if r.status_code == 429:
        return {"error": {"code": "RateLimitExceeded", "message": "ipapi.is daily quota exceeded."}}
    if r.status_code == 400:
        return {"error": {"code": "BadRequest", "message": f"ipapi.is did not accept '{ip}' as an IP address."}}
    if not r.is_success or not isinstance(body, dict):
        return {"error": {"code": "HttpError", "message": f"ipapi.is returned HTTP {r.status_code}."}}
    if "docs" in body and "is_vpn" not in body:
        # The anonymous answer (no flags): the key wasn't accepted as one.
        return {"error": {"code": "Unauthorized", "message": "ipapi.is answered without detection flags: check the API key."}}
    return body


async def dispatch(indicator: str, type: str) -> dict:
    if type != "ip":
        return {"error": {"code": "UnsupportedType", "message": f"ipapi.is does not support type '{type}'."}}
    return await lookup(indicator.strip())
