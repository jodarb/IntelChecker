"""Spur — anonymous infrastructure behind an IP: VPN and proxy services (residential
proxies included), the operators that run them, the kind of clients seen behind it
and the risks Spur tags it with (https://docs.spur.us/context-api).

Context only, like ipapi.is: it explains *what* the address is (a NordVPN exit, a
residential proxy of a paid proxy network, a datacenter…). Needs a paid token
(`Token` header); each lookup spends one query of the plan.
"""
import ipaddress

import httpx

from app.core.connectors import secret

_URL = "https://api.spur.us/v2/context/{ip}"
_KEY = "SPUR_API_TOKEN"


async def lookup(ip: str) -> dict:
    token = secret(_KEY)
    if not token:
        return {"error": {"code": "MissingApiKey", "message": "Spur API token is not configured."}}
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return {"error": {"code": "BadRequest", "message": f"'{ip}' is not an IP address. Spur was not queried."}}
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.get(_URL.format(ip=ip), headers={"Token": token})
    except httpx.TimeoutException:
        return {"error": {"code": "Timeout", "message": "Spur request timed out after 15 s."}}
    except httpx.RequestError:
        return {"error": {"code": "NetworkError", "message": "Could not reach Spur."}}

    if r.status_code == 401:
        return {"error": {"code": "Unauthorized", "message": "Invalid Spur token, or it lacks the Context API permission."}}
    if r.status_code == 403:
        return {"error": {"code": "Forbidden", "message": "The Spur token was revoked or the account is disabled."}}
    if r.status_code == 429:
        return {"error": {"code": "QuotaExceeded", "message": "The Spur token has no queries left for this billing period."}}
    if r.status_code == 400:
        return {"error": {"code": "BadRequest", "message": "Spur only answers for public IPv4 / IPv6 addresses."}}
    if not r.is_success:
        return {"error": {"code": "HttpError", "message": f"Spur returned HTTP {r.status_code}."}}
    try:
        body = r.json()
    except ValueError:
        return {"error": {"code": "InvalidResponse", "message": "Spur returned an unreadable answer."}}
    if not isinstance(body, dict):
        return {"error": {"code": "InvalidResponse", "message": "Spur returned an unexpected answer."}}
    remaining = r.headers.get("x-balance-remaining")
    if remaining is not None and remaining.isdigit():
        body["queries_remaining"] = int(remaining)
    return body


async def dispatch(indicator: str, type: str) -> dict:
    if type != "ip":
        return {"error": {"code": "UnsupportedType", "message": f"Spur does not support type '{type}'."}}
    return await lookup(indicator.strip())
