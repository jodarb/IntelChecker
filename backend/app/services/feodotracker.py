"""abuse.ch Feodo Tracker — IP addresses of botnet C&C servers of Emotet, QakBot,
Dridex, TrickBot and BazarLoader (https://feodotracker.abuse.ch). Free, no key.

The *aggressive* blocklist is used: every C&C ever tracked (~8,000 since 2021) with
its status and the last day it was seen online, not only the few listed today. Since
the law-enforcement takedowns of these botnets (Emotet 2021, Operation Endgame 2024)
the current dataset is almost empty, so most matches are historical: the verdict
weighs them by how long ago the server was last online, because addresses get
reassigned. An address that was never listed is "no data", never benign.
"""
import csv
import io
from datetime import date, datetime, timezone

from app.core.feeds import CachedFeed

_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.csv"


def _parse(text: str) -> dict[str, list[dict]]:
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    out: dict[str, list[dict]] = {}
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        ip = (row.get("dst_ip") or "").strip()
        if not ip:
            continue
        out.setdefault(ip, []).append({
            "port": row.get("dst_port") or None,
            "status": row.get("c2_status") or None,
            "first_seen": row.get("first_seen_utc") or None,
            "last_online": row.get("last_online") or None,
            "malware": row.get("malware") or None,
        })
    if not out:
        raise ValueError("empty list")
    return out


_feed = CachedFeed("Feodo Tracker", _URL, 3600, _parse, persist="feodotracker")


def _days_since(day: str | None) -> int | None:
    try:
        return (datetime.now(timezone.utc).date() - date.fromisoformat((day or "")[:10])).days
    except ValueError:
        return None


async def lookup(ip: str) -> dict:
    if err := await _feed.get():
        return err
    entries = sorted(_feed.data.get(ip, []), key=lambda e: e.get("last_online") or "", reverse=True)
    last_online = entries[0]["last_online"] if entries else None
    return {
        "ip": ip,
        "listed": bool(entries),
        "online": any(e.get("status") == "online" for e in entries),
        "malware": sorted({e["malware"] for e in entries if e.get("malware")}),
        "first_seen": min((e["first_seen"] for e in entries if e.get("first_seen")), default=None),
        "last_online": last_online,
        # Computed when looked up, so the verdict (and history) never depends on today's date.
        "days_since_online": _days_since(last_online) if entries else None,
        "entries": entries,
        "list_size": _feed.size,
        "list_updated": _feed.updated,
        "link": f"https://feodotracker.abuse.ch/browse/host/{ip}/" if entries else None,
    }


async def dispatch(indicator: str, type: str) -> dict:
    if type != "ip":
        return {"error": {"code": "UnsupportedType", "message": f"Feodo Tracker does not support type '{type}'."}}
    return await lookup(indicator.strip())
