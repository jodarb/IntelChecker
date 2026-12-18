"""Uploads events to the share destinations: MISP servers set up for it in their own
section of Connectors (kind "share"), apart from the MISP instances queried as sources.

The event is always created unpublished; publishing is a separate call, only where an
admin allowed it. The client picks the event's UUID before sending it, so a retry after
a timeout finds the event instead of creating a second one. Every upload is kept in
history.db (misp_exports): who sent what and where, and what services/misp.py uses to
leave our own uploads out of the verdict.
"""
import asyncio
import datetime
import ipaddress
import re
import sqlite3
import ssl
import uuid as uuidlib

import httpx
from fastapi import HTTPException

from app.core import connectors
from app.core import db as history_db
from app.core.auth import api_error
from app.core.cve import normalize_cve
from app.services.misp import MispEngine

MAX_ATTRIBUTES = 500
_SEARCH_CHUNK = 50         # values per search for the events that hold them
_SEARCH_PAGE, _SEARCH_PAGES = 1000, 5   # attributes per answer, answers per search
_ADD_TIMEOUT = 40          # add + recovery stay under nginx's 60 s
_TIMEOUT = 15

_NETWORK = ("Network activity", "Payload delivery", "External analysis")
_FILE = ("Payload delivery", "Artifacts dropped", "Payload installation", "External analysis")

# MISP attribute types accepted per artifact type, with their categories (the first is
# the default). Mirrored in frontend/src/lib/mispEvent.ts.
ATTRIBUTE_TYPES: dict[str, tuple[str, ...]] = {
    "ip-dst": _NETWORK, "ip-src": _NETWORK,
    "domain": _NETWORK, "hostname": _NETWORK, "url": _NETWORK,
    "md5": _FILE, "sha1": _FILE, "sha256": _FILE, "sha512": _FILE,
    "AS": _NETWORK,
    "vulnerability": ("External analysis", "Payload delivery", "Payload installation"),
}
# Context, not something a sensor can match: never flagged for detection.
NO_IDS = {"AS", "vulnerability"}

_HASH_LENGTH = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
_HOST = re.compile(r"^(?=.{1,253}$)([\w-]{1,63}\.)+(?!\d+$)[\w-]{2,63}$")


def normalize_value(type_: str, value: str) -> str | None:
    """The value as MISP stores it, or None if it isn't valid for the type."""
    value = value.strip()
    if type_ in ("ip-dst", "ip-src"):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None
    if type_ in _HASH_LENGTH:
        return value.lower() if re.fullmatch(rf"[0-9a-fA-F]{{{_HASH_LENGTH[type_]}}}", value) else None
    if type_ == "AS":
        m = re.fullmatch(r"(?:ASN?)?\s*(\d{1,10})", value, re.IGNORECASE)
        return m.group(1) if m else None
    if type_ == "vulnerability":
        return normalize_cve(value)
    if type_ in ("domain", "hostname"):
        return value.lower() if _HOST.match(value) else None
    if type_ == "url":
        return value if 3 < len(value) <= 2048 and not re.search(r"[\s\x00-\x1f\x7f]", value) else None
    return None


# ── Destinations ──────────────────────────────────────────────────────────────

def targets() -> list[dict]:
    """Where an analyst can upload to, with the defaults and the tags for a new event (only
    their names: local or global is the admin's business)."""
    return [{**{f: i[f] for f in ("id", "name", "distribution", "threat_level", "ids_required", "allow_publish")},
             **{f: [t["tag"] for t in i[f]] for f in ("fixed_tags", "tags")},
             "tag_groups": [{"name": g["name"], "required": g["required"], "tags": [t["tag"] for t in g["tags"]]}
                            for g in i["tag_groups"]]}
            for i in connectors.instances("share") if i["url"] and i["key"]]


def _target(instance_id: str) -> dict:
    inst = connectors.get_instance("share", instance_id)
    if inst is None:
        raise api_error(404, "ShareNotFound", "That share destination no longer exists.")
    return inst


# ── HTTP ──────────────────────────────────────────────────────────────────────

def _detail(r: httpx.Response) -> str:
    """MISP's own explanation of a refusal, shortened."""
    try:
        body = r.json()
    except ValueError:
        return f"HTTP {r.status_code}"
    parts = _leaves(body.get("errors")) if isinstance(body, dict) else []
    if not parts and isinstance(body, dict):
        parts = [str(body[k]) for k in ("message", "name") if body.get(k)][:1]
    return ("; ".join(dict.fromkeys(parts)) or f"HTTP {r.status_code}")[:500]


def _leaves(node) -> list[str]:
    if isinstance(node, dict):
        node = list(node.values())
    if isinstance(node, list):
        return [leaf for item in node for leaf in _leaves(item)]
    return [str(node)] if node not in (None, "", False, True) else []


async def _call(inst: dict, method: str, path: str, body: dict | None = None,
                timeout: float = _TIMEOUT) -> httpx.Response:
    """One request to the instance. Network failures and a refused key raise a coded
    error; any other status is left to the caller. Upstream refusals are 502, never
    401 / 403: those mean the analyst's own session to the frontend."""
    name = inst["name"]
    cert = MispEngine(inst)._build_client_cert()
    if isinstance(cert, dict):
        raise api_error(502, cert["error"]["code"], cert["error"]["message"])
    try:
        async with httpx.AsyncClient(timeout=timeout, verify=inst["verify_ssl"], cert=cert) as client:
            # wait_for: httpx's timeout is per read, a slow trickle could outlast it.
            r = await asyncio.wait_for(client.request(
                method, f"{inst['url']}{path}", json=body,
                headers={"Authorization": inst["key"], "Accept": "application/json", "Content-Type": "application/json"},
            ), timeout)
    except (httpx.TimeoutException, asyncio.TimeoutError):
        raise api_error(504, "MispTimeout", f"{name} did not answer in {timeout:g} s.")
    except ssl.SSLError as e:
        raise api_error(502, "MispUnreachable", f"TLS error connecting to {name}: {e.reason or e}.")
    except httpx.RequestError:
        raise api_error(502, "MispUnreachable", f"Could not reach {name} ({inst['url']}).")
    if r.status_code in (401, 403):
        raise api_error(502, "MispUnauthorized",
                        f"{name} refused the API key: it is invalid or its role lacks the permission.")
    return r


def _json(r: httpx.Response, inst: dict) -> dict:
    try:
        body = r.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        raise api_error(502, "MispBadAnswer", f"{inst['name']} returned an unexpected response.")
    return body


# ── Permissions of the key (admin) ────────────────────────────────────────────

async def check_permissions(instance_id: str) -> dict:
    """What the destination's key can do. Creates nothing."""
    inst = _target(instance_id)
    r = await _call(inst, "GET", "/users/view/me.json")
    if not r.is_success:
        raise api_error(502, "MispRejected", _detail(r))
    body = _json(r, inst)
    role = body.get("Role") if isinstance(body.get("Role"), dict) else {}
    org = body.get("Organisation") if isinstance(body.get("Organisation"), dict) else {}
    return {
        "user": (body.get("User") or {}).get("email"),
        "org": org.get("name"),
        "role": role.get("name"),
        "can_add": bool(role.get("perm_add")),
        "can_tag": bool(role.get("perm_tagger")),
        "can_publish": bool(role.get("perm_publish")),
    }


# ── Already there ─────────────────────────────────────────────────────────────

async def find_existing(instance_id: str, values: list[str]) -> dict[str, list[dict]]:
    """Every event of the MISP that holds each value, whoever created it, newest first:
    {value: [{event_id, info, url}]}. The values are sent to it."""
    inst = _target(instance_id)
    asked: dict[str, list[str]] = {}
    for v in dict.fromkeys(v.strip() for v in values if v.strip()):
        asked.setdefault(_stored_form(v), []).append(v)
    wanted = list(asked)[:MAX_ATTRIBUTES]
    found: dict[str, dict[str, dict]] = {}
    for i in range(0, len(wanted), _SEARCH_CHUNK):   # one at a time: the instance may be small
        for page in range(1, _SEARCH_PAGES + 1):
            r = await _call(inst, "POST", "/attributes/restSearch", {
                "returnFormat": "json", "value": wanted[i:i + _SEARCH_CHUNK], "limit": _SEARCH_PAGE, "page": page})
            if not r.is_success:
                raise api_error(502, "MispRejected", _detail(r))
            response = _json(r, inst).get("response")
            attributes = response.get("Attribute") if isinstance(response, dict) else None
            attributes = attributes if isinstance(attributes, list) else []
            for a in attributes:
                event_id = str(a.get("event_id") or "")
                event = a.get("Event") if isinstance(a.get("Event"), dict) else {}
                # "%" is a wildcard in MISP searches: keep exact matches only.
                for value in asked.get(_stored_form(str(a.get("value", ""))), []) if event_id else []:
                    found.setdefault(value, {})[event_id] = {
                        "event_id": event_id, "info": event.get("info"), "url": f"{inst['url']}/events/view/{event_id}"}
            if len(attributes) < _SEARCH_PAGE:
                break
    return {v: sorted(events.values(), key=lambda e: int(e["event_id"]) if e["event_id"].isdigit() else 0, reverse=True)
            for v, events in found.items()}


def _stored_form(value: str) -> str:
    """The value as an upload keeps it (normalize_value), whatever its type; casefolded."""
    if value[:2].upper() == "AS" and value[2:].isdigit():
        return value[2:]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value.casefold()


def already_uploaded(instance_id: str, values: list[str]) -> dict[str, list[dict]]:
    """Events created from here on the destination that hold each value, newest first:
    {value: [{id, event_id, info, url, timestamp, username}]}, `id` being the upload's. Only our own record is read:
    nothing is sent to MISP, and other people's events are not reported."""
    _target(instance_id)
    asked: dict[str, list[str]] = {}
    for v in dict.fromkeys(v.strip() for v in values if v.strip()):
        asked.setdefault(_stored_form(v), []).append(v)
    out: dict[str, list[dict]] = {}
    for row in history_db.misp_exports_holding(instance_id, list(asked)):
        for v in asked.get(row.pop("value").casefold(), []):
            out.setdefault(v, []).append(row)
    return {v: events[:10] for v, events in out.items()}


# ── Create ────────────────────────────────────────────────────────────────────

def _fail(message: str):
    raise api_error(422, "InvalidMispEvent", message)


def _clean_event(req: dict, inst: dict) -> dict:
    """The validated MISP event of a request (see MispEventRequest in main.py), with the
    destination's fixed tags always on it."""
    try:
        uid = str(uuidlib.UUID(req["uuid"]))
    except ValueError:
        _fail("uuid must be a UUID.")
    info = req["info"].strip()
    if not 1 <= len(info) <= 1000 or not info.isprintable():
        _fail("The event title must be 1–1000 characters on one line.")
    try:
        date = datetime.date.fromisoformat(req["date"]).isoformat()
    except ValueError:
        _fail("The date must be YYYY-MM-DD.")
    # The admin sets it on the destination. A different one is refused, not ignored: the
    # caller must not believe the event stays closer than it does.
    if req.get("distribution") not in (None, inst["distribution"]):
        _fail(f"The distribution is set by the destination ({inst['distribution']}); leave it out.")
    if not 1 <= req["threat_level"] <= 4:
        _fail("threat_level must be 1–4.")
    if not 0 <= req["analysis"] <= 2:
        _fail("analysis must be 0–2.")
    tags = list(inst["fixed_tags"])
    grouped = [t for g in inst["tag_groups"] for t in g["tags"]]
    allowed = {t["tag"].casefold(): t for t in tags + inst["tags"] + grouped}   # with the admin's spelling
    group_of = {t["tag"].casefold(): g["name"] for g in inst["tag_groups"] for t in g["tags"]}
    chosen: dict[str, str] = {}   # group → its tag
    for tag in connectors.validate_tags(req["tags"]):
        if tag.casefold() not in allowed:
            raise api_error(422, "MispTagNotAllowed", f"The tag {tag} is not among the destination's tags.")
        if (group := group_of.get(tag.casefold())) is not None:
            if group in chosen:
                raise api_error(422, "MispTagGroupConflict",
                                f"Only one tag of the group {group} can be chosen ({chosen[group]}, {tag}).")
            chosen[group] = tag
        if allowed[tag.casefold()] not in tags:
            tags.append(allowed[tag.casefold()])
    for g in inst["tag_groups"]:
        if g["required"] and g["name"] not in chosen:
            raise api_error(422, "MispTagGroupRequired", f"Choose one tag of the group {g['name']}.")
    if not 1 <= len(req["attributes"]) <= MAX_ATTRIBUTES:
        _fail(f"An event needs 1–{MAX_ATTRIBUTES} artifacts.")

    attributes, seen = [], set()
    for a in req["attributes"]:
        categories = ATTRIBUTE_TYPES.get(a["type"])
        if categories is None:
            _fail(f"Unsupported attribute type: {a['type'][:40]}.")
        value = normalize_value(a["type"], a["value"])
        if value is None:
            _fail(f"{a['value'][:100]} is not a valid {a['type']}.")
        if a["category"] not in categories:
            _fail(f"{a['type']} can't go in the category {a['category'][:40]}.")
        if len(a["comment"]) > 2000:
            _fail("A comment can have at most 2000 characters.")
        if (a["type"], value) in seen:
            _fail(f"{value[:100]} is repeated.")
        seen.add((a["type"], value))
        attributes.append({
            "type": a["type"], "category": a["category"], "value": value,
            "to_ids": (inst["ids_required"] or bool(a["to_ids"])) and a["type"] not in NO_IDS,
            "comment": a["comment"].strip(), "distribution": "5",   # inherit the event's
        })
    return {
        "uuid": uid, "info": info, "date": date,
        "distribution": str(inst["distribution"]), "threat_level_id": str(req["threat_level"]),
        "analysis": str(req["analysis"]), "published": False,
        "Tag": [{"name": t["tag"], "local": t["local"]} for t in tags], "Attribute": attributes,
    }


def _rejected(sent: list[dict], event: dict, errors) -> list[dict]:
    """Sent attributes MISP didn't keep (it drops invalid ones and creates the rest)."""
    kept = event.get("Attribute")
    kept = kept if isinstance(kept, list) else []
    if len(kept) >= len(sent):
        return []
    have = {(a.get("type"), str(a.get("value", "")).casefold()) for a in kept if isinstance(a, dict)}
    reasons = errors.get("Attribute") if isinstance(errors, dict) else None
    out = []
    for i, a in enumerate(sent):
        if (a["type"], a["value"].casefold()) in have:
            continue
        node = (reasons.get(str(i)) if isinstance(reasons, dict)
                else reasons[i] if isinstance(reasons, list) and i < len(reasons) else None)
        out.append({"type": a["type"], "value": a["value"], "reason": "; ".join(_leaves(node))[:300] or None})
    return out


async def _find_event(inst: dict, event: dict) -> dict | None:
    """The event if an earlier attempt that timed out did create it."""
    try:
        r = await _call(inst, "GET", f"/events/view/{event['uuid']}", timeout=10)
        found = r.json().get("Event") if r.is_success else None
    except (ValueError, AttributeError):
        return None
    return found if isinstance(found, dict) and found.get("info") == event["info"] else None


async def _hides_local_tags(inst: dict) -> bool:
    """MISP never shows local tags to a sync user, so their absence says nothing."""
    try:
        r = await _call(inst, "GET", "/users/view/me.json", timeout=10)
        role = r.json().get("Role") if r.is_success else None
    except (HTTPException, ValueError, AttributeError):
        return False
    return isinstance(role, dict) and bool(role.get("perm_sync")) and not role.get("perm_site_admin")


async def create_event(req: dict, username: str) -> dict:
    inst = _target(req["instance"])
    event = _clean_event(req, inst)
    rows = [(src["history_id"], a["value"], a["type"], a["to_ids"])
            for src, a in zip(req["attributes"], event["Attribute"])]

    try:
        export_id, state = history_db.begin_misp_export(
            inst["id"], inst["name"], event["uuid"], event["info"], username, rows)
    except sqlite3.IntegrityError:
        raise api_error(409, "MispUploadInProgress", "This event is already being uploaded.")
    if state == "created":   # a repeated request: the first one went through
        return {**history_db.get_misp_export(export_id), "rejected": [], "missing_tags": [], "repeated": True}

    try:
        body = await _find_event(inst, event) if state == "unknown" else None
        errors = None
        if body is None:
            r = await _call(inst, "POST", "/events/add", {"Event": event}, timeout=_ADD_TIMEOUT)
            if not r.is_success:
                raise api_error(502, "MispRejected", _detail(r))
            answer = _json(r, inst)
            body, errors = answer.get("Event"), answer.get("errors")
            if not isinstance(body, dict) or not body.get("id"):
                raise api_error(502, "MispRejected", _detail(r))
            errors = errors or body.get("errors")
    except BaseException as e:
        # After a timeout or a lost connection the event may exist: a retry looks for it first.
        code = e.detail.get("code") if hasattr(e, "detail") and isinstance(e.detail, dict) else None
        refused = code in ("MispRejected", "MispUnauthorized", "MissingCertificate")
        history_db.finish_misp_export(export_id, "failed" if refused and state != "unknown" else "unknown")
        raise

    rejected = _rejected(event["Attribute"], body, errors)
    history_db.finish_misp_export(
        export_id, "created", event_id=str(body["id"]), event_url=f"{inst['url']}/events/view/{body['id']}",
        rejected=[(r["type"], r["value"]) for r in rejected])
    tags = body.get("Tag") if isinstance(body.get("Tag"), list) else []
    have = {str(t.get("name", "")).casefold() for t in tags if isinstance(t, dict)}
    missing = [t for t in event["Tag"] if t["name"].casefold() not in have]
    if any(t["local"] for t in missing) and await _hides_local_tags(inst):
        missing = [t for t in missing if not t["local"]]
    return {**history_db.get_misp_export(export_id), "rejected": rejected, "missing_tags": [t["name"] for t in missing],
            "repeated": False}


# ── Publish ───────────────────────────────────────────────────────────────────

async def publish(export_id: int) -> dict:
    export = history_db.get_misp_export(export_id)
    if export is None or export["status"] != "created":
        raise api_error(404, "MispExportNotFound", "That upload no longer exists.")
    inst = _target(export["instance_id"])
    if not inst["allow_publish"]:
        raise api_error(403, "MispPublishDisabled", f"Publishing events on {inst['name']} is not allowed.")
    if not export["published"]:
        # Never /events/alert: that one also emails every user of the instance.
        r = await _call(inst, "POST", f"/events/publish/{export['event_id']}", timeout=_ADD_TIMEOUT)
        if not r.is_success or _json(r, inst).get("errors"):
            raise api_error(502, "MispRejected", _detail(r))
        history_db.set_misp_export_published(export_id)
    return history_db.get_misp_export(export_id)
