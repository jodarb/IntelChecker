"""Check tab: groups (customers, networks, infrastructures…) and the security tools in
each one, where analysts look for an artifact (services/checktools/).

Persisted to backend/data/checks.json (Docker volume, gitignored), written with 0600
permissions: the tools' credentials are stored in clear, like connectors.json. They are
never returned, only their last four characters.

Admins see and use every group, and so do the analysts marked as global checkers on the
Users page (check_all). Any other analyst sees and uses only the groups an admin made them
a member of. Ids are never reused: the history of checks keeps them.

The file is re-read whenever its mtime changes, so every worker sees a change at once.
"""
import json
import logging
import os
import re
import threading
from pathlib import Path

from app.core.auth import api_error
from app.services.checktools import TOOLS
from app.services.checktools.common import ToolError, not_applicable

log = logging.getLogger(__name__)

_PATH = Path(__file__).parent.parent.parent / "data" / "checks.json"
_lock = threading.Lock()
_cache: dict = {"mtime": None, "data": {}}

KINDS = ("client", "network", "infra", "other")
MAX_GROUPS = 100
MAX_TOOLS = 30         # per group
_MAX_SECRET = 4096           # Trend Vision One keys are JWTs of ~1–2 KB
_MAX_FILE_SECRET = 16384     # a secret pasted as a whole file (multiline)
_MAX_TEXT = 256


# ── Persistence ───────────────────────────────────────────────────────────────

def _load() -> dict:
    try:
        mtime = _PATH.stat().st_mtime_ns
    except FileNotFoundError:
        _cache.update(mtime=None, data={})
        return {}
    if mtime != _cache["mtime"]:
        try:
            data = json.loads(_PATH.read_text())
        except (OSError, json.JSONDecodeError):
            data = {}
        _cache.update(mtime=mtime, data=data if isinstance(data, dict) else {})
    return _cache["data"]


def _write(data: dict) -> None:
    _PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = _PATH.with_suffix(".json.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, _PATH)
    _cache["mtime"] = None


def _copy() -> dict:
    data = json.loads(json.dumps(_load()))
    data.setdefault("groups", [])
    return data


def _groups() -> list[dict]:
    return [g for g in _load().get("groups") or [] if isinstance(g, dict)]


# ── Reading ───────────────────────────────────────────────────────────────────

def _hint(value: str) -> str:
    # A file pasted whole (a service account JSON) ends the same for everyone: no hint.
    return value[-4:] if len(value) >= 12 and not any(c.isspace() for c in value) else ""


def can_use(user: dict, group: dict) -> bool:
    return user["role"] == "admin" or bool(user.get("check_all")) or user["id"] in (group.get("members") or [])


def _tool_public(tool: dict, admin: bool) -> dict:
    module = TOOLS.get(tool.get("type"))
    out = {"id": tool["id"], "type": tool.get("type"), "label": module.LABEL if module else tool.get("type"),
           "name": tool.get("name"), "enabled": tool.get("enabled", True),
           "supports": list(module.SUPPORTS) if module else []}
    if admin:
        out["settings"] = dict(tool.get("settings") or {})
        out["secrets"] = {k: _hint(v) for k, v in (tool.get("secrets") or {}).items() if v}
    return out


def list_groups(user: dict, existing_users: set[int] | None = None) -> list[dict]:
    """The groups the user can use. Admins also get the members and each tool's settings
    (secrets as their last four characters); analysts only the enabled tools."""
    admin = user["role"] == "admin"
    out = []
    for g in _groups():
        if not can_use(user, g):
            continue
        tools = [_tool_public(t, admin) for t in g.get("tools") or [] if admin or t.get("enabled", True)]
        entry = {"id": g["id"], "name": g.get("name"), "kind": g.get("kind", "other"),
                 "description": g.get("description") or "", "tools": tools}
        if admin:
            members = g.get("members") or []
            entry["members"] = [m for m in members if existing_users is None or m in existing_users]
        out.append(entry)
    return out


def get_group(group_id: str) -> dict | None:
    return next((g for g in _groups() if g.get("id") == group_id), None)


def get_tool(tool_id: str) -> tuple[dict, dict] | None:
    """(group, tool) with the tool's settings and secrets in one dict ("cfg"), or None."""
    for g in _groups():
        for t in g.get("tools") or []:
            if t.get("id") == tool_id:
                cfg = {**(t.get("settings") or {}), **(t.get("secrets") or {}), "id": t["id"]}
                return g, {**t, "cfg": cfg}
    return None


# ── Validation ────────────────────────────────────────────────────────────────

def _text(value, field: str, low: int, high: int, code: str) -> str:
    value = value.strip() if isinstance(value, str) else ""
    if not low <= len(value) <= high or not value.isprintable():
        raise api_error(422, code, f"The {field} must be {low}–{high} printable characters.")
    return value


def _validate_group(fields: dict, current: dict | None, others: list[dict]) -> dict:
    out = {}
    if "name" in fields or current is None:
        name = _text(fields.get("name"), "name", 1, 64, "InvalidCheckGroup")
        if any(o.get("name", "").casefold() == name.casefold() for o in others):
            raise api_error(409, "CheckGroupExists", f"A group named {name} already exists.")
        out["name"] = name
    if "kind" in fields or current is None:
        kind = fields.get("kind") or "other"
        if kind not in KINDS:
            raise api_error(422, "InvalidCheckGroup", f"The kind must be one of: {', '.join(KINDS)}.")
        out["kind"] = kind
    if fields.get("description") is not None:
        out["description"] = _text(fields["description"], "description", 0, 500, "InvalidCheckGroup")
    if fields.get("members") is not None:
        members = fields["members"]
        if not isinstance(members, list) or any(isinstance(m, bool) or not isinstance(m, int) for m in members):
            raise api_error(422, "InvalidCheckGroup", "members must be a list of user ids.")
        out["members"] = sorted(set(members))
    return out


def _validate_tool(fields: dict, current: dict | None) -> dict:
    """Validated name / enabled / settings / secrets. Secrets left out (or null) keep the
    current value; every required field must end up with one."""
    type_ = current["type"] if current else fields.get("type")
    module = TOOLS.get(type_)
    if module is None:
        raise api_error(422, "InvalidCheckTool", f"Unknown kind of tool: {type_}.")
    out: dict = {"type": type_}
    if "name" in fields or current is None:
        out["name"] = _text(fields.get("name") or module.LABEL, "name", 1, 64, "InvalidCheckTool")
    if fields.get("enabled") is not None:
        if not isinstance(fields["enabled"], bool):
            raise api_error(422, "InvalidCheckTool", "enabled must be true or false.")
        out["enabled"] = fields["enabled"]
    given_settings = fields.get("settings") or {}
    given_secrets = fields.get("secrets") or {}
    if not isinstance(given_settings, dict) or not isinstance(given_secrets, dict):
        raise api_error(422, "InvalidCheckTool", "settings and secrets must be objects.")
    settings = dict((current or {}).get("settings") or {})
    secrets = dict((current or {}).get("secrets") or {})
    for f in module.FIELDS:
        name = f["name"]
        if f["kind"] == "secret":
            value = given_secrets.get(name)
            if value is not None:
                value = value.strip() if isinstance(value, str) else ""
                if f.get("multiline"):
                    if len(value) > _MAX_FILE_SECRET or any(
                            (ord(c) < 32 and c not in "\n\r\t") or ord(c) == 127 for c in value):
                        raise api_error(422, "InvalidCheckSecret",
                                        f"{name} must be up to {_MAX_FILE_SECRET} characters with no control characters.")
                elif len(value) > _MAX_SECRET or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
                    raise api_error(422, "InvalidCheckSecret",
                                    f"{name} must be up to {_MAX_SECRET} characters with no spaces or control characters.")
                if value and "check" in f and (problem := f["check"](value)):
                    raise api_error(422, "InvalidCheckSecret", f"{name}: {problem}")
                secrets[name] = value
            if f["required"] and not secrets.get(name):
                raise api_error(422, "InvalidCheckSecret", f"{name} is required.")
            continue
        if name in given_settings or name not in settings:
            value = given_settings.get(name, f.get("default"))
            if f["kind"] == "number":
                if value in (None, ""):
                    value = f.get("default")
                if isinstance(value, bool) or not isinstance(value, int) or not f["min"] <= value <= f["max"]:
                    raise api_error(422, "InvalidCheckSetting", f"{name} must be a whole number from {f['min']} to {f['max']}.")
            else:
                value = value.strip() if isinstance(value, str) else ""
                if f["kind"] == "select" and value and value not in f["choices"]:
                    raise api_error(422, "InvalidCheckSetting", f"{name} must be one of: {', '.join(f['choices'])}.")
                if value and (len(value) > _MAX_TEXT or ("pattern" in f and not re.fullmatch(f["pattern"], value))):
                    raise api_error(422, "InvalidCheckSetting", f"{name} doesn't have the expected format.")
            settings[name] = value
        if f["required"] and settings.get(name) in (None, ""):
            raise api_error(422, "InvalidCheckSetting", f"{name} is required.")
    # Fields that depend on each other (one of two ways to sign in): the tool says what is missing.
    if hasattr(module, "validate") and (problem := module.validate(settings, secrets)):
        raise api_error(422, "InvalidCheckSetting", problem)
    out["settings"] = settings
    out["secrets"] = secrets
    return out


# ── Writing ───────────────────────────────────────────────────────────────────

def _find_group(data: dict, group_id: str) -> dict:
    g = next((g for g in data["groups"] if isinstance(g, dict) and g.get("id") == group_id), None)
    if g is None:
        raise api_error(404, "CheckGroupNotFound", "That group no longer exists.")
    return g


def _admin_view(group_id: str) -> dict:
    return next(g for g in list_groups({"role": "admin", "id": 0}) if g["id"] == group_id)


def create_group(fields: dict) -> dict:
    with _lock:
        data = _copy()
        if len(data["groups"]) >= MAX_GROUPS:
            raise api_error(422, "InvalidCheckGroup", f"At most {MAX_GROUPS} groups.")
        values = _validate_group(fields, None, data["groups"])
        n = int(data.get("group_next") or 1)
        data["group_next"] = n + 1
        group = {"id": f"group_{n}", "description": "", "members": [], "tools": [], **values}
        data["groups"].append(group)
        _write(data)
    return _admin_view(group["id"])


def update_group(group_id: str, fields: dict) -> dict:
    with _lock:
        data = _copy()
        g = _find_group(data, group_id)
        g.update(_validate_group(fields, g, [o for o in data["groups"] if o is not g]))
        _write(data)
    return _admin_view(group_id)


def delete_group(group_id: str) -> dict:
    with _lock:
        data = _copy()
        g = _find_group(data, group_id)
        data["groups"] = [o for o in data["groups"] if o is not g]
        _write(data)
    return g


def create_tool(group_id: str, fields: dict) -> dict:
    with _lock:
        data = _copy()
        g = _find_group(data, group_id)
        tools = g.setdefault("tools", [])
        if len(tools) >= MAX_TOOLS:
            raise api_error(422, "InvalidCheckTool", f"At most {MAX_TOOLS} tools per group.")
        values = _validate_tool(fields, None)
        n = int(data.get("tool_next") or 1)
        data["tool_next"] = n + 1
        tool = {"id": f"tool_{n}", "enabled": True, **values}
        tools.append(tool)
        _write(data)
    return _tool_public(tool, True)


def _find_tool(data: dict, tool_id: str) -> tuple[dict, dict]:
    for g in data["groups"]:
        for t in g.get("tools") or []:
            if t.get("id") == tool_id:
                return g, t
    raise api_error(404, "CheckToolNotFound", "That tool no longer exists.")


def update_tool(tool_id: str, fields: dict) -> tuple[dict, dict]:
    """(before, after), both as admins see them."""
    with _lock:
        data = _copy()
        _, t = _find_tool(data, tool_id)
        before = _tool_public(t, True)
        t.update(_validate_tool(fields, t))
        _write(data)
    return before, _tool_public(t, True)


def delete_tool(tool_id: str) -> tuple[dict, dict]:
    with _lock:
        data = _copy()
        g, t = _find_tool(data, tool_id)
        g["tools"] = [o for o in g["tools"] if o is not t]
        _write(data)
    return g, t


# ── Running ───────────────────────────────────────────────────────────────────

_EFFECT_ORDER = ("block", "allow", "detect", "listed")


def outcome(result: dict) -> str:
    """What a tool found, for the history list: "error", "na" (can't check that type),
    "none", or found kinds in order — seen, block / allow / detect / listed (policy),
    alerts, asset — plus "partial" when a section failed."""
    err = result.get("error")
    if isinstance(err, dict):
        return "na" if err.get("code") == "NotApplicable" else "error"
    found = []
    for s in result.get("sections") or []:
        if s.get("status") == "error":
            found.append("partial")
        elif s.get("status") == "found":
            if s["kind"] == "policy":
                effects = {i.get("effect") for i in s.get("items") or []}
                found.append(next((e for e in _EFFECT_ORDER if e in effects), "listed"))
            else:
                found.append(s["kind"])
    order = ("seen", "block", "allow", "detect", "listed", "alerts", "asset", "partial")
    return ",".join(k for k in order if k in found) or "none"


async def run_tool(tool: dict, indicator: str, type_: str) -> dict:
    """One tool's answer: {"queried", "sections"} or {"error"}. Never raises."""

    module = TOOLS.get(tool.get("type"))
    if module is None:
        return {"error": {"code": "CheckBadConfig", "message": f"Unknown kind of tool: {tool.get('type')}."}}
    if type_ not in module.SUPPORTS:
        return not_applicable(module.LABEL, type_)
    try:
        return await module.check(tool["cfg"], indicator, type_)
    except ToolError as e:
        return {"error": e.as_dict()}
    except Exception:
        log.exception("Check of %s on %s failed", type_, tool.get("id"))
        return {"error": {"code": "InternalError", "message": f"{module.LABEL} check failed unexpectedly."}}


async def test_tool(tool: dict) -> dict:
    """{"ok", "probes": [{name, ok, error}], "error"}: the credentials, then each permission."""

    module = TOOLS[tool["type"]]
    try:
        probes = await module.test(tool["cfg"])
    except ToolError as e:
        return {"ok": False, "probes": [], "error": e.as_dict()}
    except Exception:
        log.exception("Test of %s failed", tool.get("id"))
        return {"ok": False, "probes": [], "error": {"code": "InternalError", "message": "The test failed unexpectedly."}}
    return {"ok": all(p["ok"] for p in probes), "probes": probes, "error": None}
