"""General settings an admin edits in Admin → Lookups, stored in backend/data/settings.json.

  * notice_hours — how recent a lookup of the same indicator, by any user, must be for the
    results page to offer it before running another one. 0 = never offer it.
  * fresh_hours  — up to this old, the notice suggests opening it; older ones are still
    offered, but suggesting a live lookup.
"""
import json
import os
import threading
from pathlib import Path

from app.core.auth import api_error

_PATH = Path(__file__).parent.parent.parent / "data" / "settings.json"
_lock = threading.Lock()

DEFAULTS = {"notice_hours": 720, "fresh_hours": 24}
MAX_HOURS = 8760


def _valid(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_HOURS


def get() -> dict:
    """The saved values; the default for any that is missing or not valid."""
    try:
        saved = json.loads(_PATH.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        saved = {}
    if not isinstance(saved, dict):
        saved = {}
    return {k: saved[k] if _valid(saved.get(k)) else default for k, default in DEFAULTS.items()}


def save(values: dict) -> dict:
    for k in DEFAULTS:
        if not _valid(values.get(k)):
            raise api_error(422, "InvalidSettings", f"{k} must be a whole number between 0 and {MAX_HOURS}.")
    with _lock:
        _PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = _PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps({k: values[k] for k in DEFAULTS}, indent=2))
        os.replace(tmp, _PATH)
    return get()
