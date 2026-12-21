import re
import time
import asyncio
import httpx

_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
_TTL_SECONDS = 86400  # ATT&CK data changes infrequently; refresh once a day
_TIMEOUT_SECONDS = 60  # the STIX bundle is ~50 MB

_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_SENTENCE_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z(])")
_MAX_CONTEXT = 400
_CITATION_RE = re.compile(r"\(Citation:[^)]+\)")

# Alias/name (lowercased) -> group record
_index: dict[str, dict] = {}
# Name + aliases of every group and every malware/tool, used by the frontend
# Summary to recognise actor names hidden in free-text tags and to merge malware
# family spellings (e.g. "Qbot" / "QakBot" / "Pinkslipbot").
_aliases: dict[str, list[list[str]]] = {"groups": [], "software": []}
# Technique name (normalised) -> ATT&CK id, for sources that only give names (Picus):
# "Screen Capture", "Impair Defenses: Disable or Modify Tools" and, when no other
# technique shares it, the sub-technique's own name ("Disable or Modify Tools").
_technique_ids: dict[str, str] = {}
_fetched_at: float = 0.0
_lock = asyncio.Lock()


def _clean_description(text: str) -> str:
    text = _MD_LINK_RE.sub(r"\1", text)
    text = _CITATION_RE.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


def _external_id(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id", "")
    return ""


def _cves_in(text: str, where: str, out: dict[str, dict]) -> None:
    """CVEs named in a description, each with the first sentence naming it (the evidence)
    and where it was read (the group, a technique it uses, a campaign attributed to it)."""
    clean = _clean_description(text or "")
    if not _CVE_RE.search(clean):
        return
    for sentence in _SENTENCE_RE.split(clean):
        for cve in {c.upper() for c in _CVE_RE.findall(sentence)}:
            if cve not in out:
                ctx = sentence if len(sentence) <= _MAX_CONTEXT else sentence[:_MAX_CONTEXT].rstrip() + "…"
                out[cve] = {"id": cve, "context": ctx, "where": where}


def technique_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _technique_names(techniques: dict[str, dict]) -> dict[str, str]:
    by_id = {t["attack_id"]: t["name"] for t in techniques.values() if t["attack_id"]}
    out: dict[str, str] = {}
    subs: dict[str, set[str]] = {}
    for tid, name in by_id.items():
        if "." not in tid:
            out[technique_key(name)] = tid
            continue
        parent = by_id.get(tid.split(".")[0])
        if parent:
            out[technique_key(f"{parent}: {name}")] = tid
        subs.setdefault(technique_key(name), set()).add(tid)
    for key, ids in subs.items():
        if len(ids) == 1 and key not in out:
            out[key] = next(iter(ids))
    return out


def _build_index(bundle: dict) -> tuple[dict[str, dict], dict[str, list[list[str]]], dict[str, str]]:
    objects = bundle.get("objects", [])
    software_aliases: list[list[str]] = []

    groups: dict[str, dict] = {}
    techniques: dict[str, dict] = {}
    software: dict[str, dict] = {}
    uses: list[tuple[str, str, str]] = []
    campaigns: dict[str, dict] = {}
    attributed: list[tuple[str, str]] = []      # (campaign, group)

    for obj in objects:
        obj_type = obj.get("type")
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        if obj_type == "intrusion-set":
            groups[obj["id"]] = {
                "attack_id": _external_id(obj),
                "name": obj.get("name", ""),
                "aliases": obj.get("aliases") or [obj.get("name", "")],
                "description": _clean_description(obj.get("description", "")),
                "techniques": [],
                "software": [],
            }
        elif obj_type == "attack-pattern":
            techniques[obj["id"]] = {"attack_id": _external_id(obj), "name": obj.get("name", "")}
        elif obj_type in ("malware", "tool"):
            software[obj["id"]] = {"attack_id": _external_id(obj), "name": obj.get("name", "")}
            names = [obj.get("name", ""), *(obj.get("x_mitre_aliases") or [])]
            software_aliases.append(list(dict.fromkeys(n for n in names if n)))
        elif obj_type == "campaign":
            campaigns[obj["id"]] = {"name": obj.get("name", ""), "description": obj.get("description", "")}
        elif obj_type == "relationship" and obj.get("relationship_type") == "uses":
            uses.append((obj.get("source_ref"), obj.get("target_ref"), obj.get("description", "")))
        elif obj_type == "relationship" and obj.get("relationship_type") == "attributed-to":
            attributed.append((obj.get("source_ref"), obj.get("target_ref")))

    # CVEs: MITRE has no vulnerability objects, but names the CVEs a group exploits in its
    # procedure examples ("APT28 has exploited CVE-2017-0263 …", mostly T1190 / T1068 /
    # T1203), in its description and in those of the campaigns attributed to it.
    group_cves: dict[str, dict[str, dict]] = {gid: {} for gid in groups}
    for gid, group in groups.items():
        _cves_in(group["description"], group["name"], group_cves[gid])
    campaign_cves: dict[str, dict[str, dict]] = {}
    for source_ref, target_ref, description in uses:
        group = groups.get(source_ref)
        if group:
            if target_ref in techniques:
                group["techniques"].append(techniques[target_ref])
                t = techniques[target_ref]
                _cves_in(description, f"{t['attack_id']} {t['name']}".strip(), group_cves[source_ref])
            elif target_ref in software:
                group["software"].append(software[target_ref])
                _cves_in(description, software[target_ref]["name"], group_cves[source_ref])
        elif source_ref in campaigns:
            _cves_in(description, campaigns[source_ref]["name"], campaign_cves.setdefault(source_ref, {}))
    for campaign_ref, group_ref in attributed:
        if group_ref not in groups or campaign_ref not in campaigns:
            continue
        found = campaign_cves.setdefault(campaign_ref, {})
        _cves_in(campaigns[campaign_ref]["description"], campaigns[campaign_ref]["name"], found)
        for cve, item in found.items():
            group_cves[group_ref].setdefault(cve, item)
    for gid, group in groups.items():
        group["cves"] = sorted(group_cves[gid].values(), key=lambda c: c["id"])

    for group in groups.values():
        group["url"] = f"https://attack.mitre.org/groups/{group['attack_id']}" if group["attack_id"] else None

    name_index: dict[str, dict] = {}
    for group in groups.values():
        for alias in group["aliases"]:
            key = alias.strip().lower()
            if key and key not in name_index:
                name_index[key] = group

    group_aliases = [
        list(dict.fromkeys(n for n in [g["name"], *g["aliases"]] if n)) for g in groups.values()
    ]
    return name_index, {"groups": group_aliases, "software": software_aliases}, _technique_names(techniques)


async def _refresh() -> dict | None:
    global _index, _aliases, _technique_ids, _fetched_at

    async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS) as client:
        try:
            r = await client.get(_URL)
        except httpx.TimeoutException:
            return {"error": {"code": "Timeout", "message": "MITRE ATT&CK dataset request timed out."}}
        except httpx.RequestError:
            return {"error": {"code": "NetworkError", "message": "Could not reach the MITRE ATT&CK dataset."}}

    if not r.is_success:
        return {"error": {
            "code": "HttpError",
            "message": f"MITRE ATT&CK dataset request returned HTTP {r.status_code}.",
        }}

    _index, _aliases, _technique_ids = _build_index(r.json())
    _fetched_at = time.time()
    return None


async def _ensure_fresh() -> dict | None:
    if _index and (time.time() - _fetched_at) < _TTL_SECONDS:
        return None

    async with _lock:
        if _index and (time.time() - _fetched_at) < _TTL_SECONDS:
            return None
        error = await _refresh()
        # If the refresh failed but we still have a (stale) index, keep serving it
        # instead of failing the whole request.
        if error and not _index:
            return error

    return None


async def check_actor(name: str) -> dict:
    error = await _ensure_fresh()
    if error:
        return error

    group = _index.get(name.strip().lower())
    if not group:
        return {"error": {"code": "NotFound", "message": f"'{name}' was not found in the MITRE ATT&CK dataset."}}

    return group


async def groups() -> list[dict] | dict:
    """Every group once (name, aliases, description, url), or {"error": …}. Used by the
    company threat landscape to find groups whose description names a sector / country."""
    error = await _ensure_fresh()
    if error:
        return error
    return list({id(g): g for g in _index.values()}.values())


async def alias_lists() -> dict:
    """Group and software names with their aliases. Empty lists if the dataset
    can't be fetched (e.g. no internet) — callers treat it as best-effort."""
    error = await _ensure_fresh()
    if error:
        return {"groups": [], "software": [], **error}
    return _aliases


async def technique_ids() -> dict[str, str]:
    """Technique name (`technique_key`) -> ATT&CK id; empty if the dataset can't be fetched."""
    if await _ensure_fresh():
        return {}
    return _technique_ids


async def dispatch(indicator: str, type: str) -> dict:
    if type == "threat-actor":
        return await check_actor(indicator)
    return {"error": {"code": "UnsupportedType", "message": f"MITRE ATT&CK does not support type '{type}'."}}
