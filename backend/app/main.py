import asyncio
import json
import logging
import time
from collections import Counter
from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from app.core import logs
logs.setup()  # before the other imports, so module-level log calls already land in the files

from app.core import auth
from app.core import quota
from app.core import logreader
from app.core import db as history_db
from app.core import weights as weights_store
from app.core import connectors
from app.core import settings as general_settings
from app.core import checks
from app.core.registry import INDICATOR_TYPES, STATIC_ENGINES, engines as current_engines, is_connected
from app.core.verdict import NOT_APPLICABLE_ERROR_CODES, compute_verdict, get_engine_assessment
from app.services import (
    abuseipdb, virustotal, abusech, alienvault, ipinfo, shodan,
    torexitlist, urlhaus, mitreattack, ripestat, urlscan, malwarebazaar, phishtank,
    recordedfuture, anyrun, greynoise, hybridanalysis, safebrowsing, tweetfeed, misp, misp_push, opencti,
    crowdsec, hashlookup, rdap, tranco, malpedia,
    spamhaus, openphish, yaraify, sslbl, circlpdns,
    nvd, cisakev, epss, opentip, vulncheckkev, osv, certs, picus,
    exploitdb, metasploit, pocgithub, feodotracker, ipapi, spur, triage,
    wikidata, gleif, ransomwarelive, hudsonrock, hibp, gdelt, landscape, secedgar, companieshouse, annuaire, borme,
)
from app.services import checktools
from app.services.checktools import common as _checktools_common  # noqa: F401 — checktools.common below
from app.core import company as company_core
from app.core import actor as actor_core
from app.core.logs import audit, config_change


log = logging.getLogger("intelchecker")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logs.route_uvicorn()
    history_db.init_db()
    auth.init_db()
    quota.init_db()
    tasks = [asyncio.create_task(torexitlist.start_background_refresh()),
             asyncio.create_task(borme.refresh_forever()),
             asyncio.create_task(picus.refresh_forever())]
    yield
    for task in tasks:
        task.cancel()


app = FastAPI(lifespan=lifespan)
app.add_middleware(logs.AccessLogMiddleware)

# No CORS middleware: the SPA reaches the API same-origin through the nginx (or Vite)
# /api proxy, and the session cookie is SameSite=Strict, so cross-site requests are
# neither needed nor allowed.

# Role checks (see app/core/auth.py): any signed-in user, reader+, analyst+, admin.
SignedIn = Depends(auth.current_user)
CanReadHistory = Depends(auth.require("history:read"))
CanAnalyze = Depends(auth.require("analyze"))
CanShare = Depends(auth.require("share"))   # admins, and the analysts allowed to
CanCheck = Depends(auth.require("check"))   # admins, and analysts in the groups they belong to
IsAdmin = Depends(auth.require("admin"))

_SERVICES = {
    "abuseipdb": abuseipdb,
    "virustotal": virustotal,
    "abusech": abusech,
    "alienvault": alienvault,
    "ipinfo": ipinfo,
    "shodan": shodan,
    "torexitlist": torexitlist,
    "urlhaus": urlhaus,
    "mitreattack": mitreattack,
    "ripestat": ripestat,
    "urlscan": urlscan,
    "malwarebazaar": malwarebazaar,
    "phishtank": phishtank,
    "recordedfuture": recordedfuture,
    "anyrun": anyrun,
    "greynoise": greynoise,
    "hybridanalysis": hybridanalysis,
    "safebrowsing": safebrowsing,
    "tweetfeed": tweetfeed,
    "crowdsec": crowdsec,
    "hashlookup": hashlookup,
    "rdap": rdap,
    "tranco": tranco,
    "malpedia": malpedia,
    "spamhaus": spamhaus,
    "openphish": openphish,
    "yaraify": yaraify,
    "sslbl": sslbl,
    "circlpdns": circlpdns,
    "nvd": nvd,
    "cisakev": cisakev,
    "epss": epss,
    "opentip": opentip,
    "vulncheckkev": vulncheckkev,
    "osv": osv,
    "certs": certs,
    "picus": picus,
    "exploitdb": exploitdb,
    "metasploit": metasploit,
    "pocgithub": pocgithub,
    "feodotracker": feodotracker,
    "ipapi": ipapi,
    "spur": spur,
    "triage": triage,
    "wikidata": wikidata,
    "gleif": gleif,
    "ransomwarelive": ransomwarelive,
    "hudsonrock": hudsonrock,
    "hibp": hibp,
    "gdelt": gdelt,
    "secedgar": secedgar,
    "companieshouse": companieshouse,
    "annuaire": annuaire,
    "borme": borme,
    "landscape": landscape,
}


def _service(engine_id: str):
    """Static source module, or a MISP / OpenCTI engine bound to the instance's current settings."""
    return _SERVICES.get(engine_id) or misp.engine_for(engine_id) or opencti.engine_for(engine_id)


class AnalyzeRequest(BaseModel):
    indicator: str
    type: str
    lookup_id: str | None = None   # from POST /lookup/start; without it the call is a lookup of its own


class StartLookupRequest(BaseModel):
    indicator: str
    type: str


class LoginRequest(BaseModel):
    username: str
    password: str


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str


class UserCreateRequest(BaseModel):
    username: str
    password: str
    role: str
    can_share: bool = True   # analysts only: may upload events to a MISP
    check_all: bool = False  # analysts only: global checker, every Check group


class UserUpdateRequest(BaseModel):
    role: str | None = None
    active: bool | None = None
    password: str | None = None
    can_share: bool | None = None
    check_all: bool | None = None


class QuotaRequest(BaseModel):
    """Lookup tokens (app/core/quota.py): `amount` every `period_hours`; unused ones are
    kept `carry_hours` after their period (0 = not kept)."""
    amount: int
    period_hours: int
    carry_hours: int = 0


class QuotaPolicyRequest(QuotaRequest):
    share_reward: int   # tokens earned per event shared to a MISP


class SettingsRequest(BaseModel):
    notice_hours: int   # 0 = never offer an earlier lookup
    fresh_hours: int


class QuotaGrantRequest(BaseModel):
    amount: int


class TokenCreateRequest(BaseModel):
    name: str
    expires_in_days: int | None = None   # None = never expires


class LookupRequest(BaseModel):
    indicator: str
    type: str
    engines: list[str] | None = None     # only these sources (default: every configured one for the type)
    exclude: list[str] = []              # skip these sources
    save: bool = True                    # store in the history, like a lookup from the UI
    include_raw: bool = False            # add each source's raw response to the answer


class HistoryEntryRequest(BaseModel):
    indicator: str
    type: str
    score: int | None = None              # Risk Score
    knowledge_score: int | None = None
    quadrant: str | None = None
    results: dict
    # {"risk": [...], "knowledge": [...]} — older clients sent a flat list (risk only).
    contributions: dict | list = []


# ── Authentication ────────────────────────────────────────────────────────────

def _me(user: dict) -> dict:
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "must_change_password": user["must_change_password"],
        "default_password": auth.uses_default_password(user["id"]),
        "permissions": sorted(auth.permissions(user)),
    }


@app.post("/auth/login")
def login(req: LoginRequest, request: Request, response: Response):
    token, user = auth.login(req.username, req.password)
    request.scope[logs.SCOPE_USER] = user["username"]
    response.set_cookie(
        auth.COOKIE_NAME, token,
        max_age=auth.SESSION_TTL_SECONDS, httponly=True, samesite="strict",
        secure=auth.COOKIE_SECURE, path="/",
    )
    return _me(user)


@app.post("/auth/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(auth.COOKIE_NAME)
    if token:
        auth.logout(token)
    response.delete_cookie(auth.COOKIE_NAME, path="/")
    return {"ok": True}


# session_user (not current_user): a user with a temporary password must still be
# able to see who they are and change it.
@app.get("/auth/me")
def me(user: dict = Depends(auth.session_user)):
    return _me(user)


@app.put("/auth/password")
def change_password(req: PasswordChangeRequest, user: dict = Depends(auth.browser_session_user)):
    try:
        auth.change_own_password(user["id"], req.current_password, req.new_password, user["token_hash"])
    except HTTPException as e:
        audit("password.change_failure", logging.WARNING, user=user["username"],
              reason=(e.detail or {}).get("code") if isinstance(e.detail, dict) else e.status_code)
        raise
    audit("password.change", user=user["username"], was_temporary=user["must_change_password"])
    return _me({**user, "must_change_password": False})


# ── User management (admin) ───────────────────────────────────────────────────

@app.get("/users", dependencies=[IsAdmin])
def list_users():
    users = auth.list_users()
    balances = quota.balances(users)
    return [{**u, "quota": balances.get(u["id"])} for u in users]   # None = not metered


@app.post("/users", status_code=201)
def create_user(req: UserCreateRequest, admin: dict = IsAdmin):
    created = auth.create_user(req.username, req.password, req.role, req.can_share, req.check_all)
    audit("user.create", by=admin["username"], user=created["username"], role=created["role"],
          can_share=created["can_share"] if created["role"] == "analyst" else None,
          check_all=created["check_all"] if created["role"] == "analyst" else None)
    return created


@app.patch("/users/{user_id}")
def update_user(user_id: int, req: UserUpdateRequest, admin: dict = IsAdmin):
    before = auth.get_user(user_id)
    updated = auth.update_user(user_id, admin["id"], role=req.role, active=req.active, password=req.password,
                               can_share=req.can_share, check_all=req.check_all)
    audit("user.update", by=admin["username"], user=updated["username"],
          role=f"{before['role']}->{updated['role']}" if before and before["role"] != updated["role"] else None,
          active=updated["active"] if before and before["active"] != updated["active"] else None,
          can_share=updated["can_share"] if before and before["can_share"] != updated["can_share"] else None,
          check_all=updated["check_all"] if before and before["check_all"] != updated["check_all"] else None,
          password_reset=True if req.password is not None else None)
    return updated


@app.delete("/users/{user_id}", status_code=204)
def delete_user(user_id: int, admin: dict = IsAdmin):
    target = auth.get_user(user_id)
    auth.delete_user(user_id, admin["id"])
    audit("user.delete", by=admin["username"], user=target["username"] if target else user_id)
    return Response(status_code=204)


# ── Lookup tokens ─────────────────────────────────────────────────────────────
# How many lookups each user can run (app/core/quota.py). Not the API tokens below.

@app.get("/quota")
def my_quota(user: dict = SignedIn):
    """The caller's lookup tokens; null when they aren't metered (admins, readers)."""
    return quota.balance(user)


@app.get("/quota/policy", dependencies=[IsAdmin])
def get_quota_policy():
    return quota.get_policy()


@app.put("/quota/policy")
def set_quota_policy(req: QuotaPolicyRequest, admin: dict = IsAdmin):
    before = quota.get_policy()
    saved = quota.set_policy(req.model_dump())
    config_change("quota.policy.update", by=admin["username"], **logs.diff(before, saved))
    return saved


def _quota_text(q: dict) -> str:
    return f"{q['amount']}/{q['period_hours']}h carry {q['carry_hours']}h{'' if q['custom'] else ' (general)'}"


def _set_user_quota(user_id: int, values: dict | None, admin: dict) -> dict:
    target = auth.get_user(user_id)
    before = quota.balance(target) if target else None
    after = quota.set_user_policy(user_id, values)
    config_change("quota.user.update", by=admin["username"], user=target["username"],
                  quota=f"{_quota_text(before)}->{_quota_text(after)}")
    return after


@app.put("/users/{user_id}/quota")
def set_user_quota(user_id: int, req: QuotaRequest, admin: dict = IsAdmin):
    return _set_user_quota(user_id, req.model_dump(), admin)


@app.delete("/users/{user_id}/quota")
def reset_user_quota(user_id: int, admin: dict = IsAdmin):
    """Back to the general policy. Extra and carried tokens are kept."""
    return _set_user_quota(user_id, None, admin)


@app.post("/users/{user_id}/quota/grant")
def grant_user_tokens(user_id: int, req: QuotaGrantRequest, admin: dict = IsAdmin):
    after = quota.grant(user_id, req.amount)
    target = auth.get_user(user_id)
    config_change("quota.user.grant", by=admin["username"], user=target["username"] if target else user_id,
                  added=req.amount, available=after["available"])
    return after


# ── API tokens (admin) ────────────────────────────────────────────────────────

@app.get("/users/{user_id}/tokens", dependencies=[IsAdmin])
def list_tokens(user_id: int):
    return auth.list_tokens(user_id)


@app.post("/users/{user_id}/tokens", status_code=201)
def create_token(user_id: int, req: TokenCreateRequest, admin: dict = IsAdmin):
    raw, token = auth.create_token(user_id, req.name, req.expires_in_days)
    target = auth.get_user(user_id)
    audit("token.create", by=admin["username"], user=target["username"] if target else user_id,
          name=token["name"], prefix=token["prefix"], expires_in_days=req.expires_in_days or "never")
    return {**token, "token": raw}


@app.delete("/users/{user_id}/tokens/{token_id}", status_code=204)
def delete_token(user_id: int, token_id: int, admin: dict = IsAdmin):
    target = auth.get_user(user_id)
    auth.delete_token(user_id, token_id)
    audit("token.revoke", by=admin["username"], user=target["username"] if target else user_id, token_id=token_id)
    return Response(status_code=204)


# ── Connectors (admin) ────────────────────────────────────────────────────────
# API keys and MISP instances (app/core/connectors.py). Stored keys are never
# listed, only their last four characters; /reveal returns one on demand (admin
# browser session only, logged).

class SecretRequest(BaseModel):
    value: str


class MispRequest(BaseModel):
    name: str | None = None
    url: str | None = None
    key: str | None = None          # omitted on edit = keep the current key
    verify_ssl: bool | None = None
    client_cert: str | None = None  # filename in backend/certs/, "" = none
    client_key: str | None = None


class MispInstanceRequest(MispRequest):
    """MISP only: tags that raise the risk, [{"tag": pattern, "score": 1-10}]."""
    risk_tags: list[dict] | None = None


class ShareRequest(MispRequest):
    """A MISP that receives events, with the defaults of a new one."""
    distribution: int | None = None
    threat_level: int | None = None
    # [{"tag": name, "local": bool}]; a bare name is a global tag
    fixed_tags: list[dict | str] | None = None  # on every event
    tags: list[dict | str] | None = None        # the analyst can choose these
    # [{"name", "required", "tags": [{tag, local}]}]: at most one tag of each (exactly one if required)
    tag_groups: list[dict] | None = None
    ids_required: bool | None = None            # every attribute goes with to_ids
    allow_publish: bool | None = None


# A harmless, well-known indicator per type, to check that a source accepts its key.
_TEST_INDICATORS = {
    "ip": "8.8.8.8",
    "domain": "example.com",
    "url": "https://example.com/",
    # EICAR test file
    "hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    "asn": "AS15169",
    "threat-actor": "APT28",
    "cve": "CVE-2021-44228",
    "company": "Adobe (adobe.com, Q207922)",
}


@app.get("/connectors", dependencies=[IsAdmin])
def list_connectors():
    return {
        "keys": connectors.list_keys(),
        "misp": connectors.list_misp(),
        "misp_from_env": not connectors.misp_managed_in_ui(),
        "opencti": connectors.list_instances("opencti"),
        "opencti_from_env": not connectors.managed_in_ui("opencti"),
        "share": connectors.list_instances("share"),
        "cert_files": connectors.list_cert_files(),
        # Sources that need no key at all: listed so they can be tested too.
        "keyless": [
            {"id": eid, "label": meta["label"]}
            for eid, meta in STATIC_ENGINES.items()
            if meta["key"] is None and eid not in connectors.KEYED_ENGINES
        ],
    }


def _admin_in_browser(user: dict = IsAdmin) -> dict:
    """Revealing a stored key needs an admin signed in interactively: an API token
    can't read credentials back."""
    if user.get("auth") != "session":
        raise auth.api_error(403, "SessionRequired", "This action requires signing in, not an API token.")
    return user


_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


@app.get("/connectors/keys/{env_name}/reveal")
def reveal_connector_key(env_name: str, user: dict = Depends(_admin_in_browser)):
    result = connectors.reveal_key(env_name)
    audit("secret.reveal", logging.WARNING, by=user["username"], key=env_name, source=result["source"])
    return JSONResponse(result, headers=_NO_STORE)


@app.get("/connectors/opencti/{instance_id}/reveal")
def reveal_opencti_key(instance_id: str, user: dict = Depends(_admin_in_browser)):
    result = connectors.reveal_instance_key("opencti", instance_id)
    audit("secret.reveal", logging.WARNING, by=user["username"], opencti_instance=instance_id)
    return JSONResponse(result, headers=_NO_STORE)


@app.get("/connectors/misp/{instance_id}/reveal")
def reveal_misp_key(instance_id: str, user: dict = Depends(_admin_in_browser)):
    result = connectors.reveal_misp_key(instance_id)
    audit("secret.reveal", logging.WARNING, by=user["username"], misp_instance=instance_id)
    return JSONResponse(result, headers=_NO_STORE)


@app.put("/connectors/keys/{env_name}", status_code=204)
def set_connector_key(env_name: str, req: SecretRequest, admin: dict = IsAdmin):
    connectors.set_key(env_name, req.value)
    config_change("connector.key.set", by=admin["username"], key=env_name)
    return Response(status_code=204)


@app.delete("/connectors/keys/{env_name}", status_code=204)
def delete_connector_key(env_name: str, admin: dict = IsAdmin):
    connectors.delete_key(env_name)
    config_change("connector.key.delete", by=admin["username"], key=env_name)
    return Response(status_code=204)


# MISP and OpenCTI instances: same fields and rules (name, URL, key / token, TLS, mTLS).

def _instance(kind: str, instance_id: str) -> dict | None:
    return next((m for m in connectors.list_instances(kind) if m["id"] == instance_id), None)


def _log_value(instance: dict, field: str):
    """A field as written to config.log (the risk tags as "tag (score), …")."""
    value = instance.get(field)
    if field == "risk_tags":
        return ", ".join(f"{r['tag']} ({r['score']})" for r in value or []) or "-"
    if field in ("fixed_tags", "tags"):
        return ", ".join(f"{t['tag']} ({'local' if t['local'] else 'global'})" for t in value or []) or "-"
    if field == "tag_groups":
        return "; ".join(f"{g['name']}{' [required]' if g['required'] else ''}: "
                         + _log_value({"tags": g["tags"]}, "tags") for g in value or []) or "-"
    return value


def _create_instance(kind: str, req: MispRequest, admin: dict) -> dict:
    created = connectors.create_instance(kind, req.model_dump(exclude_unset=True))
    config_change("connector.instance.create", by=admin["username"], kind=kind, instance=created["id"],
                  name=created.get("name"), url=created.get("url"), verify_ssl=created.get("verify_ssl"),
                  client_cert=created.get("client_cert") or None,
                  risk_tags=_log_value(created, "risk_tags") if created.get("risk_tags") else None,
                  **{f: _log_value(created, f) for f in ("distribution", "threat_level", "fixed_tags", "tags", "tag_groups", "ids_required",
                                                 "allow_publish")
                     if f in created})
    return created


def _update_instance(kind: str, instance_id: str, req: MispRequest, admin: dict) -> dict:
    fields = req.model_dump(exclude_unset=True)
    before = _instance(kind, instance_id) or {}
    updated = connectors.update_instance(kind, instance_id, fields)
    # name always (old->new when renamed), then each changed field; the key only as "changed".
    changes = {"name": updated.get("name")}
    # Making a tag fixed or grouped takes it out of the groups / optional ones, sent or not.
    touched = list(dict.fromkeys([*fields, *(("tag_groups", "tags") if {"fixed_tags", "tag_groups"} & set(fields) else ())]))
    changes.update({f: f"{_log_value(before, f)}->{_log_value(updated, f)}" for f in touched
                    if f != "key" and _log_value(before, f) != _log_value(updated, f)})
    if fields.get("key") is not None:
        changes["key"] = "changed"
    config_change("connector.instance.update", by=admin["username"], kind=kind, instance=instance_id, **changes)
    return updated


def _delete_instance(kind: str, instance_id: str, admin: dict) -> Response:
    before = _instance(kind, instance_id) or {}
    connectors.delete_instance(kind, instance_id)
    config_change("connector.instance.delete", by=admin["username"], kind=kind, instance=instance_id,
                  name=before.get("name"), url=before.get("url"))
    return Response(status_code=204)


@app.post("/connectors/misp", status_code=201)
def create_misp_instance(req: MispInstanceRequest, admin: dict = IsAdmin):
    return _create_instance("misp", req, admin)


@app.patch("/connectors/misp/{instance_id}")
def update_misp_instance(instance_id: str, req: MispInstanceRequest, admin: dict = IsAdmin):
    return _update_instance("misp", instance_id, req, admin)


@app.delete("/connectors/misp/{instance_id}", status_code=204)
def delete_misp_instance(instance_id: str, admin: dict = IsAdmin):
    return _delete_instance("misp", instance_id, admin)


# Share destinations: MISP servers that receive events (Share tab), not sources.

@app.get("/connectors/share/{instance_id}/reveal")
def reveal_share_key(instance_id: str, user: dict = Depends(_admin_in_browser)):
    result = connectors.reveal_instance_key("share", instance_id)
    audit("secret.reveal", logging.WARNING, by=user["username"], share_destination=instance_id)
    return JSONResponse(result, headers=_NO_STORE)


@app.post("/connectors/share", status_code=201)
def create_share_destination(req: ShareRequest, admin: dict = IsAdmin):
    return _create_instance("share", req, admin)


@app.patch("/connectors/share/{instance_id}")
def update_share_destination(instance_id: str, req: ShareRequest, admin: dict = IsAdmin):
    return _update_instance("share", instance_id, req, admin)


@app.delete("/connectors/share/{instance_id}", status_code=204)
def delete_share_destination(instance_id: str, admin: dict = IsAdmin):
    return _delete_instance("share", instance_id, admin)


@app.post("/connectors/share/{instance_id}/check", dependencies=[IsAdmin])
async def check_share_destination(instance_id: str):
    """What the destination's key can do (add, tag, publish). Creates nothing."""
    return await misp_push.check_permissions(instance_id)


@app.post("/connectors/opencti", status_code=201)
def create_opencti_instance(req: MispRequest, admin: dict = IsAdmin):
    return _create_instance("opencti", req, admin)


@app.patch("/connectors/opencti/{instance_id}")
def update_opencti_instance(instance_id: str, req: MispRequest, admin: dict = IsAdmin):
    return _update_instance("opencti", instance_id, req, admin)


@app.delete("/connectors/opencti/{instance_id}", status_code=204)
def delete_opencti_instance(instance_id: str, admin: dict = IsAdmin):
    return _delete_instance("opencti", instance_id, admin)


_TEST_RESPONSE_LIMIT = 60_000   # characters of raw response sent back to the UI


@app.post("/connectors/test/{engine}", dependencies=[IsAdmin])
async def test_connector(engine: str):
    """Runs a real lookup of a harmless indicator against one source and returns
    what was sent and what came back. "Not found" counts as success: the source
    answered and accepted the credentials. Uses one request of the source's quota."""
    meta = current_engines().get(engine)
    service = _service(engine)
    if meta is None or service is None:
        raise auth.api_error(404, "ConnectorNotFound", f"Unknown source: {engine}.")
    type_ = next(t for t in INDICATOR_TYPES if t in meta["supports"])
    indicator = _TEST_INDICATORS[type_]
    result = {"engine": engine, "label": meta["label"], "indicator": indicator, "type": type_}
    started = time.perf_counter()
    try:
        data = await service.dispatch(indicator, type_)
    except Exception:
        log.exception("Connector test of %s failed", engine)
        return {**result, "ok": False, "outcome": "error", "duration_ms": round((time.perf_counter() - started) * 1000),
                "error": {"code": "InternalError", "message": f"{meta['label']} test failed unexpectedly."},
                "response": None, "truncated": False}
    duration_ms = round((time.perf_counter() - started) * 1000)
    err = data.get("error") if isinstance(data, dict) else None
    outcome = "error" if isinstance(err, dict) and err.get("code") != "NotFound" else (
        "not_found" if isinstance(err, dict) else "ok")
    raw = json.dumps(data, ensure_ascii=False, default=str)
    truncated = len(raw) > _TEST_RESPONSE_LIMIT
    return {
        **result,
        "ok": outcome != "error",
        "outcome": outcome,
        "duration_ms": duration_ms,
        "error": err if outcome == "error" else None,
        "response": raw[:_TEST_RESPONSE_LIMIT] if truncated else data,
        "truncated": truncated,
    }


# ── Lookups ───────────────────────────────────────────────────────────────────

@app.get("/engines/status", dependencies=[SignedIn])
def engines_status():
    result = {}
    for name, meta in current_engines().items():
        entry = {"connected": is_connected(meta), "supports": meta["supports"]}
        if "name" in meta:
            entry["label"] = meta["name"]
        if "kind" in meta:
            entry["kind"] = meta["kind"]
        result[name] = entry
    return result


@app.post("/lookup/start")
def start_lookup(req: StartLookupRequest, user: dict = CanAnalyze):
    """First call of a lookup from the UI: spends its lookup token and returns the id that
    makes the /analyze requests that follow, one per source, part of it."""
    _check_indicator(req.indicator, req.type)
    return {"lookup_id": quota.start_lookup(user, req.indicator, req.type)}


def _check_indicator(indicator: str, type_: str) -> None:
    if not indicator.strip():
        raise auth.api_error(422, "InvalidIndicator", "The indicator is empty.")
    if type_ not in INDICATOR_TYPES:
        raise auth.api_error(422, "InvalidType", f"Type must be one of: {', '.join(INDICATOR_TYPES)}.")


@app.post("/analyze/{engine}")
async def analyze(engine: str, req: AnalyzeRequest, user: dict = CanAnalyze):
    service = _service(engine)
    if service is None:
        raise HTTPException(
            status_code=404, detail=f"Unknown engine: {engine}"
        )
    meta = current_engines().get(engine)
    if req.lookup_id is not None:
        quota.check_lookup(user, req.lookup_id, req.indicator, req.type)
    elif meta and is_connected(meta) and req.type in meta["supports"]:   # otherwise nothing is queried
        quota.spend(user)
    return await service.dispatch(req.indicator, req.type)


@app.post("/lookup")
async def lookup(req: LookupRequest, user: dict = CanAnalyze):
    """Full lookup in one call, for API clients: queries every configured source for
    the type in parallel, computes the verdict with the current weights (the same
    engine as the UI — app/core/verdict.py) and stores it in the history under the
    caller's username, like a lookup run from the results page."""
    indicator = req.indicator.strip()
    _check_indicator(indicator, req.type)
    all_engines = current_engines()
    unknown = sorted({e for e in (req.engines or []) + req.exclude if e not in all_engines})
    if unknown:
        raise auth.api_error(422, "UnknownEngine", f"Unknown source(s): {', '.join(unknown)}.")

    # Same selection as the results page: sources supporting the type that have their
    # API key (unconfigured ones aren't queried nor counted), in display order.
    selected = [
        eid for eid, meta in all_engines.items()
        if req.type in meta["supports"] and is_connected(meta)
        and (req.engines is None or eid in req.engines) and eid not in req.exclude
    ]

    if selected:
        quota.spend(user)   # one lookup token, however many sources (bulk: one call per artifact)

    async def run(eid: str) -> dict:
        try:
            return {"data": await _service(eid).dispatch(indicator, req.type), "error": None}
        except Exception:
            # The UI sees this as "couldn't reach the backend": a transient failure.
            log.exception("Lookup of %s on %s failed", indicator, eid)
            return {"data": None, "error": f"{all_engines[eid]['label']} lookup failed unexpectedly."}

    results = dict(zip(selected, await asyncio.gather(*(run(e) for e in selected))))
    config = weights_store.get_weights()
    engines = [{"id": e, "label": all_engines[e]["label"]} for e in selected]
    verdict = compute_verdict(config, engines, results, req.type)

    history_id = None
    if req.save and selected:
        snapshot = {
            e: {"label": all_engines[e]["label"], "data": results[e]["data"], "error": results[e]["error"]}
            for e in selected
        }
        history_id = history_db.save_query(
            indicator, req.type, verdict["risk"], verdict["knowledge"], verdict["quadrant"],
            snapshot, verdict["contributions"], user["username"],
            via="api" if user.get("auth") == "token" else "ui",   # the bulk lookup on the home page uses a session
        )

    sources = {}
    for e in selected:
        data, error = results[e]["data"], results[e]["error"]
        api_err = data.get("error") if isinstance(data, dict) else None
        # Companies are not scored: no outcome / subscore / depth per source either.
        a = (get_engine_assessment(e, req.type, results[e]) if req.type != "company"
             else {"outcome": None, "subscore": None, "depth": None})
        entry = {
            "label": all_engines[e]["label"],
            "outcome": a["outcome"],
            "subscore": a["subscore"],
            "depth": a["depth"],
            "error": api_err if isinstance(api_err, dict) else ({"code": "InternalError", "message": error}
                                                                 if error else None),
        }
        if req.include_raw:
            entry["data"] = data
        sources[e] = entry

    return {
        "history_id": history_id,
        "indicator": indicator,
        "type": req.type,
        "risk": verdict["risk"],
        "knowledge": verdict["knowledge"],
        "quadrant": verdict["quadrant"],
        "thresholds": config["thresholds"],
        "responded": verdict["responded"],
        "queried": verdict["queried"],
        "sources": sources,
        "contributions": verdict["contributions"],
    }


@app.get("/company/resolve", dependencies=[CanAnalyze])
async def company_resolve(q: str):
    """Wikidata candidates for a company name or domain, for the search box: each one
    with the indicator ("Name (domain, QID[, LEI])") that pins the exact entity."""
    q = q.strip()
    if not q:
        raise auth.api_error(422, "InvalidIndicator", "The query is empty.")
    return await company_core.resolve(q[:200])


# The company report's "most likely actors" for a sector / country the analyst picks
# (the landscape source computes the same from the registries, Wikidata and GLEIF at lookup time;
# `presence`: comma-separated ISO codes of other countries where the company has entities).
@app.get("/company/landscape", dependencies=[CanAnalyze])
async def company_landscape(sector: str = "", country: str = "", presence: str = ""):
    if not sector and not country:
        raise auth.api_error(422, "InvalidIndicator", "Pick a sector or a country.")
    codes = [c.strip() for c in presence.split(",") if c.strip()][:20]
    return await landscape.compute(sector or None, country or None, codes)


@app.get("/actor/resolve", dependencies=[CanAnalyze])
async def actor_resolve(q: str):
    """Threat actor candidates for a name or alias, for the Actors search box: each one
    with the name to look it up by (the one most sources know it by) and its aliases."""
    q = q.strip()
    if not q:
        raise auth.api_error(422, "InvalidIndicator", "The query is empty.")
    return await actor_core.resolve(q[:100])


# The actor report's CVE table, crossed with today's CISA KEV catalog (also for history
# entries: KEV status is reference data, not part of the frozen snapshot).
@app.get("/cve/kev", dependencies=[CanReadHistory])
async def cve_kev(ids: str):
    values = [v for v in ids.split(",") if v.strip()]
    if not values:
        raise auth.api_error(422, "InvalidIndicator", "No CVE ids given.")
    result = await cisakev.match(values)
    if "error" in result:
        raise auth.api_error(502, result["error"].get("code", "ServiceUnavailable"), result["error"].get("message", "CISA KEV unavailable."))
    return result


# The same table crossed with the Exploit-DB and Metasploit indexes (cached feeds, no
# request per CVE). PoC-in-GitHub is left out: it would take one GitHub request per CVE.
# A source that can't be read is reported in `errors`; the other still answers.
@app.get("/cve/exploits", dependencies=[CanReadHistory])
async def cve_exploits(ids: str):
    values = [v for v in ids.split(",") if v.strip()]
    if not values:
        raise auth.api_error(422, "InvalidIndicator", "No CVE ids given.")
    edb, msf = await asyncio.gather(exploitdb.match(values), metasploit.match(values))
    exploits: dict[str, dict] = {}
    errors = {}
    for name, result in (("exploitdb", edb), ("metasploit", msf)):
        if "error" in result:
            errors[name] = result["error"]
            continue
        for cve_id, hit in result["listed"].items():
            exploits.setdefault(cve_id, {})[name] = hit
    if len(errors) == 2:
        raise auth.api_error(502, "ServiceUnavailable", "Exploit-DB and Metasploit indexes are unavailable.")
    return {"exploits": exploits, "errors": errors}


@app.get("/mitre/aliases", dependencies=[SignedIn])
async def mitre_aliases():
    return await mitreattack.alias_lists()


# Every signed-in user reads the weights (the verdict is computed in the browser);
# only admins change them.
@app.get("/weights", dependencies=[SignedIn])
def get_weights():
    return weights_store.get_weights()


@app.get("/settings", dependencies=[IsAdmin])
def get_settings():
    return general_settings.get()


@app.put("/settings")
def put_settings(req: SettingsRequest, admin: dict = IsAdmin):
    before = general_settings.get()
    saved = general_settings.save(req.model_dump())
    config_change("settings.update", by=admin["username"], **logs.diff(before, saved))
    return saved


@app.put("/weights")
def put_weights(payload: dict, admin: dict = IsAdmin):
    before = weights_store.get_weights()
    try:
        saved = weights_store.save_weights(payload)
    except weights_store.WeightsValidationError as e:
        raise HTTPException(status_code=422, detail=str(e))
    config_change("weights.update", by=admin["username"], **logs.diff(before, saved))
    return saved


@app.post("/weights/reset")
def reset_weights(admin: dict = IsAdmin):
    before = weights_store.get_weights()
    defaults = weights_store.reset_weights()
    config_change("weights.reset", by=admin["username"], **logs.diff(before, defaults))
    return defaults


# ── Logs (admin) ──────────────────────────────────────────────────────────────
# The four files of app/core/logs.py, read back newest first for the Admin page.

@app.get("/logs", dependencies=[IsAdmin])
def list_logs():
    return logreader.list_logs()


@app.get("/logs/{name}", dependencies=[IsAdmin])
def read_log(name: str, file: str | None = None, q: str = "", level: str = "",
             status: str = "", event: str = "", limit: int = 500):
    return JSONResponse(logreader.read_log(name, file, q, level, status, event, limit), headers=_NO_STORE)


# Saving is part of running a lookup, so it needs the "analyze" permission. The
# username comes from the session, never from the request body.
@app.post("/history")
def create_history_entry(entry: HistoryEntryRequest, user: dict = CanAnalyze):
    # Companies are not scored, whatever the client sends.
    scored = entry.type != "company"
    entry_id = history_db.save_query(
        entry.indicator, entry.type,
        entry.score if scored else None, entry.knowledge_score if scored else None,
        entry.quadrant if scored else None,
        entry.results, entry.contributions if scored else {"risk": [], "knowledge": []}, user["username"],
    )
    return {"id": entry_id}


def _unscored_company(entry: dict) -> dict:
    """Companies are not scored. Entries saved before that still hold a score in the
    database: left untouched there, but never returned."""
    if entry.get("type") == "company":
        entry = {**entry, "score": None, "knowledge_score": None, "quadrant": None}
        if "contributions" in entry:
            entry["contributions"] = {"risk": [], "knowledge": []}
    return entry


# ── Events uploaded to MISP ───────────────────────────────────────────────────

class MispCheckRequest(BaseModel):
    instance: str
    values: list[str] = Field(max_length=misp_push.MAX_ATTRIBUTES)


class MispAttributeRequest(BaseModel):
    type: str
    value: str
    category: str
    to_ids: bool = False
    comment: str = ""
    history_id: int | None = None   # the lookup it comes from


class MispEventRequest(BaseModel):
    instance: str
    uuid: str                       # chosen by the client: resending it never duplicates the event
    info: str
    date: str
    distribution: int | None = None  # set by the destination; refused if it differs
    threat_level: int = 4
    analysis: int = 0
    tags: list[str] = []
    attributes: list[MispAttributeRequest] = Field(max_length=misp_push.MAX_ATTRIBUTES)


@app.get("/misp/targets", dependencies=[CanShare])
def misp_targets():
    return misp_push.targets()


@app.post("/misp/check", dependencies=[CanShare])
async def misp_check(req: MispCheckRequest):
    """Every event of the destination that holds each value, whoever created it."""
    return await misp_push.find_existing(req.instance, req.values)


@app.post("/misp/uploaded", dependencies=[CanShare])
def misp_uploaded(req: MispCheckRequest):
    """Which values were already uploaded there from here, and in which events."""
    return misp_push.already_uploaded(req.instance, req.values)


@app.post("/misp/events", status_code=201)
async def create_misp_event(req: MispEventRequest, user: dict = CanShare):
    """Creates the event, always unpublished. Sharing it earns lookup tokens, once per event."""
    result = await misp_push.create_event(req.model_dump(), user["username"])
    earned = 0
    if not result.pop("repeated"):
        try:
            earned = quota.reward_share(user)
        except Exception:   # the event is in MISP already: that is what the user must be told
            log.exception("Could not add the tokens %s earned by sharing an event", user["username"])
    audit("misp.event.create", user=user["username"], instance=result["instance_id"], event_id=result["event_id"],
          uuid=result["event_uuid"], attributes=result["attributes"], tokens_earned=earned or None, via=user["auth"])
    return {**result, "tokens_earned": earned}


@app.get("/misp/events", dependencies=[CanReadHistory])
def list_misp_events(indicator: str | None = None):
    """Events uploaded from here, newest first: the latest ones, or those holding an indicator."""
    return history_db.list_misp_exports(indicator)


@app.post("/misp/events/{export_id}/publish")
async def publish_misp_event(export_id: int, user: dict = CanShare):
    result = await misp_push.publish(export_id)
    audit("misp.event.publish", user=user["username"], instance=result["instance_id"], event_id=result["event_id"],
          uuid=result["event_uuid"], via=user["auth"])
    return result


@app.get("/history", dependencies=[CanReadHistory])
def list_history_entries(indicator: str | None = None, ids: str | None = None, q: str | None = None):
    if ids is not None:   # chosen entries, e.g. to build a MISP event from them
        wanted = [int(i) for i in ids.split(",") if i.strip().isascii() and i.strip().isdigit() and len(i) < 18]
        return [_unscored_company(e) for e in history_db.list_history(ids=wanted[:misp_push.MAX_ATTRIBUTES])]
    if q and q.strip():   # indicators containing the text, over the whole history
        return [_unscored_company(e) for e in history_db.list_history(q=q.strip())]
    # No cap when filtering to one indicator — the point is an accurate global
    # count, not just what fits in the default recent-activity page size.
    entries = history_db.list_history(limit=100000 if indicator else 200, indicator=indicator)
    return [_unscored_company(e) for e in entries]


class ArtifactRef(BaseModel):
    indicator: str
    type: str


class LatestLookupsRequest(BaseModel):
    artifacts: list[ArtifactRef] = Field(max_length=200)
    hours: int | None = Field(None, ge=1, le=8760)   # default: the window set in Admin


def _latest_lookup(artifact: ArtifactRef, hours: int, connected: int) -> dict | None:
    """The newest lookup worth rereading instead of running another. One where most of the
    sources connected today gave no answer (they failed, or it only asked a few of them,
    as API clients can) would pass for a complete result, so it doesn't count."""
    for entry in history_db.recent_lookups(artifact.indicator.strip(), artifact.type, hours):
        responded = queried = not_applicable = 0
        for eid, result in entry.pop("results").items():
            data = result.get("data")
            err = data.get("error") if isinstance(data, dict) else None
            code = err.get("code") if isinstance(err, dict) else None
            if code == "MissingApiKey":
                continue
            queried += 1
            if code in NOT_APPLICABLE_ERROR_CODES:
                not_applicable += 1
            elif get_engine_assessment(eid, artifact.type, result)["outcome"] != "excluded":
                responded += 1
        if responded and (responded + not_applicable) * 2 >= connected:
            return _unscored_company({**entry, "responded": responded, "queried": queried})
    return None


# POST because of the number of artifacts, and so that they stay out of access.log.
@app.post("/history/latest", dependencies=[CanReadHistory])
def latest_lookups(req: LatestLookupsRequest):
    """For each artifact, in the same order, its latest lookup by any user in the last `hours`,
    or null. The UI asks before running a lookup. Queries no source and costs no token."""
    settings = general_settings.get()
    hours = req.hours or settings["notice_hours"]
    if not hours:   # the notice is switched off
        return [None] * len(req.artifacts)
    connected = Counter(t for meta in current_engines().values() if is_connected(meta) for t in meta["supports"])
    found = [_latest_lookup(a, hours, connected[a.type]) for a in req.artifacts]
    return [e and {**e, "fresh": e["age_seconds"] <= settings["fresh_hours"] * 3600} for e in found]


# Must be registered before /history/{entry_id} — otherwise "frequency" would be
# swallowed by that route and rejected as an invalid int id.
@app.get("/history/frequency", dependencies=[CanReadHistory])
def get_history_frequency(indicator: str):
    return history_db.get_frequency(indicator)


@app.get("/history/{entry_id}", dependencies=[CanReadHistory])
def get_history_entry(entry_id: int):
    entry = history_db.get_entry(entry_id)
    if not entry:
        raise HTTPException(status_code=404, detail="History entry not found")
    return _unscored_company(entry)


# ── Check tab ─────────────────────────────────────────────────────────────────
# Groups of security tools (customers, networks, infrastructures…) where an artifact is
# looked for (app/core/checks.py, app/services/checktools/). Admins set them up and see
# every group; analysts use the ones they are members of. Checks cost no lookup token.

class CheckGroupRequest(BaseModel):
    name: str | None = None
    kind: str | None = None             # client | network | infra | other
    description: str | None = None
    members: list[int] | None = None    # user ids of the analysts who can use it


class CheckToolRequest(BaseModel):
    type: str | None = None             # creating only: crowdstrike | defender | akamai | imperva
    name: str | None = None
    enabled: bool | None = None
    settings: dict | None = None
    secrets: dict | None = None         # omitted / null value = keep the stored one


class CheckRunRequest(BaseModel):
    indicator: str
    type: str


_CHECK_RUN_WINDOW = 15 * 60   # seconds in which the tools of a run can be asked


def _check_members(req: CheckGroupRequest) -> None:
    if req.members is not None:
        existing = {u["id"] for u in auth.list_users()}
        if not set(req.members) <= existing:
            raise auth.api_error(422, "InvalidCheckGroup", "Some members are not users.")


def _member_names(ids: list[int] | None) -> str:
    names = {u["id"]: u["username"] for u in auth.list_users()}
    return ", ".join(sorted(names.get(i, str(i)) for i in ids or [])) or "-"


@app.get("/check/tool-types", dependencies=[IsAdmin])
def check_tool_types():
    return checktools.types()


@app.get("/check/groups")
def list_check_groups(user: dict = CanCheck):
    existing = {u["id"] for u in auth.list_users()} if user["role"] == "admin" else None
    return checks.list_groups(user, existing)


@app.post("/check/groups", status_code=201)
def create_check_group(req: CheckGroupRequest, admin: dict = IsAdmin):
    _check_members(req)
    created = checks.create_group(req.model_dump(exclude_unset=True))
    config_change("check.group.create", by=admin["username"], group=created["id"], name=created["name"],
                  kind=created["kind"], members=_member_names(created["members"]))
    return created


@app.patch("/check/groups/{group_id}")
def update_check_group(group_id: str, req: CheckGroupRequest, admin: dict = IsAdmin):
    _check_members(req)
    before = checks.get_group(group_id) or {}
    updated = checks.update_group(group_id, req.model_dump(exclude_unset=True))
    changes = {f: f"{before.get(f) or '-'}->{updated.get(f) or '-'}" for f in ("name", "kind", "description")
               if (before.get(f) or "") != (updated.get(f) or "")}
    if sorted(before.get("members") or []) != sorted(updated["members"]):
        changes["members"] = f"{_member_names(before.get('members'))}->{_member_names(updated['members'])}"
    config_change("check.group.update", by=admin["username"], group=group_id, name=updated["name"], **changes)
    return updated


@app.delete("/check/groups/{group_id}", status_code=204)
def delete_check_group(group_id: str, admin: dict = IsAdmin):
    deleted = checks.delete_group(group_id)
    config_change("check.group.delete", by=admin["username"], group=group_id, name=deleted.get("name"),
                  tools=len(deleted.get("tools") or []))
    return Response(status_code=204)


def _tool_log(tool: dict) -> dict:
    """A tool's settings for config.log; secrets only by name."""
    return {**{f"setting.{k}": v for k, v in (tool.get("settings") or {}).items()},
            "secrets": ", ".join(sorted(tool.get("secrets") or {})) or "-"}


@app.post("/check/groups/{group_id}/tools", status_code=201)
def create_check_tool(group_id: str, req: CheckToolRequest, admin: dict = IsAdmin):
    created = checks.create_tool(group_id, req.model_dump(exclude_unset=True))
    config_change("check.tool.create", by=admin["username"], group=group_id, tool=created["id"], type=created["type"],
                  name=created["name"], **_tool_log(created))
    return created


@app.patch("/check/tools/{tool_id}")
def update_check_tool(tool_id: str, req: CheckToolRequest, admin: dict = IsAdmin):
    fields = req.model_dump(exclude_unset=True)
    fields.pop("type", None)   # a tool doesn't change kind
    before, after = checks.update_tool(tool_id, fields)
    changes = logs.diff({"name": before["name"], "enabled": before["enabled"], "settings": before["settings"]},
                        {"name": after["name"], "enabled": after["enabled"], "settings": after["settings"]})
    changed_secrets = sorted(k for k, v in (fields.get("secrets") or {}).items() if v is not None)
    if changed_secrets:
        changes["secrets"] = f"changed: {', '.join(changed_secrets)}"
    config_change("check.tool.update", by=admin["username"], tool=tool_id, **changes)
    return after


@app.delete("/check/tools/{tool_id}", status_code=204)
def delete_check_tool(tool_id: str, admin: dict = IsAdmin):
    group, tool = checks.delete_tool(tool_id)
    config_change("check.tool.delete", by=admin["username"], group=group["id"], tool=tool_id, type=tool.get("type"),
                  name=tool.get("name"))
    return Response(status_code=204)


@app.post("/check/tools/{tool_id}/test", dependencies=[IsAdmin])
async def test_check_tool(tool_id: str):
    """Signs in and tries each permission the checks use, with harmless queries."""
    found = checks.get_tool(tool_id)
    if found is None:
        raise auth.api_error(404, "CheckToolNotFound", "That tool no longer exists.")
    return await checks.test_tool(found[1])


@app.post("/check/runs", status_code=201)
def start_check_run(req: CheckRunRequest, user: dict = CanCheck):
    """A check of one artifact: the tools are then asked one by one (POST …/tools/{id}),
    in parallel, so each card shows up as soon as its tool answers."""
    indicator = req.indicator.strip()
    if req.type not in checktools.ARTIFACT_TYPES:
        raise auth.api_error(422, "InvalidType", f"Type must be one of: {', '.join(checktools.ARTIFACT_TYPES)}.")
    try:
        checktools.common.artifact(indicator, req.type)
    except checktools.common.ToolError as e:
        raise auth.api_error(422, "InvalidIndicator", e.message)
    run = history_db.start_check_run(user["username"], indicator, req.type)
    audit("check.run", user=user["username"], run=run["id"], type=req.type, via=user["auth"])
    return run


@app.post("/check/runs/{run_id}/tools/{tool_id}")
async def check_with_tool(run_id: int, tool_id: str, user: dict = CanCheck):
    run = history_db.get_check_run(run_id, with_results=False)
    if run is None or run["username"] != user["username"]:
        raise auth.api_error(404, "CheckRunNotFound", "That check doesn't exist or isn't yours.")
    if run["age_seconds"] > _CHECK_RUN_WINDOW:
        raise auth.api_error(409, "CheckRunExpired", "That check is too old: start a new one.")
    found = checks.get_tool(tool_id)
    if found is None or not checks.can_use(user, found[0]):
        raise auth.api_error(404, "CheckToolNotFound", "That tool doesn't exist or isn't in your groups.")
    group, tool = found
    if not tool.get("enabled", True):
        raise auth.api_error(409, "CheckToolDisabled", "That tool is disabled.")
    result = await checks.run_tool(tool, run["indicator"], run["type"])
    outcome = checks.outcome(result)
    history_db.save_check_result(run_id, group, tool, outcome, result)
    audit("check.tool", user=user["username"], run=run_id, group=group["id"], tool=tool_id, outcome=outcome)
    return {"group_id": group["id"], "group_name": group.get("name"), "tool_id": tool_id, "tool_name": tool.get("name"),
            "tool_type": tool.get("type"), "outcome": outcome, "result": result}


def _visible_groups(user: dict) -> set[str] | None:
    """The groups whose results the user can read: None = all (admins, global checkers)."""
    if user["role"] == "admin" or user.get("check_all"):
        return None
    return {g["id"] for g in checks.list_groups(user)}


@app.get("/check/runs")
def list_check_runs(indicator: str | None = None, user: dict = CanCheck):
    return history_db.list_check_runs(group_ids=_visible_groups(user), indicator=indicator or None)


@app.get("/check/runs/{run_id}")
def get_check_run(run_id: int, user: dict = CanCheck):
    run = history_db.get_check_run(run_id)
    visible = _visible_groups(user)
    if run and visible is not None:
        run["results"] = [r for r in run["results"] if r["group_id"] in visible]
        if not run["results"] and run["username"] != user["username"]:
            run = None
    if run is None:
        raise auth.api_error(404, "CheckRunNotFound", "That check doesn't exist or isn't in your groups.")
    return run
