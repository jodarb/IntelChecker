"""BORME — Boletín Oficial del Registro Mercantil, the official gazette of the Spanish
company register (BOE open data, https://www.boe.es/datosabiertos/). Free, no key.

Spain has no free company search: the register sells its extracts, and the BOE's API
only serves whole issues by date. But every issue carries an alphabetical index of the
companies in it, so that index (one document per working day) is what is kept locally:

  * `refresh_forever` downloads, in the background, the index of each issue of the last
    BORME_DAYS days (365 by default, newest first) into backend/data/borme.db.
    ~0.9 MB per issue: a first run takes some minutes, then it is one issue a day.
  * A lookup finds the company's entries in the index by exact name (legal form
    ignored) and reads the entries themselves live, from the BOE's XML.

So it answers "what has this company registered in the last year", not "does this
company exist": one with no act in that window is not found. Entries carry no tax id
(NIF); the registry sheet ("hoja", e.g. M 679962) identifies the company.

Acts name directors and proxies, who are private individuals: they are deliberately
not extracted. The link to the issue is there for whoever needs them. Context only.
"""
import asyncio
import datetime as dt
import html
import logging
import re
import sqlite3
from contextlib import closing
from pathlib import Path

import httpx

from app.core import company, config, industry, memo

_SOURCE = "BORME"
_SUMMARY = "https://www.boe.es/datosabiertos/api/borme/sumario/"
_XML = "https://www.boe.es/diario_borme/xml.php"
_HTML = "https://www.boe.es/diario_borme/txt.php"
_DB = Path(__file__).parent.parent.parent / "data" / "borme.db"
_HEADERS = {"User-Agent": "IntelChecker/1.0 (internal CTI triage tool)"}
_DEFAULT_DAYS, _MIN_DAYS, _MAX_DAYS = 365, 7, 1830
_PAUSE = 0.5             # seconds between issues while filling the index
_MAX_DOCS = 12           # documents read per lookup (newest first)
_log = logging.getLogger(__name__)


# ── Local index ──────────────────────────────────────────────────────────────

def _window() -> int:
    try:
        return max(_MIN_DAYS, min(_MAX_DAYS, int(config.get("BORME_DAYS") or _DEFAULT_DAYS)))
    except ValueError:
        return _DEFAULT_DAYS


def _connect() -> sqlite3.Connection:
    _DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB, timeout=30)
    conn.execute("CREATE TABLE IF NOT EXISTS days (day TEXT PRIMARY KEY, companies INTEGER NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS acts (key TEXT, day TEXT, doc TEXT, num INTEGER, name TEXT, "
                 "PRIMARY KEY (key, day, doc, num)) WITHOUT ROWID")
    return conn


# Legal forms company.normalize_name doesn't know, which are only Spanish.
_FORMS = {"unipersonal", "laboral", "profesional", "slp", "slpu", "sll", "sal", "slne", "sau", "aie", "en", "liquidacion"}


def name_key(name: str | None) -> str:
    """Key of a company name: "Vidrala, S.A." == "VIDRALA SOCIEDAD ANONIMA UNIPERSONAL"."""
    key = company.normalize_name(name)
    while True:
        words = key.split()
        while len(words) > 1 and words[-1] in _FORMS:
            words.pop()
        stripped = company.normalize_name(" ".join(words))
        if stripped == key:
            return key
        key = stripped


_ROW = re.compile(r"<tr>\s*<td>\s*([^<]+?)\s*</td>\s*<td>(.*?)</td>\s*<td>(.*?)</td>\s*</tr>", re.S)
_DOC = re.compile(r"BORME-A-\d{4}-\d+-\d+")


def parse_index(xml: str) -> list[tuple[str, str, int]]:
    """(name, document, act number) of every company in an issue's alphabetical index."""
    out = []
    for name, docs, nums in _ROW.findall(xml):
        name = html.unescape(name)
        doc_ids, numbers = _DOC.findall(docs), re.findall(r"\d+", nums)
        # One document with several acts, or one document per act.
        if len(doc_ids) == 1:
            doc_ids *= len(numbers)
        out += [(name, d, int(n)) for d, n in zip(doc_ids, numbers)]
    return out


def _store(day: str, rows: list[tuple[str, str, int]]) -> None:
    with closing(_connect()) as conn, conn:
        conn.executemany("INSERT OR REPLACE INTO acts VALUES (?, ?, ?, ?, ?)",
                         [(k, day, doc, num, name) for name, doc, num in rows if (k := name_key(name))])
        conn.execute("INSERT OR REPLACE INTO days VALUES (?, ?)", (day, len(rows)))


def _prune(today: dt.date) -> None:
    """Drops the issues that have left the window."""
    first = (today - dt.timedelta(days=_window())).isoformat()
    with closing(_connect()) as conn, conn:
        conn.execute("DELETE FROM acts WHERE day < ?", (first,))
        conn.execute("DELETE FROM days WHERE day < ?", (first,))


def _pending(today: dt.date) -> list[str]:
    """Working days of the window still missing, newest first."""
    with closing(_connect()) as conn:
        done = {r[0] for r in conn.execute("SELECT day FROM days")}
    days = (today - dt.timedelta(days=n) for n in range(_window() + 1))
    return [d.isoformat() for d in days if d.weekday() < 5 and d.isoformat() not in done]


def _coverage() -> dict | None:
    with closing(_connect()) as conn:
        first, last, issues = conn.execute("SELECT min(day), max(day), count(*) FROM days WHERE companies > 0").fetchone()
    if not issues:
        return None
    today = dt.date.today()
    # Today's issue may not be out yet: it doesn't make the index incomplete.
    missing = [d for d in _pending(today) if d != today.isoformat()]
    return {"from": first, "to": last, "issues": issues, "pending": len(missing)}


async def _index_day(client: httpx.AsyncClient, day: str) -> None:
    r = await client.get(_SUMMARY + day.replace("-", ""), headers={"Accept": "application/json"})
    if r.status_code == 404:                       # no issue that day (bank holiday), or not yet
        if day != dt.date.today().isoformat():
            await asyncio.to_thread(_store, day, [])
        return
    r.raise_for_status()
    index_id = next(iter(re.findall(r"BORME-A-\d{4}-\d+-99\b", r.text)), None)
    rows = []
    if index_id:
        x = await client.get(_XML, params={"id": index_id})
        x.raise_for_status()
        rows = await asyncio.to_thread(parse_index, x.text)
        if not rows:
            raise ValueError(f"no companies in the index {index_id}")
    await asyncio.to_thread(_store, day, rows)


async def refresh_forever() -> None:
    """Keeps the index up to date in the background. A failure (no internet, BOE down)
    ends the pass and is retried later; what is already stored keeps being used."""
    failing = False
    while True:
        try:
            await asyncio.to_thread(_prune, dt.date.today())
            pending = await asyncio.to_thread(_pending, dt.date.today())
            if len(pending) > 5:
                _log.info("BORME index: %d issues to download in the background", len(pending))
            async with httpx.AsyncClient(timeout=60, headers=_HEADERS) as client:
                for day in pending:
                    await _index_day(client, day)
                    await asyncio.sleep(_PAUSE)
            if len(pending) > 5:
                _log.info("BORME index: up to date")
            failing = False
        except (httpx.HTTPError, sqlite3.Error, OSError, ValueError) as e:
            if not failing:
                _log.warning("BORME index refresh failed, will retry: %s", e or type(e).__name__)
            failing = True
        await asyncio.sleep(600 if failing else 3600)


def _search(key: str) -> tuple[list[dict], list[str]]:
    """Entries of the company, newest first, or else a few names that start the same."""
    with closing(_connect()) as conn:
        rows = [dict(zip(("day", "doc", "num", "name"), r)) for r in conn.execute(
            "SELECT day, doc, num, name FROM acts WHERE key = ? ORDER BY day DESC, num DESC", (key,))]
        similar = [] if rows else [r[0] for r in conn.execute(
            "SELECT DISTINCT name FROM acts WHERE key >= ? AND key < ? LIMIT 5", (key + " ", key + "!"))]
    return rows, similar


# ── Entries ──────────────────────────────────────────────────────────────────

# Act kinds, by the heading that opens each block of an entry.
_HEADINGS = {
    "incorporation": r"Constitución",
    "insolvency": r"Situación concursal",
    "extinction": r"Extinción",
    "dissolution": r"Disolución",
    "reactivation": r"Reactivación",
    "sheet_closed": r"Cierre provisional hoja registral",
    "merger": r"Fusi[óo]n",
    "demerger": r"Escisión",
    "transformation": r"Transformación",
    "name_change": r"Cambio de denominación social",
    "address_change": r"Cambio de domicilio social",
    "purpose_change": r"(?:Cambio de|Ampliación del) objeto social",
    "capital_increase": r"Ampliación de capital",
    "capital_reduction": r"Reducción de capital",
    "sole_shareholder": r"Declaración de unipersonalidad",
    "bylaws": r"Modificaciones estatutarias",
    "appointments": r"(?:Nombramientos|Reelecciones)",
    "departures": r"(?:Ceses/Dimisiones|Revocaciones)",
}
_KINDS = {k: re.compile(rf"(?:^|\.\s+){p}\b") for k, p in _HEADINGS.items()}
_NEXT = r"(?=\.\s+(?:" + "|".join([*_HEADINGS.values(), "Otros conceptos", "Datos registrales", "Domicilio:", "Capital:"]) + r")|\s+Datos registrales|$)"
_PURPOSE = re.compile(r"(?:Objeto social:|(?:Cambio de|Ampliación del) objeto social\.)\s*(.+?)" + _NEXT, re.S)
_ADDRESS = re.compile(r"(?:\bDomicilio:|Cambio de domicilio social\.)\s*(.+?\([^()]*\))")
_NEW_NAME = re.compile(r"Cambio de denominación social\.\s*(.+?)" + _NEXT, re.S)
_CAPITAL = (re.compile(r"Resultante Suscrito:\s*([\d.]+(?:,\d+)?)\s*Euros"), re.compile(r"Constitución\..*?\bCapital:\s*([\d.]+(?:,\d+)?)\s*Euros", re.S))
_SHEET = re.compile(r",\s*H\s+([A-Z]{1,3})\s*(\d+)")
_REGISTERED = re.compile(r"I/A\s*[\w.]+\s*\(\s*(\d{1,2})\.(\d{1,2})\.(\d{2})\)")
_CNAE = re.compile(r"\bCNAE\b\D{0,20}(\d{2}\.?\d{2})\b", re.I)


def _find(pattern: re.Pattern, text: str, limit: int = 600) -> str | None:
    m = pattern.search(text)
    return " ".join(m.group(1).split()).strip(" .")[:limit] or None if m else None


def parse_entry(xml: str, num: int) -> dict | None:
    """One company's entry in a province's document; None if it isn't there."""
    m = re.search(rf'<p class="articulo">\s*{num}\s*-\s*(.*?)</p>\s*<p class="parrafo">(.*?)</p>', xml, re.S)
    if not m:
        return None
    name, text = html.unescape(m.group(1)).strip().rstrip("."), html.unescape(m.group(2)).strip()
    registry = re.search(r"<titulo>(.*?)</titulo>", xml, re.S)
    sheet, date = _SHEET.search(text), _REGISTERED.search(text)
    capital = next((c for p in _CAPITAL if (c := _find(p, text))), None)
    cnae = _CNAE.search(text)
    registered = None
    if date:
        d, mth, y = (int(x) for x in date.groups())
        try:
            registered = dt.date(2000 + y, mth, d).isoformat()
        except ValueError:
            pass
    return {
        "name": name,
        "registry": html.unescape(registry.group(1)).strip() if registry else None,
        "sheet": f"{sheet.group(1)} {sheet.group(2)}" if sheet else None,
        "registered": registered,
        "kinds": [k for k, p in _KINDS.items() if p.search(text)],
        "address": _find(_ADDRESS, text),
        "capital": float(capital.replace(".", "").replace(",", ".")) if capital else None,
        "purpose": _find(_PURPOSE, text),
        "cnae": cnae.group(1) if cnae else None,
        "new_name": _find(_NEW_NAME, text, 200),
    }


def _compact(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _entities(acts: list[dict], query: str) -> list[list[dict]]:
    """Acts grouped by company (the same name can be an SA in Madrid and an SL in Cádiz):
    first the one written exactly as asked, then public limited companies, then most acts."""
    groups: dict[str, list[dict]] = {}
    for a in acts:
        groups.setdefault(a["sheet"] or a["name"], []).append(a)
    is_sa = re.compile(r"\b(S\.?\s?A\.?(\s?U\.?)?|SOCIEDAD AN[OÓ]NIMA.*)$", re.I)
    return sorted(groups.values(), key=lambda g: (
        all(_compact(a["name"]) != _compact(query) for a in g), not is_sa.search(g[0]["name"]), -len(g)))


def _summary(acts: list[dict]) -> dict:
    """What the company's acts (newest first) say about it today."""
    latest = lambda f: next((a[f] for a in acts if a[f]), None)  # noqa: E731
    status = None
    for a in acts:
        if "reactivation" in a["kinds"]:
            break
        if "extinction" in a["kinds"] or "dissolution" in a["kinds"]:
            status = "extinct" if "extinction" in a["kinds"] else "dissolved"
            break
    nace = industry.nace(latest("cnae"))
    return {
        "name": acts[0]["new_name"] or acts[0]["name"],
        "registry": acts[0]["registry"],
        "sheet": acts[0]["sheet"],
        "status": status,
        "insolvency": next((a["published"] for a in acts if "insolvency" in a["kinds"]), None),
        "incorporated": next((a["registered"] or a["published"] for a in acts if "incorporation" in a["kinds"]), None),
        "address": latest("address"),
        "capital": latest("capital"),
        "purpose": latest("purpose"),
        "cnae": nace["code"] if nace else None,
        "cnae_label": nace["label"] if nace else None,
        "sector": nace["sector"] if nace else None,
    }


@memo.shared
async def lookup(indicator: str) -> dict:
    parsed = company.parse(indicator)
    query = parsed["name"] or parsed["label"]
    key = name_key(query)
    try:
        coverage = await asyncio.to_thread(_coverage)
        if not coverage:
            return {"error": {"code": "ServiceUnavailable",
                              "message": "The BORME index is still being downloaded, try again in a few minutes."}}
        rows, similar = await asyncio.to_thread(_search, key) if key else ([], [])
    except sqlite3.Error as e:
        _log.warning("BORME index unreadable: %s", e)
        return {"error": {"code": "InternalError", "message": "The local BORME index could not be read."}}
    base = {"query": query, "coverage": coverage}
    if not rows:
        return {"found": False, **base, "candidates": similar}

    docs = list(dict.fromkeys(r["doc"] for r in rows))[:_MAX_DOCS]
    gate = asyncio.Semaphore(4)

    async def fetch(client: httpx.AsyncClient, doc: str) -> str | dict:
        async with gate:
            try:
                r = await client.get(_XML, params={"id": doc})
            except httpx.RequestError as e:
                return company.request_error(e, _SOURCE)
        return company.http_error(r, _SOURCE) or r.text

    async with httpx.AsyncClient(timeout=25, headers=_HEADERS) as client:
        pages = dict(zip(docs, await asyncio.gather(*(fetch(client, d) for d in docs))))
    failed = [p for p in pages.values() if isinstance(p, dict)]
    if len(failed) == len(docs):
        return failed[0]

    acts = []
    for r in rows:
        page = pages.get(r["doc"])
        entry = parse_entry(page, r["num"]) if isinstance(page, str) else None
        if entry:
            acts.append({**entry, "published": r["day"], "link": f"{_HTML}?id={r['doc']}"})
    if not acts:
        return {"error": {"code": "InvalidResponse", "message": f"{_SOURCE} returned an invalid response."}}
    own, *others = _entities(acts, query)
    return {
        "found": True,
        **base,
        "exact": bool(parsed["name"]),
        "country": "ES",
        **_summary(own),
        "acts": [{k: a[k] for k in ("published", "registered", "kinds", "new_name", "link")} for a in own],
        # Entries of the index that were not read: older than the newest _MAX_DOCS documents, or failed.
        "acts_unread": len(rows) - len(acts),
        "others": [{"name": g[0]["name"], "registry": g[0]["registry"], "sheet": g[0]["sheet"], "acts": len(g)} for g in others][:10],
        "link": own[0]["link"],
    }


async def dispatch(indicator: str, type: str) -> dict:
    if type != "company":
        return {"error": {"code": "UnsupportedType", "message": f"{_SOURCE} does not support type '{type}'."}}
    return await lookup(indicator)
