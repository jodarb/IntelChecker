# Claude.md - INTELCHECKER

## 1. Project Overview
**INTELCHECKER** is an internal web application designed for the rapid triage and classification of Indicators of Compromise (IoCs) and Cyber Threat Intelligence (CTI) data. Analysts can input an indicator, select its type (or let the system automatically detect it), and receive a unified verdict alongside detailed technical context streamed in parallel from multiple external CTI sources.

### Key Features
* **Decoupled & Internal Architecture:** SPA design deployed within a local network/VPN environment.
* **Authentication & roles:** every page and API call requires a session. Three roles: `admin` (everything + edit weights + manage users), `analyst` (run lookups + read history, and share to a MISP unless turned off for that user), `reader` (read history only). See §7.
* **Asynchronous Processing:** Multi-threaded/asynchronous API requests that prevent thread blocking and resource starvation.
* **Real-Time Data Streaming:** Dynamic frontend components that render individual API responses immediately as they are streamed from the backend.
* **Near-stateless Operation:** Lookups are always executed in real time (no result caching); instead, `components/PreviousLookupGate.tsx` offers the latest History entry by any user within a window (`core/settings.py`, `settings.json`, edited in Admin → Lookups, `/settings`; 30 days by default) before a live lookup starts (links that must skip it pass `state={LIVE_RUN}`, `lib/rerun.ts`), and Bulk can show saved results instead of repeating recent lookups (`lib/previousLookup.ts`, `POST /history/latest`; tests: `backend/tests/latest_lookup_check.py`). The only persisted state lives in `backend/data/` (Docker volume): `history.db` (SQLite query history with frozen snapshots of every lookup, plus who ran it), `users.db` (users, roles, sessions, lookup tokens), `weights.json` (verdict weights/thresholds edited from the Admin page), `settings.json` (recent lookup window), `connectors.json` (API keys + MISP / OpenCTI instances edited from the Connectors page), `borme.db` (index of the Spanish register's gazette, rebuilt by itself if deleted), `logs/` (`app.log`, `auth.log`, `config.log`, `access.log`, see §7) and `feeds/` (last good download of the ransomware.live lists, the Tor exit list, the MISP galaxy threat actors and the SEC ticker list, `CachedFeed(persist=…)`, so a restart doesn't wait out its download limit).

---

## 2. Tech Stack

### Backend
* **Language/Framework:** Python 3.11+ using **FastAPI**.
* **Concurrency:** `asyncio` and `httpx` for non-blocking, asynchronous HTTP client requests.
* **Data Transmission:** One `POST /analyze/{engine}` request per source, fired in parallel by the frontend after `POST /lookup/start` (spends the lookup token, see §7), so each card renders as soon as its own response arrives (per-source streaming without SSE/WebSockets).

### Frontend
* **Framework:** Component-driven modern SPA built with **React 19** and **TypeScript**, bundled via **Vite**.
* **Styling:** **Tailwind CSS v4** (`@tailwindcss/vite`, no `tailwind.config.js`) configured with a clean, high-contrast dark theme optimized for SOC and Threat Intel operations.
* **UI Components:** **shadcn/ui** as the component library, providing accessible and composable primitives that integrate natively with Tailwind.
* **i18n (EN / ES):** every user-facing string goes through `useI18n()` (`frontend/src/i18n/`): `t('key')` / `tn('key', n)` for plurals, with inline markup (`**bold**`, `` `code` ``, `[link](/route)`) rendered by `rich()`. Dictionaries live in `i18n/messages/<area>.ts`, each exporting `{ en, es }` with `es` typed against `en`, so a missing translation is a compile error. The Docs page content is in `i18n/docs/{en,es}.ts`. Source data (raw JSON, tags, report titles) is never translated; backend error messages are translated by error code (`i18n/errors.ts`). The language selector lives in the header and is stored per browser (`localStorage`), defaulting to the browser language.
* **Branding:** Detective logo at `frontend/public/app-logo.png` (also `favicon.png`, `apple-touch-icon.png`, `docs/logo.png`). Header wordmark uses **Bebas Neue**, bundled locally via `@fontsource/bebas-neue` (no external font requests — the app must work on networks without internet); colors are the `.brand-*` classes in `index.css`.
* **Company logo (optional):** `logo-light.png` / `logo-dark.png` at the repo root (gitignored), one per theme (a single file serves both), shown in the header next to the brand by `Layout`. `src/lib/companyLogo.ts` resolves them at build time with `import.meta.glob`, so a missing file is not an error; the Dockerfile copies them with patterns (`logo-light.pn[g]`) for the same reason.

### Infrastructure
* **Containerisation:** The entire application is orchestrated via **Docker Compose**. Each service (backend, frontend) runs in its own container. The single entry point to spin up the full stack is `docker compose up`.

---

## 3. Architecture & Data Flow

1.  **User Input:** The analyst inputs an indicator via the UI and either explicitly selects its type (IP, URL, Domain, File Hash, ASN, Threat Actor, Vulnerability/CVE, Company) or chooses the **"Free Text"** option.
2.  **Ingestion & Validation (Backend):**
    * Typed inputs are routed directly to their respective API endpoint managers.
    * "Free Text" inputs trigger an internal parser/regex evaluation pipeline to dynamically classify the IoC type before routing.
3.  **Query Orchestration:** The backend initializes concurrent asynchronous workers to query the relevant endpoints of all configured threat intelligence providers simultaneously.
4.  **Response Streaming:** As soon as an individual API worker receives a payload, the backend serializes the JSON data and streams it to the frontend via the open connection. The frontend intercepts the specific event and updates the corresponding data card dynamically without affecting the rest of the view.
5.  **Error Handling:** If an individual API worker fails (timeout, HTTP error, missing credentials, rate limit, etc.), the backend must stream an error event for that specific source. The frontend renders the corresponding card in an error state, displaying the human-readable reason for the failure. Other cards are not affected. The error message must be actionable — it should indicate *why* it failed (e.g., "Invalid API key", "Rate limit exceeded", "Service unavailable") rather than a generic error.

---

## 4. Threat Intel Integrations (CTI Sources)
The backend manages API authentication using server-side credentials managed by admins on the **Connectors** page (`backend/app/core/connectors.py` → `backend/data/connectors.json`, mode 0600, in clear; `backend/.env` is a fallback — a key saved on Connectors wins). Services must read keys at call time with `connectors.secret("<ENV_NAME>")`, never as module constants, and a new key needs an entry in `CONNECTORS`. Every connector (key, keyless source, MISP / OpenCTI) needs its help text in `frontend/src/i18n/messages/connectorHelp.ts` (checked by `frontend/tests/connectorHelp.test.ts`). MISP and OpenCTI instances also live there, in one store keyed by kind (`connectors.instances(kind)`, `INSTANCE_KINDS`; `MISP_<N>_*` / `OPENCTI_<N>_*` in `.env` only until the first change of that kind from the UI), so the engine list is dynamic: use `registry.engines()` / `registry.is_connected()`, not a static dict. Instance engines are `misp_<N>` / `opencti_<N>` (prefix-matched in both verdict engines and `intelAggregates.ts`; `kind` in `/engines/status` picks the card). MISP instances also carry `risk_tags` (`[{tag, score}]`, `*` wildcard, case-insensitive): `services/misp.py` matches them against attribute and event tags and returns `RiskTags` in the payload, which both verdict engines read (highest of tag score / `to_ids` 9), so history keeps the list in force at lookup time. **Share destinations** (kind `share`, ids `share_<N>`, own Connectors section and `/connectors/share`) are the MISP servers that receive events: in the same store but not in `INSTANCE_KINDS`, so they are never engines nor have weights; their `fixed_tags` go on every event and their `tags` are the optional ones the analyst chooses from and their `tag_groups` (`[{name, required, tags}]`) the single-choice ones (at most one tag of each, exactly one if `required`; `MispTagGroupConflict` / `MispTagGroupRequired`), the only ones an event can carry (a tag in one place only: fixed > first group > optional), and their `distribution` is that of every event, not chosen in Share; `ids_required` forces `to_ids` on every attribute that can carry it (`_clean_event`; a tag in both lists is fixed), each `{tag, local}` (local = not synchronised by MISP; `/misp/targets` gives only the names). `services/misp_push.py` creates events in them (always unpublished; `/misp/*` endpoints; UUID chosen by the client so retries never duplicate; recorded in `history.db` → `misp_exports`) from the **Share** tab (`pages/SharePage.tsx`, `/share[?history=ids]`, rows built in `lib/mispEvent.ts`, whose types / categories must match `ATTRIBUTE_TYPES`, checked by `frontend/tests/mispEvent.test.ts`); `services/misp.py` returns our own uploads apart as `OwnAttribute`, unseen by both verdict engines. OpenCTI GraphQL documents live in `services/opencti_queries.py` (full + compat variants); validate them with `backend/tests/opencti_schema_check.py`. Engine capabilities (supported indicator types, required key) are declared in `backend/app/core/registry.py`; each source is a module in `backend/app/services/` and a card in `frontend/src/components/results/`, wired through `frontend/src/registry.tsx`, `summaryRegistry.ts` and `intelAggregates.ts` (tags, actors, first/last seen for the Summary). A source without its API key is reported as `MissingApiKey` and excluded from both scores.

Implemented sources: VirusTotal, AlienVault OTX, AbuseIPDB, abuse.ch (ThreatFox), URLhaus, MalwareBazaar, Shodan, IPinfo, RIPEstat, Tor Exit List, MITRE ATT&CK, URLScan, PhishTank, Recorded Future, Any.run, GreyNoise, Hybrid Analysis, Google Safe Browsing, TweetFeed, CrowdSec CTI, CIRCL hashlookup, RDAP, Tranco, Malpedia, Spamhaus, OpenPhish, YARAify, SSLBL, CIRCL Passive DNS, Certificate Transparency (`services/certs.py`: crt.sh, then Cert Spotter), Kaspersky OpenTIP, NVD, CISA KEV, VulnCheck KEV, EPSS, OSV (the `cve` sources with OTX and OpenCTI; CVE ids normalised by `backend/app/core/cve.py`), Wikidata, GLEIF, ransomware.live, Hudson Rock, Have I Been Pwned, GDELT, SEC EDGAR (`SEC_EDGAR_USER_AGENT`: the operator's contact, never filled in by us), Companies House, Annuaire des Entreprises, BORME (Spain, `services/borme.py`: local index of company names in `data/borme.db` filled in the background by `refresh_forever`, entries read live; directors' names deliberately not extracted; not used by the landscape) (national registries: official activity codes → sectors in `core/industry.py`; country names in `core/countries.py`), Threat landscape (`services/landscape.py`: most likely actors for the company's sector / country / presence countries — ransomware.live victims, MISP galaxy threat actors, MITRE ATT&CK descriptions, OpenCTI *targets*; profile from the registries, OpenCTI *Organization*, Wikidata and GLEIF in `_profile`; Wikidata / GLEIF / registry lookups are `@memo.shared` (`core/memo.py`: concurrent calls joined, good results kept 30 s) so the landscape reuses the cards' calls; sectors in `core/sectors.py`; merged with ransomware.live claims and RF links in `lib/landscape.ts` → `components/company/LikelyActors.tsx`; `GET /company/landscape` for a hand-picked sector / country), plus Recorded Future (the `company` sources: indicator `Name (domain, Q-id, LEI)` parsed by `backend/app/core/company.py`, searched from its own tab (`/companies` → `CompanySearchPage`, report `/companies/report` → `components/company/CompanyReport.tsx`, also used by `HistoryDetailPage`; tabs under the header via `Layout tab=…`; live lookups shared through `hooks/useLookup.ts`), entity picked from `GET /company/resolve`; domain-only sources return `NeedsDomain`, left out of Knowledge via `NOT_APPLICABLE_ERROR_CODES`), and N MISP and N OpenCTI instances (`MISP_<N>_*` env vars). `docs/connectors.md` is the source of truth for which types each one supports.

---

## 5. Verdict Engine
Implemented in `frontend/src/verdictEngine.ts` (`computeVerdict`) and mirrored line by line in `backend/app/core/verdict.py` (used by `POST /lookup`). **Any change to the logic must be made in both**, and `backend/tests/verdict_parity.py` (random fuzz comparing both engines; needs Node ≥ 23) must report 0 mismatches. Engine order/labels in `backend/app/core/registry.py` must match `frontend/src/registry.tsx`. It produces **two independent scores** plus a quadrant. Full user-facing explanation: `docs/user-guide.md`, `docs/admin.md` (Spanish: `docs/user-guide.es.md`, `docs/admin.es.md`) and the in-app Docs page (`/docs`, text in `frontend/src/i18n/docs/{en,es}.ts`) — keep all of them (both languages) in sync with any change to the logic.

* **Per-engine assessment:** each engine's result is normalized to an outcome — `hit` / `clean` / `context` / `no_data` / `excluded` — with a risk **subscore** (0–10, only for hit/clean) and a **depth of record** (0 / 0.5 / 1). "Not found" is `no_data`, never `clean`: absence of data is not a benign confirmation.
* **Knowledge (0–10):** `coverage = Σ(kw × depth) / Σ(kw of every counted source for the type)`, `knowledge = round(10 × min(1, coverage ÷ full_at))` with `full_at` = `scoring.knowledge_full_at` % (Admin, default 70, 10–100; 100 = no saturation). Sources still loading or with a persistent error (bad key…) count in the denominator with depth 0; sources that failed for a **transient** reason (`TRANSIENT_ERROR_CODES`: rate limit, timeout, network, HTTP/5xx, or the frontend couldn't reach the backend) are left out (`inTotal: false` in the contribution), and so are sources that can't evaluate the input (`NOT_APPLICABLE_ERROR_CODES`: `NeedsDomain`). Contributions store `knowledgeFullAt` so the matrix replays history with the value in force then (missing = 100).
* **Risk (0–10):** `round(Σ(rw × subscore) / Σ(rw))` over hit/clean sources only; `null` ("No data") if no source issued a verdict.
* **Quadrants** (`frontend/src/quadrants.ts`; CVE lookups use their own wording, `quadrant.cve.*`, via `quadrantLabel(q, t, type)`): confirmed_malicious, isolated_signal, known_benign (requires ≥1 explicit clean verdict and no single source ≥ risk threshold), known_low_signals, known_no_verdict, unknown. Default thresholds: knowledge 4, risk 5.
* **Weights:** defaults in `backend/app/core/weights.py`, editable from the Admin page (`GET/PUT /weights`, `POST /weights/reset`), persisted to `backend/data/weights.json`. Supports per-type knowledge overrides. MISP initial weights come from `MISP_<N>_WEIGHT` / `MISP_<N>_KNOWLEDGE_WEIGHT`.
* **Matrix view:** `frontend/src/trajectory.ts` replays the verdict source by source from (0, 0) for `MatrixModal.tsx`, using only the saved contributions so it works for history entries too.
* **Threat actors:** no Risk/quadrant shown. `components/actor/ActorReport.tsx` (live in `ResultsPage`, history in `HistoryDetailPage`) renders a Summary (name, alias tags + per-source alias table, the description of the highest Knowledge-weight source (others behind a button), an Activity + Knowledge box on the right, field: value rows — type, MITRE code, country, sites (leak sites, one per address with its sources), active since, lineage, victims (+ full victims table from ransomware.live `victims`), identified by — each value with its sources, most targeted sectors / countries, and TTPs / Arsenal / CVEs / IOCs / Reports buttons opening filterable tables exported to CSV / JSON) above the per-source cards, from `frontend/src/actorProfile.ts` (`types` normalises each source's wording; `descriptions` merges identical texts), which first identifies the actor each source matched (`identify`, grouped by shared names: status confirmed / single / persona / conflict / none; only the main group feeds the report; suggestions from `/actor/resolve`), and **Activity** from `frontend/src/actorActivity.ts` (active ≤ 90 d / recent ≤ 365 d / dormant; ransomware.live victims, OpenCTI last_seen + reports, OTX pulses filtered by `relevantPulses`, RF Threat Map log). Display only, not part of the verdict (no parity needed); history replays activity from the entry timestamp. OpenCTI actors use `ACTOR_CONTEXT` (300 relationships).
* **Companies are not scored**: `computeVerdict` / `compute_verdict` return an empty verdict for `company` (no Risk, Knowledge or quadrant); `POST /history` and `POST /lookup` store / return nulls; Admin hides company-only sources. Per-source assessments still order the company report's cards.
* History entries store `score`, `knowledge_score`, `quadrant` and contributions at save time; they are never recomputed.

---

## 6. Development Instructions for the AI Assistant

### Directory Structure
```text
intelchecker/
├── backend/
│   ├── app/
│   │   ├── main.py            # FastAPI app: /auth/*, /users (+tokens, +quota), /quota, /lookup/start, /connectors (keys, misp, opencti), /lookup, /analyze/{engine}, /company/resolve, /actor/resolve, /engines/status, /history, /weights, /mitre/aliases, /cve/kev, /company/landscape, /misp/* (event uploads), /logs
│   │   ├── core/
│   │   │   ├── config.py      # Environment variables (.env), MISP instances from .env
│   │   │   ├── connectors.py  # API keys + MISP instances store (Connectors page, admin)
│   │   │   ├── registry.py    # Engine capabilities (types supported, required key)
│   │   │   ├── weights.py     # Default verdict weights/thresholds + persistence
│   │   │   ├── auth.py        # Users, roles, sessions, API tokens, FastAPI permission dependencies
│   │   │   ├── settings.py    # General settings edited in Admin → Lookups (recent lookup notice)
│   │   │   ├── quota.py       # Lookup tokens (how many lookups each analyst can run)
│   │   │   ├── verdict.py     # Python mirror of verdictEngine.ts (POST /lookup)
│   │   │   ├── domains.py     # Hostname → registered domain (bundled Public Suffix List, offline)
│   │   │   ├── feeds.py       # Downloaded lists cached in memory (SSLBL, OpenPhish, ASN-DROP, CISA KEV, ransomware.live)
│   │   │   ├── cve.py         # CVE identifier normalisation (NVD, CISA KEV, EPSS)
│   │   │   ├── company.py     # Company indicator format, name matching, Wikidata helpers, /company/resolve
│   │   │   ├── actor.py       # Threat actor candidates (fuzzy over MITRE + ransomware.live, Malpedia + RF search), /actor/resolve
│   │   │   ├── sectors.py     # The landscape's 12 sectors (ransomware.live categories) + free-text classifier
│   │   │   ├── industry.py    # NACE / NAF / UK SIC 2007 and US SIC codes → sectors
│   │   │   ├── countries.py   # ISO country names and variants, offline (name ↔ code)
│   │   │   ├── logs.py        # app.log / auth.log (audit) / config.log (admin changes) / access.log (Apache combined) + access middleware
│   │   │   ├── logreader.py   # Reads the logs back for Admin → Logs (newest first, filters, path-checked)
│   │   │   ├── memo.py        # @shared: joins concurrent identical calls (landscape ↔ company cards)
│   │   │   └── db.py          # SQLite query history
│   │   └── services/          # One async httpx client module per CTI source
│   ├── data/                  # history.db, users.db, weights.json, connectors.json (Docker volume, gitignored)
│   ├── Dockerfile
│   ├── .env.example
│   └── requirements.txt
├── frontend/
│   ├── public/                # app-logo.png, favicons, logos/ (source logos)
│   ├── src/
│   │   ├── components/        # Layout, EngineStatusPanel, results/ (per-source cards, Summary, modals)
│   │   ├── auth/              # AuthProvider, AuthGate, useAuth (role/permission checks)
│   │   ├── lib/api.ts         # apiFetch/apiJson: every backend call (detects expired sessions)
│   │   ├── pages/             # Home + Results (artifacts), CompanySearch + CompanyReport (companies), History, HistoryDetail, Admin (weights + logs tabs), Users + Connectors (admin only), Account, Login, Docs
│   │   ├── hooks/             # useEngines (engines context), useVerdictWeights, useEngineToggles, useTheme, useFetchJson, useMitreAliases, useLookup
│   │   ├── i18n/              # EN/ES: provider, useI18n, rich(), messages/<area>.ts, docs/{en,es}.ts
│   │   ├── verdictEngine.ts   # Two-score verdict
│   │   ├── trajectory.ts      # Matrix view replay
│   │   ├── quadrants.ts       # Quadrant/outcome labels
│   │   ├── registry.tsx       # Frontend engine registry
│   │   ├── intelAggregates.ts # Summary aggregates (tags/families, actors, first/last seen, flagged-by)
│   │   └── summaryRegistry.ts # Summary field extractors
│   ├── Dockerfile             # Build → nginx (proxies /api to backend)
│   └── package.json
├── docs/                      # user-guide(.es).md, admin(.es).md, connectors.md, api.md, sources.md, development.md, logo.png, screenshot.png
├── docker-compose.yml
└── .env.example               # FRONTEND_PORT / BACKEND_PORT
```

---

## 7. Authentication & Roles
* **Backend** (`backend/app/core/auth.py`): users + sessions in `backend/data/users.db`, scrypt password hashes (stdlib), opaque session token in an HttpOnly `SameSite=Strict` cookie (`intelchecker_session`), only its SHA-256 stored. Server-side sessions, so disabling a user or resetting a password revokes them at once.
* **Permissions:** `PERMISSIONS` maps role → `history:read` / `analyze` / `share` / `admin`; `auth.permissions(user)` is what a user really has (an analyst only keeps `share` with `users.can_share`, set per user on the Users page, on by default). Endpoints declare them via `auth.require(...)` in `main.py`: `/analyze/*`, `/company/resolve`, `/company/landscape`, `/actor/resolve`, and `POST /history` need `analyze`; `/misp/targets`, `/misp/check` (every event of the MISP), `/misp/uploaded` (only ours, from `misp_exports`), `POST /misp/events` and `/misp/events/{id}/publish` need `share`; `GET /history*`, `POST /history/latest`, `GET /misp/events` and `GET /cve/kev` (the actor's CVE table crossed with CISA KEV, live and history) need `history:read`; `PUT /weights`, `POST /weights/reset`, `/quota/policy`, `/settings`, `/users*`, `/connectors*` and `/logs*` need `admin` (the `…/reveal` endpoints that return a stored key additionally require a browser session, never an API token, and log every reveal); `/engines/status`, `GET /weights`, `GET /quota`, `/mitre/aliases` need any signed-in user. **Every new endpoint must declare one.**
* **Bootstrap:** on first start with no users, an admin is created from `ADMIN_USERNAME` / `ADMIN_PASSWORD`, defaulting to `admin` / `admin` (not forced to change; `/auth/me` returns `default_password: true` and the header shows a warning until it is changed). Admin-set passwords are temporary (`must_change_password`): `current_user` rejects them with `PasswordChangeRequired` until `/auth/password` is called.
* **Safeguards:** at least one active admin always remains; admins can't change their own role, disable or delete themselves. Login is throttled per username (5 failures / 15 min).
* **API tokens:** `api_tokens` table in `users.db`, created/revoked by admins (`/users/{id}/tokens`), sent as `Authorization: Bearer ick_…`, stored as SHA-256. `session_user` accepts a token or the cookie (`user["auth"]` = `token`/`session`); a token acts as its user with the current role, ignores `must_change_password`, and can't change the password (`browser_session_user`). `POST /lookup` (analyze) runs every source + the Python verdict and saves to history with `via='api'`. Usage doc: `docs/api.md`.
* **Lookup tokens** (`backend/app/core/quota.py`, tables in `users.db`; in the code `quota`, never `token`, which means API token): one per lookup, UI and API from the same account, only for analysts (`is_metered`; admins have no limit). The UI spends it in `POST /lookup/start`, whose `lookup_id` every `/analyze/{engine}` carries (without it each `/analyze` costs one); `POST /lookup` spends one (bulk = one per artifact). **A new endpoint that runs a lookup must call `quota.spend`.** General policy + optional per-user one (`amount`, `period_hours`, `carry_hours`), edited on the Users page (`components/admin/QuotaSettings.tsx`); spent carried → current period → extra (admin grants and `share_reward` per event shared, no expiry). Renewal is lazy (`_settle`, called before any policy change so it never applies backwards). `useQuota()` holds the balance: call `refresh()` after spending or earning. Tests: `backend/tests/quota_check.py`.
* **Logs** (`backend/app/core/logs.py`, `logs.setup()` at the top of `main.py`): `backend/data/logs/` (`LOG_DIR`), rotated at midnight, `LOG_RETENTION_DAYS` (90). `app.log` = root logger (+ stderr; use `logging.getLogger(__name__)`); `auth.log` = security audit via `logs.audit("event", level, key=value…)` — the client IP is added from a contextvar, values are escaped; **log every new auth action there and never a password, key or full token**; `config.log` = admin configuration changes via `logs.config_change(...)` (`logs.diff(before, after)` for `old->new` values) — **every new admin endpoint that changes configuration must log there**; `access.log` = `AccessLogMiddleware`, Apache Combined + µs, user taken from `request.scope[logs.SCOPE_USER]` (set by `session_user`). Client IP = `X-Real-IP` from nginx. Admins read them on **Admin → Logs** (`components/admin/LogsViewer.tsx`, `/admin?section=logs`) through `GET /logs` / `GET /logs/{name}` (`core/logreader.py`: reads files backwards, filters `q` / `level` / `status` / `event` on the server; a new log or event format needs its parser there and its columns in `LogsViewer`).
* **Frontend:** `AuthGate` (in `main.tsx`) shows Login / forced password change before anything else mounts; routes are wrapped with `<Allowed permission=…>` in `App.tsx`; use `useAuth().can(...)` to hide actions. All backend calls go through `lib/api.ts` (`apiFetch`/`apiJson`) so a 401 signs the UI out. Auth error codes are translated via `authError.<code>` keys (`i18n/messages/auth.ts`).

