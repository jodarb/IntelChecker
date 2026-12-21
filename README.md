<div align="center">

<img src="docs/logo.png" alt="IntelChecker logo" width="240" />

# IntelChecker

### One indicator in. One explainable verdict out.

**IntelChecker queries every threat intelligence source you enable in parallel and turns their answers into a single, traceable verdict, in seconds.**
Built for SOC analysts and CTI teams who triage IPs, domains, URLs, hashes, ASNs, threat actors, CVEs and companies all day.

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=flat-square&logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-6-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind-4-06B6D4?style=flat-square&logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![Vite](https://img.shields.io/badge/Vite-8-646CFF?style=flat-square&logo=vite&logoColor=white)](https://vitejs.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)

</div>

<img src="docs/screenshot.png" alt="IntelChecker threat actor report" width="100%" />

## Why IntelChecker

Triage a suspicious IP the usual way and you end up with ten browser tabs, ten different scoring scales and a gut feeling. Worse, "not found" quietly reads as "clean".

IntelChecker replaces that routine with **one search**:

- **Every source at once.** VirusTotal, Kaspersky OpenTIP, AbuseIPDB, OTX, abuse.ch, Shodan, GreyNoise, Recorded Future, your own **MISP** and **OpenCTI** servers, and more, all queried in parallel. Each result card appears the moment its source answers.
- **A verdict you can defend.** Two independent scores tell apart *"we know a lot and it's bad"* and *"one feed says it's bad, and nobody else has heard of it"*. Every number can be traced back to the source and the field it came from.
- **Absence of data is never a clean bill of health.** A source with no record lowers confidence. It never lowers risk.
- **Yours to run.** Self-hosted with Docker Compose, built for internal networks and VPNs. API keys and history stay on your server. Lookups only go to the sources you leave enabled.

## How it works

```
  ┌───────────────┐     ┌────────────────────────────────┐     ┌─────────────────────────────┐
  │  Indicator    │ ──▶ │  Every source queried in       │ ──▶ │  Knowledge 0–10             │
  │  IP · domain  │     │  parallel, each normalised to  │     │  Risk      0–10             │
  │  URL · hash   │     │  hit / clean / context /       │     │  ─────────────────────────  │
  │  ASN · actor  │     │  no data, plus a depth of      │     │  Quadrant: Confirmed ·      │
  │  CVE · company│     │  record                        │     │  Isolated signal · Benign … │
  └───────────────┘     └────────────────────────────────┘     └─────────────────────────────┘
```

| Score | Question it answers | How |
|---|---|---|
| 🧠 **Knowledge** | *How much does the intel world know about this?* | Weighted share of the sources that have a record, rich or basic |
| 🔥 **Risk** | *Of the sources that issued a verdict, how bad is it?* | Weighted average of their 0–10 subscores, ignoring "no data" |

Together they place the indicator in a **quadrant** (default thresholds: Knowledge 4, Risk 5, editable in Admin):

```
 Risk
  10 ▲
     │ ┌─────────────────────────────┬─────────────────────────────┐
     │ │  Isolated signal · Verify   │  Malicious · Confirmed      │
     │ │  High risk, but few         │  High risk and well known:  │
     │ │  sources know it            │  act on it                  │
   5 ┤ ├─────────────────────────────┼─────────────────────────────┤
     │ │  Unknown                    │  Known · Benign             │
     │ │  Too little data to         │  Known · Low-level signals  │
     │ │  say anything               │  Known · No risk verdict    │
     │ └─────────────────────────────┴─────────────────────────────┘
   0 └───────────────────────────────┴──────────────────────────────▶ Knowledge
     0                               4                            10
```

The lower-right quadrant splits three ways. *Benign* needs at least one explicit clean verdict and no single source at high risk. *Low-level signals* means sources did flag it, but too weakly to add up to high risk. *No risk verdict* means sources only have context. Neither of the last two is a clean bill of health.

For CVEs the quadrants are worded as exploitation risk. Companies are not scored: their lookup only gathers information. Threat actors have no Risk score: their report shows Activity next to Knowledge. Weights and thresholds are tunable per source from the Admin page. The full formulas are in the [user guide](docs/user-guide.md).

## ✨ Features

| | |
|---|---|
| ⚡ **Real-time, parallel** | One request per source, fired at once; a slow or failing source never blocks the others, and its card says *why* it failed (bad key, rate limit, timeout…) |
| 🎯 **Two-score verdict** | Knowledge × Risk → quadrant, computed identically in the browser and in the API |
| 📊 **Cross-source Summary** | Who flagged it, malware families (aliases merged), threat actor relations, campaigns, first / last seen, GeoIP · ASN · ISP, CVSS · KEV · EPSS, each value traceable to its source |
| 🗺️ **Explainable** | The matrix view replays, source by source, how each answer moved both scores; *How is this calculated?* lists every contribution |
| 🏢 **Your own intel** | Any number of **MISP** and **OpenCTI** instances (partners, ISACs, internal), with TLS / mTLS, added at runtime from the UI |
| 🐞 **Vulnerabilities** | CVE lookups across NVD, CISA KEV, VulnCheck KEV, EPSS, OSV, Exploit-DB, Metasploit, PoC-in-GitHub, OTX and OpenCTI: severity, fixed versions, exploitation probability, known exploitation, public exploit code |
| 🎭 **Threat actors** | Its own search tab, tolerant of misspellings (`Gentleman` → *The Gentlemen*). One profile merged from every actor source: aliases, activity (active / recent / dormant), targeted sectors and countries, and exportable tables of TTPs, arsenal, CVEs, IOCs, reports and victims, every value with its source |
| 🏭 **Companies** | Its own search tab and report: sector, countries and subsidiaries from Wikidata, GLEIF and national company registers; ransomware leak-site claims, infostealer infections, public breaches and incident news; and the threat actors most likely to target it |
| 🔌 **API** | `POST /lookup` with per-user tokens: every source plus the same verdict in one call, logged in History, ready for SOAR / scripts |
| 🔐 **Access control** | Sign-in required; Admin · Analyst · Reader roles; server-side sessions; lookup tokens per analyst, with their own amount and renewal; keys managed and tested from the **Connectors** page |
| 🕓 **History** | Every lookup is stored with a frozen snapshot of every source's answer; recurring indicators are flagged |
| 🌐 **EN / ES** | Full interface and in-app docs in English and Spanish |

## 🔎 Sources

Many sources work with no API key at all, and most others have a free tier.

| Category | Sources |
|---|---|
| **Reputation & detections** | VirusTotal · Kaspersky OpenTIP · AbuseIPDB · AlienVault OTX · Recorded Future · CrowdSec CTI · GreyNoise · Spamhaus · Google Safe Browsing |
| **Malware & IOC feeds** | ThreatFox · URLhaus · MalwareBazaar · YARAify · SSLBL · Feodo Tracker · OpenPhish · PhishTank · TweetFeed |
| **Sandboxes** | ANY.RUN · Hybrid Analysis · Triage · urlscan.io |
| **Infrastructure context** | Shodan · IPinfo · ipapi.is · Spur · RIPEstat · Tor exit nodes · RDAP · Tranco · Certificate Transparency · CIRCL Passive DNS · CIRCL hashlookup |
| **Threat actors** | MITRE ATT&CK · Malpedia · Recorded Future · OTX · OpenCTI · ransomware.live · Picus |
| **Vulnerabilities** | NVD · CISA KEV · VulnCheck KEV · EPSS · OSV · Exploit-DB · Metasploit · PoC-in-GitHub · OTX · OpenCTI · Picus |
| **Companies** | Wikidata · GLEIF · ransomware.live · Hudson Rock · Have I Been Pwned · GDELT · SEC EDGAR · Companies House · Annuaire des Entreprises · BORME · Recorded Future |
| **Your platforms** | MISP (N instances) · OpenCTI (N instances, 6.0+) |

**[docs/connectors.md](docs/connectors.md)** has the full table: which indicator types each source supports, the credential it needs and its limitations.

Per-source notes (passive lookups, shared keys, limits, MISP / OpenCTI multi-instance and mTLS) are in [docs/sources.md](docs/sources.md).

## 🚀 Getting started

All you need is Docker + Docker Compose. No API key is mandatory: sources without one show as *Not configured*, and the keyless ones work out of the box.

```bash
git clone https://github.com/jodarb/IntelChecker.git
cd IntelChecker

cp backend/.env.example backend/.env     # required: initial admin, session settings
cp .env.example .env                     # optional: change FRONTEND_PORT / BACKEND_PORT

docker compose up --build -d
```

`backend/.env` must exist even if you leave it as copied: `docker-compose.yml` loads it into the backend and Compose refuses to start without it. The root `.env` only sets the host ports and can be skipped.

1. Open `http://<host>:8080` (or your `FRONTEND_PORT`) and sign in. On first start the backend creates the admin **`admin` / `admin`**, and a warning stays visible until you change that password. Do it before going to production, or set `ADMIN_USERNAME` / `ADMIN_PASSWORD` in `backend/.env` beforehand.
2. Go to **Connectors**: paste your API keys, add your MISP / OpenCTI instances and press **Test** on each one.
3. Search your first indicator from the home page.

Users, connectors, weights and thresholds are all managed from the UI. History, users, connectors, weights and logs (`app.log`, `auth.log`, `config.log`, `access.log`) persist in the `backend/data/` volume.

**Add your company logo (optional)**

1. Save it in the repository root, one file per theme:

   | File | Used in |
   |---|---|
   | `logo-light.png` | Light theme: a logo with dark lettering |
   | `logo-dark.png` | Dark theme: a logo with white or light lettering |

2. **Rebuild the frontend.** The logo is bundled into the app at build time, so copying the file or restarting the container is not enough:

   ```bash
   docker compose up --build -d frontend
   ```

3. Reload the page in the browser.

It shows in the header, next to the IntelChecker brand. With only one of the files, that one is used in both themes; with neither, nothing is shown. To change or remove a logo, replace or delete its file and rebuild the frontend again. PNGs with a transparent background and little empty margin work best. Both files are gitignored, so updates don't touch them.

**Update to a new version**

```bash
git pull
docker compose up --build -d
```

If a container still serves old code, rebuild without cache: `docker compose build --no-cache && docker compose up -d`.

`backend/.env` and `backend/data/` (history, users, connectors and saved weights) are not touched by an update.

## 🔑 API keys

Admins manage every key from the **Connectors** page: set, replace, remove and **Test** a key, and add or edit MISP and OpenCTI instances, with no restart. Keys are stored in `backend/data/connectors.json`, with permissions 0600 and in clear like `.env`, so protect the volume and its backups. Each key is listed by its last four characters; an admin can reveal one on demand, and every reveal is logged.

Every key also works as a variable in `backend/.env` as a fallback; a key saved on Connectors wins. `MISP_<N>_*` / `OPENCTI_<N>_*` instances in `.env` are used until the first MISP / OpenCTI change on Connectors, which copies them over. The variable name of every key, and where to get it, is in [docs/connectors.md](docs/connectors.md).

## 🕵️ What leaves your network

Lookups are passive: IntelChecker only searches what each source already has, and never submits a file, URL or sample for analysis or scanning. The indicator itself is still sent to every enabled source, so the provider sees what you looked up. Admins choose which sources are configured on **Connectors**, and analysts can switch any of them off in their browser from the source list under the search box. For sensitive investigations, leave only your own MISP / OpenCTI instances and the sources you trust enabled. Details: [docs/sources.md](docs/sources.md#passive-lookups-nothing-is-submitted).

## 🧱 Under the hood

| Layer | Stack |
|---|---|
| Backend | Python 3.11+ · FastAPI · `asyncio` + `httpx` (one non-blocking client per source) · SQLite |
| Frontend | React 19 · TypeScript · Vite · Tailwind CSS v4 · shadcn/ui |
| Delivery | Docker Compose: nginx serves the SPA and proxies `/api` to the backend; works on networks without internet access to CDNs (fonts and assets bundled) |
| Verdict | One engine in TypeScript (UI) and a line-by-line Python mirror (API), kept identical by a randomised parity test |

## 📚 Documentation

| Document | Contents |
|---|---|
| [docs/user-guide.md](docs/user-guide.md) · [ES](docs/user-guide.es.md) | Reading a lookup: Knowledge / Risk formulas, quadrants, Summary, matrix, history and search frequency |
| [docs/admin.md](docs/admin.md) · [ES](docs/admin.es.md) | Users and roles, Connectors, every Admin setting and its effect, default weights, per-source scoring rules |
| [docs/api.md](docs/api.md) | API tokens, `POST /lookup` and the other endpoints, with curl / Python examples |
| [docs/connectors.md](docs/connectors.md) | Every source: indicator types supported, credential (variable name, where to get it), limitations |
| [docs/sources.md](docs/sources.md) | Notes on each integration, MISP / OpenCTI multi-instance and mutual TLS |
| [docs/development.md](docs/development.md) | Running without Docker, configuration files, project structure, architecture, tests |

The same user and admin guidance is built into the app (header → **Docs**) and shows the live weights of your deployment.

## 📄 License

[MIT](LICENSE)

---

<div align="center">
<sub>Built for internal SOC and CTI operations · Self-hosted · Admin / Analyst / Reader roles</sub>
</div>
