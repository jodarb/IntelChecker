# Admin page — users, verdict weights, thresholds and logs

*Español: [admin.es.md](admin.es.md)*

The **Admin** page (header → **Admin**, or `/admin`) has two tabs: **Verdict weights**, described here, and **Logs** ([§ Logs](#logs)). The weights control how IntelChecker turns the raw answers of each CTI source into the two scores shown on every lookup — the **Knowledge Score** and the **Risk Score** — and into the **quadrant** label shown under them.

Nothing on this page changes *which* sources are queried or *what* they return. It only changes how much each answer counts.

> **Admins only.** The Admin page and the weights API are restricted to users with the **Admin** role. See [§ 0](#0-users-and-roles) for user management.

---

## 0. Users and roles

Every page and API call requires signing in. There are three roles:

| Role | Run lookups | Browse History | Share to a MISP | Edit weights · manage users |
|---|:-:|:-:|:-:|:-:|
| **Admin** | ✅ | ✅ | ✅ | ✅ |
| **Analyst** | ✅ | ✅ | per user | — |
| **Reader** | — | ✅ | — | — |

Readers don't see the home page search: they land on History. Every new History entry records the user who ran it.

**First admin.** On the very first start (no users yet) the backend creates an admin from `ADMIN_USERNAME` / `ADMIN_PASSWORD` in `backend/.env` (username defaults to `admin`). If `ADMIN_PASSWORD` is empty, the password is **`admin`**, so a fresh deployment signs in with `admin` / `admin`. It isn't forced to change, but a warning is shown on every page until the password is changed (**My account**) — do it before going to production. Those variables are ignored once any user exists.

**Users** page (header → **Users**, or `/users` — only visible to admins):

- **Search** — the box above the list filters the users by name as you type, ignoring case and accents.
- **Create user** — username, temporary password (≥ 8 characters) and role. The user must choose their own password on first sign-in.
- **Role** — change it from the drop-down; it applies on the user's next request.
- **Can share IOCs** — analysts only, on by default: whether that user can create events in a MISP. Without it they don't see the Share tab or the *Upload to MISP* buttons, and their API tokens can't upload either. It applies on the user's next request; History still shows them what was uploaded.
- **Global checker** — analysts only, off by default: the user can check in **every** Check group (customers, networks, infrastructures) and its tools, including the ones created later, without being added to each group, and reads every check in its history. In each group they are left out of the member list and kept in a separate one, hidden behind **Show global checkers**. Turning it off leaves only the groups they are a member of.
- **Reset password** (key icon) — sets a new temporary password and signs the user out everywhere.
- **Disable / Enable** (power icon) — a disabled user can't sign in and is signed out immediately. Their history stays.
- **Delete** — removes the account; their past lookups stay in History with their name.
- Safeguards: there is always at least one active admin, and you can't change your own role, disable or delete yourself.

- **API tokens** (key-card button, with the number of active tokens) — create a token for scripts and integrations (name + expiry), list the user's tokens with their last use, and revoke them. The full token is shown **once**. A token acts as its user with the user's current role and stops working if the user is disabled or deleted; resetting the password doesn't revoke it. Usage: [api.md](api.md).
- **Lookup tokens** (coin button, with the tokens the user has left; `∞` for admins) — that user's balance, settings of their own and extra tokens. See [Lookup tokens](#lookup-tokens).

Any user can change their own password from **My account** (their name in the header); doing so signs out their other sessions.

**Sessions** last `SESSION_TTL_HOURS` (default 12) and live in an HttpOnly, SameSite=Strict cookie. When serving over HTTPS set `SESSION_COOKIE_SECURE=true`. After 5 failed sign-ins in 15 minutes an account rejects further attempts until the window passes. Users, password hashes (scrypt) and sessions are stored in `backend/data/users.db`.

**Locked out?** If no admin can sign in, stop the stack, delete `backend/data/users.db` (history, weights and connectors are untouched; users, sessions and API tokens are lost) and start it again: the first-admin bootstrap runs again.

### Lookup tokens

Lookup tokens limit how many lookups each analyst can run. They are not API tokens, which are credentials.

- **What costs a token** — one lookup of any type, whatever the number of sources: from the results page, `POST /lookup`, or a direct `POST /analyze/{engine}`. **Bulk** costs one per artifact, except those shown from History. UI and API share the same account. Suggesting actors or companies while searching, changing the sector or country in a company report, opening the result offered when an indicator was looked up recently, History and Share are free.
- **Who has them** — analysts. **Admins have no limit**, and readers don't run lookups.
- **General settings** (Users page, **Lookup tokens** box) — how many tokens, how often they renew, whether unused ones are kept and for how long after their period ends, and how many are earned per event shared to a MISP. The initial values are 20 a day, not kept, and 1 per shared event.
- **One user** (coin button in their row) — **Save for this user** gives them their own amount, period and carry-over, e.g. 100 every 72 hours; **Use the general settings** goes back. The tokens per shared event are the same for everyone.
- **Extra tokens** (same place) — **Add** gives that user tokens at any time. These, and the ones earned by sharing, never expire.
- **Order** — the ones kept from past periods are spent first, then those of the current period, then the extra ones.
- **Renewal** — periods start at 00:00 UTC of the day the user got that period length: a daily quota renews at midnight UTC.
- **Changes apply at once**, without giving or taking tokens for past periods. What was already spent in the current period still counts: a user who spent 15 of 20 and goes up to 100 has 85 left. Turning carry-over off drops the kept ones.

A user without tokens sees when they renew instead of the results; nothing is queried or saved to History. API clients get a `429 NoTokensLeft`. The balances are stored in `backend/data/users.db`, and the changes in `config.log`.

### Recent lookups

**Admin → Lookups** sets when the results page offers a saved result before running a lookup ([user guide](user-guide.md#recent-lookups)):

- **Offer the saved result of recent lookups** — on by default. Off, every lookup runs directly.
- **Offer those of the last** — how old the lookup can be, whoever ran it: 30 days by default, from 1 hour to 365 days.
- **Recommend opening it up to** — up to this age the highlighted button opens the saved result; from then on, it is the live lookup. 24 hours by default.

Changes apply at once and are logged in `config.log`. They are stored in `backend/data/settings.json`. The **Bulk** option has its own window, chosen in each batch, and `POST /lookup` always runs live.

### Connectors (API keys, MISP and OpenCTI)

**Connectors** page (header → **Connectors**, or `/connectors` — only visible to admins):

- **Layout** — one table per section (API keys, MISP, OpenCTI, Share) with the columns *Source · Status · Key · Actions*, filter tabs with counts (**All / Configured / Not configured / Keyless**) and **Test all**, which tests every testable connector in view after confirming how many real requests it will send. Each row has two fixed action columns: the key (**Set key** or **Replace key**; **Complete** or **Edit** for an instance) and **Test**. The editor opens under the row with the `.env` variable name, a **Get a key** link and **Remove** (or **Delete** for an instance). The editor shows two fields: **Current key** (masked, the eye reveals it) and **New key**. Test results also open under the row.
- **API keys** — one row per key, with the types it supports or the sources it powers (the abuse.ch key serves ThreatFox, URLhaus, MalwareBazaar and YARAify). **Set key / Replace** saves it; **Remove** deletes the value saved here. Status: *Configured* (saved here), *From .env* (only in `backend/.env`) or *Not configured*. A key saved here wins over `.env`; removing it falls back to the `.env` value, if any. **SEC EDGAR** is not a secret: the SEC asks every client to name itself, so its row takes your organisation and a contact email (`Acme SOC soc@acme.com`), sent only to sec.gov in the User-Agent; until it is set the source stays off.
- **Required or optional key** — the box at the top lists the required keys still missing and the sources that work without one; each row says *Key required* or *Key optional*. An optional key that isn't set shows as *Works without key* and is counted under **Keyless**, not under **Not configured**. The **?** next to each connector explains what it gives, what its key is for and its limits.
- **MISP instances** — **Add instance** (name, URL, API key, *Verify TLS certificate*, optional mTLS client certificate / key chosen from the files in `backend/certs/`, and **Risk tags**: MISP tags with the risk, 1–10, the source reports when the matching attribute or its event carries them; `*` = any text), **Edit** (leave the key empty to keep it) and **Delete**, inside the editor. Each instance is its own source; set its weights on the Admin page (new ones start at 0 / 9). Instances from `MISP_<N>_*` in `.env` are shown until the first MISP change here, which copies them over; from then on those variables are ignored.
- **Share · upload to MISP** — a section of its own for the MISP that receives the events created in the [Share tab](user-guide.md#sharing-artifacts-misp). It is independent from the MISP instances: it isn't queried as a source and has no weights, so a server used for both is added in both sections. **Add destination** takes the same connection fields (name, URL, API key, TLS, mTLS) plus the **Distribution** of its events (users can't change it), the default threat level, the **Fixed tags** (every event carries them; analysts see them but can't remove them), the **Optional tags** (the ones analysts can choose from; none are applied on their own), the **Single-choice groups** (each with a name shown to analysts and at least two tags, of which they can choose only one — e.g. `tlp:clear` / `tlp:green` / `tlp:amber` / `tlp:red`; a group marked **Required** must have one chosen before uploading; a tag that is fixed or in an earlier group is left out of the group, and a grouped tag is left out of the optional ones), each tag **Global** (the default: it travels with the event when MISP synchronises it) or **Local** (it stays in that MISP, except for servers it treats as internal; analysts don't see which is which), the **IDS flag** (*Optional*, the default: the user chooses it per artifact; *Mandatory*: every attribute goes with `to_ids`, except ASNs and CVEs, low-risk and hand-written ones included) and **Allow publishing** (off by default). The key's role needs `perm_add`, plus `perm_tagger` for tags and `perm_publish` to publish; **Test** shows what the key can do without creating anything. There can be several destinations. Every upload is recorded in `backend/data/history.db` and `auth.log`.
- **OpenCTI instances** — the same table, form and rules as MISP (name, URL, **API token**, TLS, mTLS; `OPENCTI_<N>_*` in `.env` until the first change here). Use the token of a dedicated read-only OpenCTI user. Each instance answers IP, domain, URL, hash, threat actor and CVE; new ones start at risk 0 / knowledge 9.
- **Sources without a key** — listed under *Sources without a key · always active* so they can be tested too: Tor Exit Nodes, MITRE ATT&CK, RIPEstat, TweetFeed, CIRCL hashlookup, RDAP, Tranco, OpenPhish, SSLBL, Feodo Tracker, CISA KEV, EPSS, OSV, Exploit-DB, Metasploit, PoC-in-GitHub, Certificate Transparency and the company sources Wikidata, GLEIF, ransomware.live, Hudson Rock, Have I Been Pwned, GDELT, Annuaire des Entreprises, BORME and Threat landscape. PhishTank, Malpedia, Spamhaus and NVD work without their optional keys and are listed with the API keys. Every credential, where to get it and each source's limitations: [connectors.md](connectors.md).
- **Test** — every row has one (disabled until a required key is set). It runs one real lookup of a harmless indicator (8.8.8.8, example.com, the EICAR hash, CVE-2021-44228…) against each source the row powers — all four for the abuse.ch key — with a progress bar and elapsed time while it runs. The result shows under the row, per source: the **test artifact** sent and its type, the response time, the outcome — *OK* (data returned), *OK · no record* (answered and accepted the key, nothing known about the artifact) or *Error* with the reason — and the source's raw JSON response (**Show response**, truncated above 60 000 characters). **Hide result** folds it to a one-line summary (**Show result** brings it back) and ✕ dismisses it. Rows can be tested at the same time. It uses one request of the source's quota — mind GreyNoise Community's 50 per week and CrowdSec's small monthly quota.

The home page lists only configured sources, so this page is where unconfigured ones are found. Changes apply to the next lookup, no restart. The list only shows the last four characters of each key. The eye on *Current key* fetches the full key on demand: admins only, from a signed-in browser session (never with an API token), sent with `Cache-Control: no-store` and logged in `auth.log` (`secret.reveal`, see [Logs](#logs)). They are stored in `backend/data/connectors.json` with permissions 0600, **in clear** (like `backend/.env`): protect the data volume and its backups accordingly.

### Check groups and tools

The **Check** tab (*Groups and tools*, admins only) holds the groups — a customer, a network, an infrastructure — and the security tools of each one, where analysts look for artifacts (see the user guide). Each group has a name, a kind (*Customer*, *Network*, *Infrastructure*, *Other*), a description and the **analysts who can use it**: an analyst sees and checks only in their groups; admins, and analysts marked **Global checker** on the Users page, use every group. Readers can't use Check.

Add tools to a group from **Add tool**. Each kind asks for its own credentials (read-only is enough):

| Tool | Credentials | Permissions |
|---|---|---|
| CrowdStrike Falcon | Cloud, API client id + secret; *member CID* for a child CID (Flight Control) | Read: **IOCs (Indicators of Compromise)**, **Hosts**, **IOC Management**, **Alerts** |
| Microsoft Defender XDR | Tenant id, app (client) id + secret, API region, days to look back (1–30) | Application permissions of *WindowsDefenderATP*: **AdvancedQuery.Read.All**, **Ti.Read.All**, with admin consent |
| Akamai | API host (`akab-….luna.akamaiapis.net`), client token, client secret, access token; *account switch key* for partners | Read: **Network Lists**, **Property Manager** |
| Imperva Cloud WAF | API id + key, account id (empty = the key's), days to look back (1–90) | A role that reads sites, policies and **Attack Analytics** |
| Trend Vision One | API region, API key (*Administration → API Keys*), days to look back (1–30) | A role with *View, filter, and search* in **Search** and in **Threat Intelligence → Suspicious Object Management** |
| Google SecOps | Region, Google Cloud project ID, customer ID (*SIEM Settings → Profile*), service account key (the JSON file pasted whole; checked when saved), days to look back (1–90) | The service account needs **chronicle.events.udmSearch** on the instance (e.g. role *Chronicle API Viewer*) |
| Google SecOps SOAR | Authentication: SOAR URL + API key (*Settings → Advanced → API Keys*; **Google turns them off on March 31, 2027**) or service account (region, project, customer ID, JSON key); environments (optional, comma-separated: set them in a multi-customer SOAR), days to look back (1–365) | API key: a permission group with **Search**. Service account: **chronicle.legacySearches.searchCases** and **searchEntities**, mapped to a SOAR permission group (*Settings → Advanced → Group Mappings*) |

What each tool checks and every request it sends to its API (with the KQL queries of Defender, the Trend Vision One searches, the UDM searches of Google SecOps and the SOAR searches) are in [check-tools.md](check-tools.md).

**Test** signs in and tries each permission with harmless queries, so a missing one shows before an analyst runs into it. A disabled tool stays configured but isn't asked. Secrets are never shown again (only their last four characters); leave a field empty to keep the stored value. Groups and tools are stored in `backend/data/checks.json` with permissions 0600, **in clear**, like `connectors.json`. Every change is logged in `config.log` (`check.group.*`, `check.tool.*`, secrets only by name), and every check in `auth.log` (`check.run`, and `check.tool` with what each tool found). The checks themselves are kept in `history.db` (`check_runs`, `check_results`).

### Company logo

To show your company's logo in the header, next to the IntelChecker brand, save it in the repository root on the server, one file per theme, and rebuild with `docker compose up --build -d`:

| File | Used in |
|---|---|
| `logo-light.png` | Light theme: a logo with dark lettering |
| `logo-dark.png` | Dark theme: a logo with white or light lettering |

With only one of the files, that one is used in both themes; with neither, nothing is shown. To change or remove a logo, replace or delete its file and rebuild. PNGs with a transparent background and little empty margin work best.

### Logs

The backend writes four logs to **`backend/data/logs/`** (inside the data volume), rotated at midnight (`app.log.2026-12-08`…) and kept `LOG_RETENTION_DAYS` days (default 90):

| File | Contents |
|---|---|
| `app.log` | General log: startup, warnings, errors and tracebacks (`LOG_LEVEL`, default `INFO`). Also printed by `docker compose logs backend`. |
| `auth.log` | Security audit trail, one `event key=value` line per event with the client IP: `login.success`, `login.failure` (with the real `reason`: `unknown_user`, `bad_password`, `disabled` — the user only sees "Invalid username or password"), `login.throttled`, `logout`, `password.change` / `password.change_failure`, `token.rejected` (unknown, expired or revoked API token), `access.denied` (the role lacks the permission), `user.create` / `user.update` / `user.delete`, `token.create` / `token.revoke`, `secret.reveal`, `misp.event.create` / `misp.event.publish` (who, instance, event id, number of artifacts and lookup tokens earned) and `user.bootstrap`. Passwords and tokens are never written (only a token's public prefix). |
| `config.log` | Admin configuration changes, same format as `auth.log` (who, IP): `connector.key.set` / `connector.key.delete` (variable name only), `connector.instance.create` / `.update` / `.delete` (MISP, OpenCTI and Share destinations: name, URL, each changed field as `old->new`; a new key only as `key=changed`), `weights.update` and `weights.reset` (each changed value, e.g. `engines.virustotal.risk=8->3 thresholds.risk=5->6`), and the lookup tokens: `quota.policy.update`, `quota.user.update` and `quota.user.grant`; `settings.update`. Key values are never written. |
| `access.log` | One line per request in Apache's *Combined Log Format* — client, user, time, request line, status, bytes, referer, user agent — plus the response time in microseconds (Apache `%D`). Paths are the backend's, without the `/api` prefix. Query strings are kept (e.g. `/history?indicator=…`); lookup indicators travel in the request body and are not logged. |

The client address is the `X-Real-IP` header set by the nginx proxy. Requests sent straight to the backend port (`BACKEND_PORT`) can set that header themselves, so don't expose that port beyond the host if the IP in the logs must be trusted. Other settings in `backend/.env`: `LOG_DIR`, `LOG_ACCESS_STDOUT` (also print access lines on stdout).

**Viewing them.** Admins read the four logs on **Admin → Logs** (`/admin?section=logs`), newest entry first: one tab per log, **File** (today or an earlier rotated day), **Search** (text anywhere in the entry: user, IP, path, event…), **Level** (that level and above; app, auth and config), **Event** (auth and config; `login.*`, `token.*`… match every event of the group), **Status** (access: 2xx, 3xx, 4xx, 5xx or errors), **Show** (last 200–5000 matching entries), **Refresh** / **Auto-refresh (10 s)** and **Export** (the entries shown, as raw lines in a `.log` file). Click a row for the full entry (tracebacks, user agent, raw line). Filtering runs on the backend over the whole file (`GET /logs`, `GET /logs/{name}`, admin only), not just the rows on screen.

---

## 1. The two scores in one minute

Every source that is queried ends up in one of five states:

| State | Meaning | Example |
|---|---|---|
| **Risk signal** (`hit`) | Returned a maliciousness signal | VirusTotal detections, a MISP attribute, a TweetFeed report |
| **Evaluated clean** (`clean`) | Explicitly evaluated the indicator as benign | VirusTotal file scan with 0/70 detections, GreyNoise RIOT, AbuseIPDB whitelist |
| **Context only** (`context`) | Has data, but no risk verdict | Shodan open ports, IPinfo geolocation |
| **No record** (`no_data`) | Answered, but doesn't know the indicator ("not found" included) | OTX with 0 pulses, TweetFeed `found: false` |
| **No answer** (`excluded`) | The lookup failed, or is still loading | Invalid key, rate limit, timeout |

Sources **without an API key**, **disabled** by the analyst, or that **don't support** the indicator type are not part of the lookup at all and never appear in either score.

### Knowledge Score (0–10) — *how much of our coverage has information*
Every configured, enabled source that supports the indicator type counts in the total — except those that failed for a temporary reason (see below). Each one adds its knowledge weight × its **depth of record** (`None` = 0, `Basic` = 0.5, `Rich` = 1). Sources with *No record* add 0.

```
coverage  = Σ(knowledge_weight × depth) / Σ(knowledge_weight of every counted source for that type)
knowledge = round( 10 × min(1, coverage ÷ knowledge_full_at) )      knowledge_full_at = 70 % by default
```

Consequences:
- Knowledge **only grows** as sources contribute — a source can never lower it by not knowing the indicator.
- It **saturates**: once `knowledge_full_at` % of the counted weight has a record, Knowledge is 10 — an indicator doesn't need *every* source to know it (see 2.5). With 100 % there is no saturation and 10 means every source has a rich record.
- A source that fails for a **temporary** reason — rate limit, timeout, network error, service unavailable / HTTP error, or the app couldn't reach the backend — is **left out of the total**: an API hiccup says nothing about the indicator. The breakdown shows it as *temporary error — not counted*.
- A **persistent** failure (invalid API key, forbidden) and a source **still loading** count in the total with depth 0, so knowledge only grows while results stream in.
- Knowledge only shows once at least one source has answered.

### Risk Score (0–10) — *how risky, according to sources that issued a verdict*
Only sources in **Risk signal** or **Evaluated clean** take part. *No record* and *Context only* stay out: not knowing an indicator is not the same as confirming it's benign.

```
risk = round( Σ(risk_weight × subscore) / Σ(risk_weight) )
```

If no source issued a verdict — or nothing at all is known about the indicator — the Risk Score shows **No data**, never `0`.

---

## 2. What you can change

The page has four blocks: an explanation box (read-only), **Quadrant thresholds**, **Knowledge saturation**, and the **per-source weights** table. A bar at the bottom holds **Save**, **Discard changes** and **Reset to defaults**.

### 2.1 Risk weight (per source)

*Column **Risk**. Range 0–10 (slider or number; the page won't accept values outside the range).*

How much that source's 0–10 risk subscore counts in the Risk Score, **relative to the other sources that issued a verdict on the same lookup**. Only the ratio between weights matters: setting every weight to 10 or every weight to 1 gives the same result.

| If you… | Effect |
|---|---|
| Raise it | The source's verdict pulls the Risk Score harder toward its own subscore — up if it reports a threat, **down if it reports clean or a weak signal**. |
| Lower it | Its verdict matters less; the other sources dominate. |
| Set it to `0` | The source is still queried and shown, but never affects the Risk Score. |

**Watch out for dominant weights.** A very high weight also amplifies *low* subscores. Example with real data for an IP reported as attacker infrastructure:

| Source | Risk weight | Subscore |
|---|:-:|:-:|
| Recorded Future | **10** | 1.0 |
| AbuseIPDB | 7 | 2.1 |
| AlienVault OTX | 6 | 4.0 |
| TweetFeed | 4 | 7.0 |

`risk = round((10×1.0 + 7×2.1 + 6×4.0 + 4×7.0) / 27) = round(2.84) = 3`. Setting Recorded Future's risk weight to **0** gives `round(66.7 / 17) = round(3.92) = 4`. The strong TweetFeed signal is diluted less.

**Risk weight has no effect on purely contextual sources** — Shodan, IPinfo, RIPEstat, MITRE ATT&CK, Malpedia, CIRCL Passive DNS, Certificate Transparency, OSV, Picus, ipapi.is and Spur never return a risk subscore, so raising their risk weight changes nothing. Their value lies in the Knowledge Score.

### 2.2 Knowledge weight (per source)

*Column **Knowledge**. Range 0–10 (slider or number; the page won't accept values outside the range).*

The share of the Knowledge Score that source can contribute: its weight divided by the total knowledge weight of all configured, enabled sources for the indicator type.

| If you… | Effect |
|---|---|
| Raise it | That source knowing the indicator adds more knowledge. It also enlarges the total, so every *other* source's share shrinks a little — and if this source has no record or fails, the indicator ends up with lower knowledge than before. |
| Lower it | Its answer matters less. Recommended for sources that answer for almost anything (IPinfo, RIPEstat) or only say yes/no (Tor exit list, Safe Browsing), so they can't inflate knowledge on their own. |
| Set it to `0` | The source never affects the Knowledge Score (it isn't part of the total either). |

### 2.3 Per-type knowledge overrides (per source)

*Button **Per type** on each row.*

Lets a source have a different knowledge weight for a specific indicator type (IP, Domain, URL, Hash, ASN, Actor, CVE). Only the types the source supports are shown; companies are not scored, so they have none.

- **Blank** → the general Knowledge value is used for that type.
- **A number** (0–10) → that number replaces the general value for that type only.

The built-in example is **RIPEstat**: knowledge weight 1 for IPs (it answers for any routed IP, so it says little), but **6 for ASNs**, where it is one of the very few sources available. Overrides only apply to the Knowledge Score — the risk weight is always the same for every type.

### 2.4 Quadrant thresholds

*Block **Quadrant thresholds (0–10)**.*

| Field | Default | Meaning |
|---|:-:|---|
| **Knowledge ≥** | 4 | From this Knowledge Score up, the indicator counts as **known**. |
| **Risk ≥** | 5 | From this Risk Score up, the indicator counts as **high risk**. It is also the level a *single* source's subscore must reach to count as a "strong signal" (see Known · Benign below). |

Thresholds are compared against the **rounded** scores, inclusive (`≥`).

How they map to the quadrant label:

| | Risk < threshold | Risk ≥ threshold |
|---|---|---|
| **Knowledge ≥ threshold** | Known · Benign / Known · Low-level signals / Known · No risk verdict | Malicious · Confirmed |
| **Knowledge < threshold** | Unknown | Isolated signal · Verify |

In the "known, low risk" cell the label depends on *why* the risk is low:

- **Known · Benign** — at least one source **explicitly evaluated it as clean**, *and* no single source returned a subscore ≥ the risk threshold.
- **Known · Low-level signals** — the average is below the threshold but it's made of risk signals, or a strong signal was diluted by others. Not a benign confirmation.
- **Known · No risk verdict** — sources have context on it, but none issued a risk verdict.

| If you… | Effect |
|---|---|
| Raise **Knowledge ≥** | Fewer indicators count as "known": more *Unknown* and *Isolated signal* labels, fewer *Confirmed*/*Benign*. Use it if you want corroboration from more sources before trusting a verdict. |
| Lower **Knowledge ≥** | Thinner evidence is enough to call something known. |
| Raise **Risk ≥** | Fewer indicators reach *Malicious · Confirmed* / *Isolated signal*. Individual strong signals also need to be stronger to block a *Known · Benign* label. |
| Lower **Risk ≥** | More indicators are flagged as high risk (more alerts, more false positives). |

Example: an indicator scoring Knowledge 4 is *known* with the default threshold (4); raising the threshold to 5 turns it into *Unknown*. Because a failing source lowers knowledge, a lookup during a provider outage can also drop below the threshold.

The thresholds only change the **label** — the two numbers are never affected by them.

---

### 2.5 Knowledge saturation

*Block **Knowledge saturation**. Range 10–100 %, default 70 %.*

The share of the counted knowledge weight (weighted by depth) at which the Knowledge Score reaches 10. Without it, a well-documented indicator that three broad sources simply don't have (e.g. AbuseIPDB, URLhaus, Shodan for a C2 IP) would stay around 5 even when the strongest sources know it in depth.

| If you… | Effect |
|---|---|
| Raise it | Harder to reach high knowledge: more of your sources must know the indicator. **100 %** = no saturation (the original linear formula). |
| Lower it | Fewer sources are enough to call something well known. Very low values make *Isolated signal* rarer. |

Example (real lookup): 29.5 of 54 counted weight → coverage 0.546 → `round(10 × min(1, 0.546 ÷ 0.70)) = 8` (it was 5 before saturation and with the rate-limited VirusTotal still counted).

Archived history entries keep the value in force when they were run; entries saved before this setting existed replay with 100 %.

## 3. Buttons

| Button | What it does |
|---|---|
| **Save** | Validates and stores every weight and both thresholds. Enabled only when there are unsaved changes. Every weight and threshold is limited to 0–10 (Knowledge saturation to 10–100 %): the inputs clamp to that range, and the backend rejects anything outside it with a message, saving nothing. |
| **Discard changes** | Throws away unsaved edits and shows the stored values again. |
| **Reset to defaults** | After a confirmation, deletes all admin changes and goes back to the built-in values (table below). Cannot be undone. |

---

## 4. When changes take effect

- **New lookups** use the new values. A results page that is already open keeps the values it loaded — reload it (or run the search again) to see the effect.
- **History is not rewritten.** Archived entries keep the scores, quadrant and weights in force when they were run. Entries saved before the two-score model only have a Risk Score; their Knowledge shows as `—`.
- **Ordering.** The home page source list and the results page sort sources by risk weight, then knowledge weight, so changing weights also changes the order.
- To see how a change plays out on a concrete indicator, open its results and use **View matrix** (step-by-step path from (0, 0) through each source) or **How is this calculated?** (per-source breakdown and formulas).
- The `R` / `K` chips on the home page and on every result card always show the current weights. On result cards the `K` chip also shows that source's depth for that lookup (`None` / `Basic` / `Rich`).

---

## 5. Where the values live

- **0–10 scale.** All weights use the 0–10 range. A `weights.json` saved by an older version with values above 10 (or a `MISP_<N>_*WEIGHT` above 10 in `.env`) is clamped to 10 when loaded, so review those rows and **Save** once.
- Saved values are stored in **`backend/data/weights.json`** — the same Docker volume as the query history — so they survive restarts, rebuilds and updates.
- Saving stores the **full set** of values shown on the page. After the first save, a future release that changes a *default* for an existing source won't override your saved value; use **Reset to defaults** to pick up new defaults. Sources added in a future release get their default weights automatically.
- **MISP and OpenCTI instances** start at risk 0 / knowledge 9 when added on the Connectors page; instances imported from `backend/.env` start at `MISP_<N>_WEIGHT` / `MISP_<N>_KNOWLEDGE_WEIGHT` (`OPENCTI_<N>_…` for OpenCTI). Once saved from Admin, the Admin value wins until you **Reset to defaults**.

---

## 6. Reference: defaults and scoring rules per source

### Default weights

| Source | Risk | Knowledge | Notes |
|---|:-:|:-:|---|
| Recorded Future | 10 | 9 | |
| MITRE ATT&CK | 0 | 9 | context only |
| MISP (each instance) | 0 (or `.env`) | 9 (or `.env`) | |
| OpenCTI (each instance) | 0 (or `.env`) | 9 (or `.env`) | |
| VirusTotal | 8 | 8 | |
| MalwareBazaar | 8 | 7 | |
| AlienVault OTX | 6 | 7 | |
| AbuseIPDB | 7 | 6 | |
| ThreatFox | 7 | 6 | |
| URLhaus | 7 | 6 | |
| ANY.RUN | 0 | 6 | |
| urlscan.io | 5 | 5 | |
| Shodan | 0 | 5 | context only |
| Hybrid Analysis | 0 | 5 | |
| GreyNoise | 0 | 5 | |
| PhishTank | 7 | 4 | |
| TweetFeed | 4 | 4 | |
| Safe Browsing | 0 | 3 | |
| Tor Exit List | 5 | 2 | |
| IPinfo | 0 | 1 | context only |
| RIPEstat | 0 | 1 (ASN: 6) | context only |
| CrowdSec CTI | 7 | 6 | |
| Malpedia | 0 | 7 | context only |
| CIRCL hashlookup | 4 | 5 | mostly clean verdicts |
| RDAP | 4 | 3 | young domains only |
| Tranco | 2 | 3 | clean verdicts only |
| Spamhaus | 8 | 5 (ASN: 6) | |
| OpenPhish | 7 | 3 | |
| YARAify | 5 | 4 | |
| SSLBL | 8 | 1 | SHA-1 certificate hashes only |
| CIRCL Passive DNS | 0 | 4 | context only |
| Certificate Transparency | 0 | 3 | context only |
| NVD | 6 | 9 | CVE only |
| EPSS | 8 | 6 | CVE only |
| OSV | 0 | 3 | CVE only, context only |
| Picus | 0 | 0 | actor and CVE, context only; counts for Knowledge only if given a weight |
| CISA KEV | 10 | 3 | CVE only; listed CVEs only |
| VulnCheck KEV | 10 | 4 | CVE only; listed CVEs only |
| Exploit-DB | 7 | 2 | CVE only; listed CVEs only |
| Metasploit | 8 | 2 | CVE only; listed CVEs only |
| PoC-in-GitHub | 6 | 1 | CVE only; unverified repositories |
| Feodo Tracker | 6 | 1 | IP only; mostly historical C&Cs, scored by age |
| Triage | 7 | 5 | |
| ipapi.is | 0 | 2 | IP only, context only |
| Spur | 0 | 3 | IP only, context only |
| Kaspersky OpenTIP | 8 | 6 | also issues clean verdicts (Green) |
| ransomware.live | 10 | 6 | threat actors (ransomware groups, context only); its company results are not scored |

ANY.RUN, Hybrid Analysis, GreyNoise and Safe Browsing ship with risk weight 0: they are scored, but don't move the Risk Score until you give them a weight.

For **CVEs** the Risk Score means *exploitation risk*: NVD brings severity (CVSS), EPSS the probability of exploitation and CISA KEV confirmed exploitation, which is why KEV has the top risk weight and a low knowledge weight (most CVEs are not in it). Exploit-DB, Metasploit and PoC-in-GitHub add whether exploit code is public — a weaponised Metasploit module weighs most — with low knowledge weights for the same reason. The quadrants keep their logic but get vulnerability wording (*High exploitation risk*, *Known · Moderate risk*…).

**Companies** are not scored: a company lookup only gathers information (no Risk, no Knowledge, no quadrant), so the sources used only for companies — Wikidata, GLEIF, Hudson Rock, Have I Been Pwned, GDELT, SEC EDGAR, Companies House, Annuaire des Entreprises, BORME and the threat landscape — have no weights on this page, and no source gets a *Company* knowledge override.

CIRCL hashlookup, Tranco, CrowdSec, Kaspersky OpenTIP and EPSS are the sources that most often issue an explicit **clean** verdict, which the *Known benign* quadrant needs. A clean verdict only counts with a risk weight above 0, and it also pulls the Risk Score down when other sources flag the indicator, which is why Tranco (popular domains can host abuse) and hashlookup (dual-use tools ship in distributions) have low risk weights.

### Risk subscore (0–10) per source

"No verdict" means the source stays out of the Risk Score for that lookup.

| Source | Rule |
|---|---|
| VirusTotal | malicious + suspicious detections: 0 → clean (0), 1–2 → 3, 3–5 → 6, >5 → 10. For **IPs and domains**, 0 detections on a profile with no community votes or tags → no verdict. Community **comments** (and their hashtags) are shown on the card only and never scored. |
| AbuseIPDB | abuse confidence ÷ 10. 0 confidence with 0 reports → no verdict; whitelisted → clean. |
| AlienVault OTX | pulses: 0 → no verdict, 1–2 → 4, 3–5 → 7, >5 → 10. **CVE**: seen in the wild → 9, public exploit → 7, pulses only → no verdict (context). |
| ThreatFox | no match → no verdict; match → 7 + (confidence ÷ 100 × 3); for a domain or URL, only the indicator itself (or the URL's host) counts, not other URLs on the host |
| URLhaus | no match → no verdict; URL online → 9, offline → 6 |
| MalwareBazaar | sample on file → 10, otherwise no verdict |
| Recorded Future | risk score ÷ 9.9. Score 0 with no risk rules triggered → no verdict. Threat actor → context only. |
| urlscan.io | prior scans: 0 → no verdict, 1–2 → 3, 3–5 → 5, >5 → 6 |
| PhishTank | not in DB → no verdict; marked invalid → clean; unverified → 5; verified → 10 |
| ANY.RUN | no record → no verdict; threat level 0 → clean; 1 (suspicious) → 5; 2 (malicious) → 9 |
| GreyNoise | not observed → no verdict; malicious → 9; benign or RIOT → clean; scanning but unclassified → 4 |
| Hybrid Analysis | malicious → 9; suspicious → 5; whitelisted / no specific threat → clean; nothing or only "no verdict" → no verdict |
| Safe Browsing | on a threat list → 9; not listed → clean (a genuine real-time check) |
| Tor Exit List | exit node → 7; otherwise no verdict |
| MISP | matching attribute flagged `to_ids` (IDS) → 9; attribute or event with one of the instance's risk tags (Connectors) → that tag's risk; the highest wins; matches with neither are context only (count for Knowledge, no risk verdict); no match → no verdict |
| OpenCTI | an **active** indicator (not revoked, still valid at lookup time) → its score ÷ 10 (7 if unscored; score 0 → no verdict); no active indicator → context. CVE: in CISA KEV → 9, related to an actor / malware / campaign → 8. Threat actor → context only. Never clean. |
| TweetFeed | not reported → no verdict; 1 reporter → 5; 2 → 6; ≥3, or a malware family / campaign → 7 (capped: reports are unvetted) |
| CrowdSec CTI | not reported or *unknown* → no verdict; known false positive, *safe* or *benign* → clean; *known* → 4; *suspicious* → 6; *malicious* → 9 |
| CIRCL hashlookup | known file → clean; also flagged `KnownMalicious` → no verdict; not found → no verdict |
| RDAP | domain registered < 7 days ago → 7; < 30 days → 5; older, unregistered or no date → no verdict |
| Tranco | the registered domain itself in the top 100 000 → clean; lower rank, a subdomain, or not listed → no verdict |
| Spamhaus | by return code: DROP, ASN-DROP, DBL phishing / malware / C&C → 9; SBL → 8; XBL, DBL spam → 7; CSS → 6; DBL abused legitimate → 5–6; PBL only or not listed → no verdict |
| OpenPhish | URL listed → 9; domain / IP hosting listed phishing → 7; URL on a host serving other listed phishing → 6; not listed → no verdict |
| YARAify | ClamAV signature → 7; YARA rules only, or not found → no verdict |
| SSLBL | certificate listed → 9; otherwise no verdict |
| NVD | CVSS base score as is (newest version: 4.0 → 3.1 → 3.0 → 2.0, NVD's own assessment first); rejected, not found or not scored yet → no verdict |
| CISA KEV | listed (exploited in the wild) → 9; also used in ransomware campaigns → 10; not listed → no verdict |
| EPSS | 30-day exploitation probability: ≥ 50 % → 10, ≥ 20 % → 8, ≥ 5 % → 6, ≥ 1 % → 3, < 1 % → clean; no score → no verdict |
| VulnCheck KEV | listed (exploitation reported publicly or seen by VulnCheck's canaries) → 9; also used in ransomware → 10; not listed → no verdict. |
| Exploit-DB | a verified exploit → 8; unverified → 7; only denial-of-service PoCs → 5; not listed → no verdict |
| Metasploit | an exploit module ranked *good* or better → 9; any other exploit module → 8; only auxiliary / post modules → 6; none → no verdict |
| PoC-in-GitHub | 1–4 repositories → 6; ≥ 5 repositories or one with ≥ 50 stars → 7; none → no verdict |
| Feodo Tracker | online and seen in the last 30 days → 10; last online ≤ 30 days ago → 9, ≤ 1 year → 7, older → 4; not listed → no verdict |
| Triage | IP / domain / URL named as a C2 in an extracted malware config → 9. Hash: highest score of its analyses 10 → 10, 8–9 → 8, 6–7 → 5, lower → clean; no analysis → no verdict |
| Kaspersky OpenTIP | Zone: Red → 9, Orange → 7, Yellow → 5, Green → clean; Grey (not categorised), not found or a SHA-512 → no verdict. |
| Shodan, IPinfo, RIPEstat, MITRE ATT&CK, Malpedia, CIRCL Passive DNS, Certificate Transparency, OSV, Picus, ransomware.live, ipapi.is, Spur | never return a risk subscore |

### Depth of record per source (Knowledge Score)

| Source | None (0) | Basic (0.5) | Rich (1) |
|---|---|---|---|
| Recorded Future | not found | record without risk rules; actor with no links | ≥1 risk rule; actor linked to malware / techniques / infrastructure |
| MISP | 0 attributes | 1–2 attributes | ≥3 attributes or ≥2 events |
| OpenCTI | no match | entity with no indicators, relationships or reports | indicators, relationships or reports |
| MITRE ATT&CK | not found | profile without techniques | techniques or software |
| VirusTotal | not found | profile with no detections, votes or tags | detections, votes or tags |
| AlienVault OTX | 0 pulses | 1–2 pulses | ≥3 pulses (CVE: also seen in the wild or a public exploit) |
| MalwareBazaar | no sample | — | sample on file |
| AbuseIPDB | 0 reports | 1–9 reports | ≥10 reports or whitelisted |
| ThreatFox | no match | — | ≥1 IOC |
| URLhaus | no match | 1 related URL, or the URL without payloads | ≥2 URLs, or the URL with payloads |
| ANY.RUN | no record | threat level 0 | threat level ≥1 |
| Shodan | not found / ASN with 0 hosts | 1–2 ports, no vulns or tags | ≥3 ports, vulns or tags; ASN with hosts |
| Hybrid Analysis | no results | only "no verdict" | any verdict |
| urlscan.io | 0 scans | 1–2 scans | ≥3 scans |
| GreyNoise | not observed | scanning, unclassified | classified or RIOT |
| PhishTank | not in DB | unverified | verified |
| TweetFeed | not reported | 1 reporter, 1 tweet | ≥2 reporters, ≥2 tweets, or part of a campaign |
| Safe Browsing | not listed | — | listed |
| Tor Exit List | not an exit node | — | exit node |
| IPinfo | bogon | any answer | — |
| RIPEstat | no announced route | announced prefix (IP) | ASN holder found (ASN) |
| CrowdSec CTI | not reported | *known* / *unknown*, no behaviours | behaviours, false positive, or a firm reputation |
| CIRCL hashlookup | not found | single source (trust 50) | trust > 50 or parent packages |
| RDAP | not registered | registration record | — |
| Tranco | not listed or a subdomain | rank 100 001 – 1M | top 100 000 |
| Malpedia | no actor matched | profile only | description or attributed families |
| Spamhaus | not listed | PBL only | any scored listing |
| OpenPhish | not listed | other URLs on the same host | listed itself (URL) / host serving phishing |
| YARAify | never submitted | submitted, no matches | YARA or ClamAV matches |
| SSLBL | not listed / not a SHA-1 | — | listed |
| CIRCL Passive DNS | no records | 1–4 records | ≥5 records |
| Certificate Transparency | no certificates | 1–4 certificates | ≥5 certificates |
| NVD | not found | rejected, or no CVSS yet | scored record |
| CISA KEV | not listed | — | listed |
| EPSS | no score | — | scored |
| OSV | no advisory | no affected package named | affected packages |
| Picus | no actor / no threat for the CVE | 1–2 threats | ≥3 threats |
| VulnCheck KEV | not listed | — | listed |
| Exploit-DB, Metasploit | not listed | — | listed |
| PoC-in-GitHub | no repository | 1–2 repositories | ≥3 repositories |
| Feodo Tracker | not listed | — | listed |
| Triage | no analysis | analyses listed, none read | a score or an extracted config |
| ipapi.is | bogon / no data | ownership only | VPN, proxy, Tor, hosting, abuser, crawler or managed egress |
| Spur | no data | infrastructure or owner only | tunnels, proxy networks or risk tags |
| Kaspersky OpenTIP | not found / not applicable | Grey (known, not categorised) | Red / Orange / Yellow / Green |
| ransomware.live | no such group | group without victims | group with victims |

These rules are fixed in code (`frontend/src/verdictEngine.ts`); the Admin page only changes how much each source's result counts.
