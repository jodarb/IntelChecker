# User guide — reading a lookup

*Español: [user-guide.es.md](user-guide.es.md)*

How IntelChecker turns the answers of every CTI source into a verdict, and how to read the results page. The same content is available in the app (header → **Docs**, in English and Spanish) together with this deployment's live weights. Every Admin setting is explained in [admin.md](admin.md).

---

## 1. Running a lookup

Sign in with the account your admin gave you (the first time you'll be asked to choose your own password). Running lookups needs the **Analyst** or **Admin** role; **Readers** can only browse History. Roles are described in [admin.md § 0](admin.md#0-users-and-roles).

Three tabs under the header switch between the search tools: **Artifacts** (indicators), **Actors** (threat actors) and **Companies**. Every source that supports the type is queried **in parallel**, and each card appears as soon as its own source answers.

**Lookup tokens.** Each lookup an analyst runs costs one token, and a bulk lookup one per artifact; API lookups come out of the same account. The header shows how many you have left, and **My account** when they renew. Opening a saved result, from **History** or from the [notice of a recent lookup](#recent-lookups), is free. Each event you share to a MISP can earn tokens. Admins have no limit. Details: [admin.md](admin.md#lookup-tokens).

### Artifacts

Type an indicator on the home page, pick its type (IP, Domain, URL, File Hash, ASN, Vulnerability (CVE)) and press **Analyze**.

- The source list under the search box shows only the configured sources (admins also see how many are missing, with a link to **Connectors**). Its switch turns a source off for that browser; disabled sources aren't queried and don't count in any score.
- Each source shows its **R** (risk) and **K** (knowledge) weight. Sources are sorted by risk weight, then knowledge weight.
- Sources without an API key are left out of the lookup and **not shown on the results page** at all (the Summary says how many there are).
- **Card order on the results page** (and in History entries): first the sources with a result, highest risk subscore first — clean (0) before context-only — and, on ties, the larger Knowledge contribution (knowledge weight × depth). Then the sources still loading, and at the end those without a result: no record, errors, and sources you switched off. Cards move up as their answers arrive.
- Lookups are always live — nothing is cached. If the indicator was looked up recently, you are [offered that result](#recent-lookups) first.
- **Bulk** (next to **Analyze**) analyzes many artifacts at once. Paste them one per line, or attach / drop a `.txt` file. The type of each line is detected automatically (IP, domain, URL, hash, ASN or CVE). Defanged values such as `hxxp://` or `example[.]com` are accepted. Lines that aren't recognised, duplicates and lines starting with `#` are skipped. Up to 200 artifacts per batch are analyzed, three at a time, with the sources enabled on the home page. The table shows each artifact's Risk, Knowledge and quadrant as it finishes, links each one to its History entry and exports to CSV. Each artifact uses the quota of every source for its type.
- **Don't repeat what was looked up in the last…** (Bulk, off by default; 1 h to 168 h) shows the saved result of those artifacts instead of running them again: they query no source and cost no token. The list says when each artifact was last looked up, whether or not the option is ticked. In the results they are marked *Saved result*, with their age and who ran them, and the CSV has their date in `saved_at`.
- **Check** looks for an artifact in your own security tools (CrowdStrike, Defender, Trend Vision One, Akamai, Imperva, Google SecOps, Google SecOps SOAR): see [Checking in our infrastructure](#checking-in-our-infrastructure-check).
- **Share** (last tab) uploads artifacts to a MISP: see [Sharing artifacts](#sharing-artifacts-misp).

### Threat actors

The **Actors** tab searches threat actors by name or alias (e.g. `APT28`) with only the threat-actor sources, and opens the same results page with an actor report (see [§ 3](#summary)).

- Pressing **Search actor** first lists the matching actors — even misspelled: `Gentleman` finds *The Gentlemen* — with aliases, sources and whether it is a ransomware group. The one you pick is looked up by the name most sources know it by.
- Individuals and forum handles that only Recorded Future knows are listed apart. *Search as typed* skips the list.
- Malpedia's and Recorded Future's answers are reused for 15 minutes, so repeating or rewording a search doesn't spend their quota again.

### Companies

The **Companies** tab (`/companies`) has its own sources and a **company report** instead of the artifact results. Companies are **not scored**: a company lookup only gathers information, with no Risk, no Knowledge and no quadrant.

A company name is ambiguous ("Iberia" is an airline, a piano suite and a peninsula), so pressing **Search company** first lists the matching **Wikidata** organisations with country, domain and Wikidata id. Pick one and it is searched as `Name (domain, Q-id[, LEI])`, so every source — and the history — refers to that exact entity. *Search as typed* uses only what you wrote. You can also type that format yourself, e.g. `Iberia (iberia.com)`, or just a domain. Hudson Rock and Have I Been Pwned search by domain: without one they say so and are left out of Knowledge.

The report shows the profile (sector, headquarters, countries, legal entity, parent, employees, website), four exposure tiles (dark web · ransomware, infostealers, data breaches, incidents in the news), the **most likely actors**, an **incident timeline** and, at the end, the per-source cards.

**Most likely actors** (the *Threat landscape* source) lists who has targeted companies like this one, in two columns:

- **Ransomware groups** — victims each group claimed on leak sites in the last 12 months: in the company's sector *and* country, 3 points each (up to 10); in the sector anywhere and in the country in any sector, 1 point per 10 victims (up to 10 each); in the sector in the other countries where the company has entities, 1 point per victim (up to 10). Halved when the group's last claim is older than 90 days.
- **APT and state actors** — catalogues that say the actor targets the sector or the country: the MISP galaxy's threat actors (with CFR's suspected victims, the data Malpedia shows), MITRE ATT&CK group descriptions and every OpenCTI instance's *targets* relationships. 3 points per source that gives sector and country, 2 for the sector and another country where the company has entities, 1 per source that gives the sector or the country alone. These catalogues have no dates, so they say who *has* targeted them, not who is active.
- Each actor shows a level (high / medium / low), its points and every reason with its source. Groups that already claimed the company (ransomware.live) and actors Recorded Future links to it go first, as high. It is a ranking, not a probability.
- **The company's profile** decides the ranking. The sector comes first from the official register of the headquarters country (France's NAF, the UK's SIC codes), then SEC EDGAR (US SIC), OpenCTI and Wikidata; the country from Wikidata, GLEIF, SEC EDGAR and OpenCTI; and the other countries where the company has entities (*Also in*, up to 8) from its subsidiaries in Wikidata, GLEIF and the SEC annual report. All are mapped onto ransomware.live's twelve sectors, each with the source it came from. **Change** lets an analyst pick others (that result is shown, not saved with the lookup).

The **incident timeline** has one row per event — leak-site claim, infostealer infections of employees and of customers, breach, news headline — newest first; clicking a row opens everything its source returned about it (ransomware: victim, group, sector, country, attack and publication dates, data stolen, the post's description and its .onion page as text to copy; Hudson Rock: counts, stealer families, third-party domains; HIBP: accounts, data exposed, verified / sensitive, description; GDELT: outlet, language, country), with *View on <source>* and, for a group, its actor report. Filters by kind, *Show all* past 20 rows and CSV / JSON export of what is shown. History entries of companies open in the same report.

## 2. The two scores

Every lookup produces **two independent scores** and a quadrant reading of both.

### Source outcomes

Before scoring, each source's answer is classified:

| Outcome | Meaning | Knowledge | Risk |
|---|---|:-:|:-:|
| **Risk signal** | Returned a maliciousness signal | ✓ | ✓ |
| **Evaluated clean** | Explicitly evaluated it as benign (VT file scan 0/70, GreyNoise RIOT, AbuseIPDB whitelist) | ✓ | ✓ |
| **Context only** | Has data but no verdict (Shodan ports, IPinfo geolocation) | ✓ | — |
| **No record** | Answered but doesn't know it ("not found") | adds 0 | — |
| **No answer** | The lookup failed or is still loading | adds 0 | — |

**"Not found" is never "clean".** A source that has never seen an indicator hasn't vouched for it.

### Knowledge Score (0–10) — how much is known

It measures how much of the configured coverage has information on the indicator, good or bad. Each source rates its **depth of record**: `None` (0), `Basic` (0.5 — a generic profile, a single report) or `Rich` (1 — several reports, samples, verdicts…).

```
coverage  = Σ(knowledge_weight × depth) / Σ(knowledge_weight of every counted source for the type)
knowledge = round(10 × min(1, coverage ÷ knowledge_full_at))      # knowledge_full_at = 70 % by default
```

- It **only grows** as sources answer; a source with no record adds nothing.
- It **saturates**: once `knowledge_full_at` % of the counted weight has a record, Knowledge is already 10 — an indicator doesn't need *every* source to know it.
- A source that fails for a **temporary** reason (rate limit, timeout, network, service unavailable) is left out of the total. A persistent failure (invalid key, forbidden) or a source still loading counts with depth 0.
- Sources that answer for almost anything (IPinfo, RIPEstat) or only say yes/no (Tor exit list, Safe Browsing) carry low knowledge weights, so they can't inflate the score.

### Risk Score (0–10) — how risky, per sources with a verdict

```
risk = round(Σ(risk_weight × subscore) / Σ(risk_weight))
```

Only sources with an actual verdict (*Risk signal* or *Evaluated clean*) take part. If none issued one, Risk shows **No data**, never a clean `0`. A heavy source pulls the average towards its own subscore in both directions.

### Quadrant

| | Risk < threshold | Risk ≥ threshold |
|---|---|---|
| **Knowledge ≥ threshold** | Known · Benign / Known · Low-level signals / Known · No risk verdict | Malicious · Confirmed |
| **Knowledge < threshold** | Unknown | Isolated signal · Verify |

In the "known, low risk" cell the label depends on *why* the risk is low:

- **Known · Benign** — at least one source explicitly evaluated it as clean, and no single source scored at or above the risk threshold.
- **Known · Low-level signals** — the average is low but made of risk signals (or a strong signal was diluted). Not a benign confirmation.
- **Known · No risk verdict** — sources have context, but none issued a verdict.

**Vulnerabilities (CVE)** use the same quadrants with wording about *exploitation risk*: *High exploitation risk*, *High risk · Little data*, *Known · Low risk*, *Known · Moderate risk* (e.g. a severe CVE that is unlikely to be exploited), *Known · Not scored* and *Unknown CVE*. Risk combines NVD's CVSS, the EPSS probability, CISA KEV and VulnCheck KEV (known exploitation) and OTX (seen in the wild, public exploits).

**Companies** have no scores: their lookup only gathers information (the profile, exposure tiles and incident timeline of the company report), so they get no Risk, no Knowledge and no quadrant, neither on screen nor in History or the API.

**Threat actors** have no Risk score and no quadrant (no source issues a risk verdict on an actor): their report shows **Activity** next to Knowledge — *Active* (seen in the last 90 days), *Recently active* (last year), *Dormant* (older) or *No activity data*, with the last operation (victims claimed on its leak site per ransomware.live, OpenCTI last seen), the last report (OTX pulses, OpenCTI reports, Recorded Future Threat Map changes) and the counts for the last 90 days. Profile edits (MITRE ATT&CK, Malpedia) don't count. History entries measure it from the day the lookup ran, and the History list shows only their Knowledge. Activity is not part of the verdict.

Default thresholds: knowledge ≥ 4, risk ≥ 5 (both editable in Admin). The per-source subscore and depth rules are listed in [admin.md § 6](admin.md#6-reference-defaults-and-scoring-rules-per-source).

## 3. The results page

### Summary

- **Score panel** (right) — a card bordered and lit in the quadrant's colour, with the **quadrant label**, the **Risk** gauge (semicircle, green → red gradient, with a tick on the "high risk" threshold), the **Knowledge** bar (its vertical mark, labelled underneath, is the "known" threshold), how many sources answered, and the **View matrix** / **How is this calculated?** buttons.
- **Flagged by** — reads "**N** sources flag it as malicious · M responded · K not configured": N sources returned a risk signal (each with its subscore), M answered, and K support the type but have no API key (shown only when K > 0). Sources that gave a clean verdict are listed underneath. Sources with risk weight 0 are shown dashed (they flagged it but don't count in Risk).
- **Malware families** — from structured fields only (ThreatFox, MalwareBazaar, OTX, MISP galaxies, OpenCTI related malware, VirusTotal, Hybrid Analysis, ANY.RUN, Triage, TweetFeed, Malpedia, SSLBL, Feodo Tracker), with aliases merged (Qbot / QakBot / Pinkslipbot) using a built-in table plus MITRE ATT&CK software aliases. Families that only come from bulk OTX pulses (weekly roundups, feeds with ≥ 100 indicators) are ignored. Click a family to see exactly where it comes from: source, field, raw value and pulse / MISP event.
- **Threat actor relations** — one row per actor with every source that relates the indicator to it (OTX pulse adversaries, MISP threat-actor galaxies, OpenCTI related actors, actors and malware Recorded Future links to the indicator (only when its RF risk is ≥ 25: below that, links describe what uses the infrastructure), the Malpedia actor profile, actor names found in any source's tags, matched against MITRE ATT&CK). Recorded Future "Linked to APT" rules appear as unnamed relations. If sources answered and none relates it to an actor, the block says so. Campaigns (TweetFeed) are listed underneath.
- **Activity window** — earliest first-seen and latest last-seen across all sources.
- **GeoIP · ASN · ISP · Tor · Anonymiser / hosting · Ports** — network context with how many sources agree on each value. *Anonymiser / hosting* says whether the IP is a VPN (and which), a proxy (residential proxy networks included), Tor or a hosting server, from ipapi.is and Spur: context, not a sign of malice.
- **Company profile & exposure** — for company lookups: ransomware leak-site claims (count · groups · last), infostealers (infected employees / users), public breaches, incident headlines, sector, headquarters country, countries with subsidiaries, legal entity (LEI) and employees. The ransomware groups that claimed it show up as threat actor relations and the infostealer families as malware families.
- **Threat actor report** — threat actors get their own **Summary**, with the per-source cards below as for artifacts. From top to bottom:
  - On the right, a box with only the **Activity** (active / recently active / dormant, how many days ago and the date of the last operation or report, with its source) and, below it, the **Knowledge** level.
  - On the left, the **name**; the **aliases** as tags (up to 10: every other name the sources give, real aliases first, then spellings of the name; *See N*, N being every name, opens a table of all of them with the sources that give each); and the **description** of the source with the most Knowledge weight (Admin; on a tie MITRE ATT&CK, Malpedia, OpenCTI, ransomware.live), with its source above and cut to three lines with *Read more*, and an *Other descriptions* button for the other sources' (the same text from two sources — OpenCTI often copies MITRE's — counts once, with both).
  - Then **field: value** rows, every value with the full names of the sources that give it: **Type** (each source's wording merged into common types: ransomware and RaaS from ransomware.live, Recorded Future categories, OpenCTI *threat actor types*, Malpedia's state sponsor and CFR incident type → ransomware, RaaS, state-sponsored, espionage, cybercrime, hacktivist, sabotage, insider, person / forum member; anything else as the source writes it), **MITRE ATT&CK code** (linked), **Country** of origin, **Sites** (when a source ties sites to the actor — today ransomware.live's leak sites, negotiation chats and file servers —: every address once, online / down, its type and the sources that report it; shown as text to copy, never opened), **Active since** (the date each source first saw it: ransomware.live's first victim, OpenCTI's *first seen*), **Lineage** (the group it comes from — ransomware.live: Akira → Conti, BlackSuit → Royal —, a click from its own report), **Victims claimed** (ransomware groups; *See victims* opens a table with every victim ransomware.live lists — date, victim, domain (a click from its lookup), sector, country —, exportable; entries saved before show only the latest 15) and **Identified by**; below, the **most targeted sectors and countries**.
  - Five large buttons that open the full list as a table, filterable and exportable to CSV or JSON (the export takes the rows shown): **TTPs (N)**; **Arsenal (N)**, which tells *attributed* (a source says it uses it, it carries its name or several sources agree) from *mentioned alongside* (a single source names it together with the actor); **CVE (N)** (Recorded Future, OpenCTI, Picus and MITRE ATT&CK, which names them in the group's procedures and campaigns — its sentence is shown as *Evidence*; crossed with today's CISA KEV catalog — also for history entries —: listed CVEs first, with the date CISA added them and a *Ransomware* mark when CISA knows of ransomware campaigns using them; then those with public exploit code, from today's Exploit-DB and Metasploit indexes — *Metasploit* in red when an exploit module weaponises it (its best rank in the tooltip), *MSF auxiliary* when there are only scanners or checks, *Exploit-DB N* with the number of exploits —; the button counts both; the CVE opens NVD, *Look up* runs it through the CVE sources); **IOCs (N)** (IPs, domains, URLs and hashes Recorded Future and OpenCTI tie to the actor, highest risk first, with who gives the risk; *Look up* runs each one); and **Reports and campaigns (N)** (OpenCTI reports, campaigns and incidents and the OTX pulses that name the actor, with date, kind, source and a link to the original).
  - **Country** works like an IP's country: each source's value is normalised to one ISO code ("RU", "Russian Federation", "Russia-based" → RU Russia) and each country is listed once with the sources that give it — MITRE ATT&CK (its description: "China-based", "attributed to Russia's…"), Malpedia (country, state sponsor), Recorded Future ("China Nation State Sponsored") and OpenCTI (*originates-from*) —; the one most sources give comes first, with a warning when they disagree. It is not the *most targeted countries*, which are its victims'.
  - Before building it, the report checks **which actor each source identified** and groups them by shared names: a confirmed actor (a curated catalogue matched exactly, or two sources agree) gets the Summary as is; a single-source or closest match, a Recorded Future forum member ("a person or handle, not a threat group") or sources that matched different actors (with a link to search each of the others) get a warning line on top; and when no source identifies an actor there is no Summary, only *Did you mean…* suggestions and OTX's unverified free-text mentions.
  - The per-source cards show no subscore chip or R weight for an actor (there is no Risk), only K. History entries open in the same report.
- **CVSS · Exploited (KEV) · EPSS** — for CVE lookups: the CVSS score and severity, whether it's a known exploited vulnerability (reported by CISA KEV, VulnCheck KEV and NVD) and the EPSS probability with its percentile. The NVD publication date is the CVE's *first seen*. **Public exploit code** shows, per source, the exploits in Exploit-DB (with how many OffSec verified), the Metasploit modules (exploit modules and their best rank, or only auxiliary ones) and the GitHub repositories that claim a proof of concept (PoC-in-GitHub, unverified).

### Matrix view and breakdown

- **View matrix** plots Knowledge (X) × Risk (Y) and replays the verdict source by source from (0, 0), by risk weight, then knowledge weight. Hover a step to highlight it.
- **How is this calculated?** shows every source's contribution (weight, depth, subscore) and the formulas filled in with the lookup's numbers.

### Per-source cards

Each card links to the indicator on the original tool and has a `RAW` button with the exact JSON it returned. Its badge keeps these situations apart:

| Badge | Meaning |
|---|---|
| Solid pill (green → red) | An actual 0–10 risk verdict. `0` is an explicit "evaluated and clean". |
| `No results` (soft, yellow) | The source has no record of the indicator. |
| `No score` (soft, yellow) | Real data, but nothing to score (Shodan host, IPinfo geolocation). |
| `Error` (soft, red) | The lookup failed; the card says why (invalid key, rate limit, timeout…). |
| `Disabled` (grey, power icon) | Switched off on the home page: not queried, not counted in either score. Shown at the end of the list. (Sources without an API key are not shown at all.) |

## 4. History and search frequency

Every completed lookup is stored in `backend/data/history.db` with the user who ran it (lookups made through the [API](api.md) are tagged **API**) and a **frozen snapshot**: both scores, the quadrant, every source's contribution and raw response. **History** (header) lists them, optionally filtered by indicator; opening one shows the result exactly as it was — later weight changes never rewrite history. Entries from before the two-score model only have a Risk Score. **Run again** (on each row and at the top of an entry; Analysts and Admins) runs a live lookup of the same indicator: artifacts with the same type, actors with the saved name, companies with their pinned `Name (domain, Q-id, LEI)`, so nothing has to be picked again.

<a id="recent-lookups"></a>**Recent lookups.** If the same indicator was looked up in the last 30 days (an admin can [change it](admin.md#recent-lookups)), by you or by any other user, the results page (artifacts, actors and companies) asks before querying the sources. It shows who ran that lookup, how long ago, its verdict and how many sources responded. **Open that result** shows the History entry for free; **Run a live lookup** queries the sources again, and is the highlighted button when that result is more than 24 hours old. Reloading a results page, or going back to it, asks too, so it no longer spends a token by accident. **Run again** in History doesn't ask. Lookups that fewer than half of the sources connected now responded to are never offered, nor reused by **Bulk**.

The **Search Frequency** card counts how many *other* times the same indicator was looked up (the current lookup never counts itself). Its colour is whichever window reads most severe; any hit within 72 h is at least yellow:

| Level | 24 h | 72 h | 30 d |
|---|:-:|:-:|:-:|
| ⬜ Grey — no other activity | 0 | 0 | 0 |
| 🟩 Green — stale only | — | — | 1–3 |
| 🟨 Yellow | 1–2 | 1–4 | 4–8 |
| 🟧 Orange | 3–4 | 5–7 | 9–15 |
| 🟥 Red | 5+ | 8+ | 16+ |

Click the card to open History filtered to that indicator.

### Sharing artifacts (MISP)

The **Share** tab, next to Artifacts, Actors and Companies, creates an event in a MISP with the artifacts you choose. Admins can use it, and so can the analysts an admin allows to share, once an admin has added the destination on [Connectors](admin.md#connectors-api-keys-misp-and-opencti) (**Share** section). Artifacts can come from:

- **Artifacts from History**, in the tab: tick them in the list. It shows the latest lookups, and the search covers the whole History.
- **Add artifacts by hand**, in the tab: one per line, the type is detected.
- **Upload to MISP** on the results page (once every source has answered), in a History entry, on several ticked History rows or in a finished **Bulk** batch. It opens the Share tab with them. These buttons only appear when there is a destination.

Give the event a name, set its date, threat level and analysis status, and choose its tags among the optional ones an admin set up for the destination. Tags shown in a named group (e.g. *TLP · choose one*) allow only one choice: picking another replaces it; if the group says *required*, the event can't be uploaded until one is chosen. The destination's fixed tags, shown with a padlock, are always added. The distribution is also set by the admin and shown under the destination. Then review each artifact: MISP type, category, **IDS** flag (`to_ids`) and comment. Up to 500 artifacts per event; threat actors and companies can't be uploaded.

- **IDS** is ticked only for lookups whose Risk reached the threshold. Hand-written artifacts start unticked, and ASNs and CVEs never carry it. If the admin made it mandatory for the destination, every other artifact is flagged and the box can't be changed. Other tools may alert on or block flagged values.
- The **comment** holds only the date, both scores and the quadrant, never data from the sources.
- A **warning** lists the artifacts already uploaded to that MISP from IntelChecker, with the event they are in, its date and who created it. You can still upload them. It only counts events created from IntelChecker, from its own record.
- **Under each artifact** are the ids of every event of that MISP it is in, whoever created them. To find them, the values are sent to the destination as soon as you add them.
- The event is always created **unpublished**. A **Publish** button appears afterwards only if an admin allowed it; publishing may synchronise the event with other organisations.
- After a timeout, **Retry** looks for the event first, so it is never created twice. Artifacts or tags MISP refuses are listed with the result.

The results page and the History entry link the events an artifact was uploaded to. Your own uploads don't count as evidence: the MISP card mentions them, but neither score uses them. This also holds if the event is synchronised to another of your instances.

### Checking in our infrastructure (Check)

The **Check** tab, next to Share, looks for an IP, domain, URL or hash in the security tools that admins have set up, grouped by customer, network or infrastructure (*groups*). Analysts see only the groups an admin made them members of; admins see all of them. A check queries no intel source and costs no lookup token.

Type or paste the artifact (defanged values are accepted and the type is detected; ASNs, CVEs, actors and companies don't apply), choose the groups (all of them are listed and checked by default: click a name to uncheck it or check it again, or use **Check all** / **Uncheck all**; you can also search by name and check a whole kind at once) and press **Check**. Each tool is asked on its own and its card appears as soon as it answers. The line above the cards counts in how many tools it was **seen**, **blocked**, **allowed**, listed or detected, left no trace, or failed. From a lookup's results, a History entry or its row in History, the **Check in our infrastructure** button (or the scan icon of the row) opens this tab with the artifact and its type already filled in, without running it: choose the groups and press **Check**. The button only shows when a tool of your groups can check that kind of artifact. Each card shows what that tool found:

| Section | What it means | Tools |
|---|---|---|
| **Seen in the telemetry** | Devices or incidents where the artifact appeared, with how many events and when | CrowdStrike (hosts that ran / contacted it), Defender (Advanced Hunting, up to 30 days), Trend Vision One (endpoint activity, up to 30 days), Imperva (Attack Analytics incidents led by that IP), Google SecOps (events of every log source of the SIEM, with the assets and sources, up to 90 days), Google SecOps SOAR (the entity in each environment: in how many cases, suspicious, internal asset) |
| **Lists, IOCs and rules** | Custom IOCs, indicators, network lists, ACLs and policies that hold it, with their action: *Blocked*, *Detection*, *Allowed* or just *Listed* | CrowdStrike, Defender, Trend Vision One (suspicious objects: block or log; exceptions: allowed), Akamai (network lists), Imperva (site ACLs, account policies) |
| **Alerts** | Alerts about that hash, or SOAR cases in which it is an involved entity (open / closed and why) | CrowdStrike, Google SecOps SOAR |
| **Protected sites** | The domain is one of the sites the tool serves / protects | Akamai (properties), Imperva (sites) |

- Most tools search a URL in the telemetry by its host; Defender also looks for the full URL among its indicators. Trend Vision One, Google SecOps and Google SecOps SOAR search the full URL exactly.
- **Allowed** is worth reading: an explicit allow means that tool won't stop it.
- *Not applicable* means the tool can't check that kind of artifact (e.g. a hash in Akamai or Imperva). *Incomplete* means one of its sections failed, usually because its credentials lack that permission: the message says which one.
- How each tool searches, request by request: [check-tools.md](check-tools.md).
- Every check is recorded with who ran it and what each tool answered; **Recent checks**, under the form, opens them again. Analysts see only the results of their groups.

## 5. What leaves your network

Lookups are **passive**: IntelChecker only searches what each source already has. It never submits a file, URL or sample for analysis or scanning: urlscan.io searches its public index, ANY.RUN and Hybrid Analysis their existing reports.

- The indicator itself is still sent to every enabled source that supports its type, so **the provider sees what you looked up**.
- Sources that download a whole list (Tor exit nodes, OpenPhish, SSLBL, Feodo Tracker, CISA KEV, Exploit-DB, Metasploit, MITRE ATT&CK) check it on the server: the indicator is not sent to them. Spamhaus is asked over DNS, through your resolver. BORME is searched on a local index; only the issues where the company appears are then requested.
- **Share** is the exception: it sends the artifacts you choose, with their comments, to the destination MISP.
- **Check** sends the artifact you check to the APIs of the tools of the chosen groups (CrowdStrike, Microsoft, Akamai, Imperva clouds), with the credentials an admin set up for them.
- Switch a source off with its toggle under the search box (remembered in this browser). Admins decide which sources are configured on **Connectors**; the credential and limitations of each one are in [connectors.md](connectors.md).
- For sensitive investigations, leave only your own MISP / OpenCTI instances and the sources you trust enabled.
