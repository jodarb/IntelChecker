# Connectors

Every source IntelChecker can query: the indicator types it supports, the credential it needs and its main limitations (quotas, licences, coverage). Per-source notes (how each one is queried, limits, scoring caveats) are in [sources.md](sources.md); scoring rules per source in [admin.md § 6](admin.md#6-reference-defaults-and-scoring-rules-per-source).

The security tools of the **Check** tab (CrowdStrike, Defender, Akamai, Imperva) aren't sources: they are set up per group in that tab and described in [check-tools.md](check-tools.md).

Credentials are managed by admins on the **Connectors** page (set, replace, remove, **Test**, no restart). The variable names below also work in `backend/.env` as a fallback; a value saved on Connectors wins. A source without its credential shows as *Not configured* and is left out of both scores.

## Indicator types

| Source | IP | Domain | URL | Hash | ASN | Threat Actor | CVE | Company |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| [AbuseIPDB](https://www.abuseipdb.com) | ✅ |  |  |  |  |  |  |  |
| [VirusTotal](https://www.virustotal.com) | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [ThreatFox · abuse.ch](https://threatfox.abuse.ch) | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [URLhaus · abuse.ch](https://urlhaus.abuse.ch) | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [MalwareBazaar · abuse.ch](https://bazaar.abuse.ch) |  |  |  | ✅ |  |  |  |  |
| [YARAify · abuse.ch](https://yaraify.abuse.ch) |  |  |  | ✅ |  |  |  |  |
| [SSLBL · abuse.ch](https://sslbl.abuse.ch) *(certificate SHA-1)* |  |  |  | ✅ |  |  |  |  |
| [Feodo Tracker · abuse.ch](https://feodotracker.abuse.ch) *(botnet C&C history)* | ✅ |  |  |  |  |  |  |  |
| [AlienVault OTX](https://otx.alienvault.com) | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ |  |
| [Kaspersky OpenTIP](https://opentip.kaspersky.com) | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [Recorded Future](https://www.recordedfuture.com) *(+ Insikt links, Threat Map)* | ✅ | ✅ | ✅ | ✅ |  | ✅ |  | ✅ |
| [CrowdSec CTI](https://www.crowdsec.net/cti) | ✅ |  |  |  |  |  |  |  |
| [GreyNoise](https://greynoise.io) *(Community)* | ✅ |  |  |  |  |  |  |  |
| [Spamhaus](https://www.spamhaus.org) *(ZEN, DBL, ASN-DROP)* | ✅ | ✅ | ✅ |  | ✅ |  |  |  |
| [Google Safe Browsing](https://safebrowsing.google.com) |  |  | ✅ |  |  |  |  |  |
| [OpenPhish](https://openphish.com) *(community feed)* | ✅ | ✅ | ✅ |  |  |  |  |  |
| [PhishTank](https://phishtank.org) |  |  | ✅ |  |  |  |  |  |
| [TweetFeed](https://tweetfeed.live) | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [ANY.RUN](https://any.run) *(TI Lookup)* | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [Triage](https://tria.ge) *(sandbox analyses; IP / domain / URL: C2s in extracted malware configs)* | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [ipapi.is](https://ipapi.is) *(VPN, proxy, Tor, hosting)* | ✅ |  |  |  |  |  |  |  |
| [Spur](https://spur.us) *(VPN and proxy services, residential proxies)* | ✅ |  |  |  |  |  |  |  |
| [Hybrid Analysis](https://hybrid-analysis.com) *(Falcon Sandbox)* | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [urlscan.io](https://urlscan.io) |  | ✅ | ✅ |  |  |  |  |  |
| [Shodan](https://www.shodan.io) | ✅ |  |  |  | ✅ |  |  |  |
| [IPinfo](https://ipinfo.io) | ✅ |  |  |  |  |  |  |  |
| [RIPEstat](https://stat.ripe.net) | ✅ |  |  |  | ✅ |  |  |  |
| [Tor Exit Nodes (dan.me.uk)](https://www.dan.me.uk/tornodes) | ✅ |  |  |  |  |  |  |  |
| RDAP *(domain registration / age)* |  | ✅ | ✅ |  |  |  |  |  |
| [Tranco](https://tranco-list.eu) *(top 1M domains)* |  | ✅ |  |  |  |  |  |  |
| Certificate Transparency *([crt.sh](https://crt.sh), [Cert Spotter](https://sslmate.com/certspotter/): subdomains, first certificate)* |  | ✅ | ✅ |  |  |  |  |  |
| [CIRCL Passive DNS](https://www.circl.lu/services/passive-dns/) | ✅ | ✅ |  |  |  |  |  |  |
| [CIRCL hashlookup](https://hashlookup.circl.lu) *(known-good files)* |  |  |  | ✅ |  |  |  |  |
| [MITRE ATT&CK](https://attack.mitre.org) |  |  |  |  |  | ✅ |  |  |
| [Malpedia](https://malpedia.caad.fkie.fraunhofer.de) |  |  |  |  |  | ✅ |  |  |
| [ransomware.live](https://www.ransomware.live) *(leak-site victims, group profiles)* |  |  |  |  |  | ✅ |  | ✅ |
| [NVD (NIST)](https://nvd.nist.gov) *(CVSS, CWE, affected products)* |  |  |  |  |  |  | ✅ |  |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) *(known exploited)* |  |  |  |  |  |  | ✅ |  |
| [VulnCheck KEV](https://vulncheck.com/kev) *(known exploited, earlier and wider than CISA)* |  |  |  |  |  |  | ✅ |  |
| [EPSS · FIRST](https://www.first.org/epss) *(exploitation probability)* |  |  |  |  |  |  | ✅ |  |
| [OSV](https://osv.dev) *(open source advisories, GitHub's included: affected packages, fixed versions)* |  |  |  |  |  |  | ✅ |  |
| [Exploit-DB](https://www.exploit-db.com) *(public exploits)* |  |  |  |  |  |  | ✅ |  |
| [Metasploit](https://github.com/rapid7/metasploit-framework) *(exploit and auxiliary modules)* |  |  |  |  |  |  | ✅ |  |
| [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) *(GitHub proof-of-concept repositories)* |  |  |  |  |  |  | ✅ |  |
| [Picus](https://www.picussecurity.com) *(Threat Library: simulated threats emulating the actor / exploiting the CVE)* |  |  |  |  |  | ✅ | ✅ |  |
| [Wikidata](https://www.wikidata.org) *(sector, countries, subsidiaries)* |  |  |  |  |  |  |  | ✅ |
| [GLEIF](https://www.gleif.org) *(legal entity, LEI, parent / subsidiaries)* |  |  |  |  |  |  |  | ✅ |
| [SEC EDGAR](https://www.sec.gov/edgar) *(US-listed companies: SIC industry, incorporation, subsidiaries)* |  |  |  |  |  |  |  | ✅ |
| [Companies House](https://find-and-update.company-information.service.gov.uk) *(UK register)* |  |  |  |  |  |  |  | ✅ |
| [Annuaire des Entreprises](https://annuaire-entreprises.data.gouv.fr) *(French register)* |  |  |  |  |  |  |  | ✅ |
| [BORME](https://www.boe.es/diario_borme/) *(Spanish company register: acts of the last year)* |  |  |  |  |  |  |  | ✅ |
| [Hudson Rock](https://www.hudsonrock.com/free-tools) *(infostealer infections, by domain)* |  |  |  |  |  |  |  | ✅ |
| [Have I Been Pwned](https://haveibeenpwned.com) *(public breaches, by domain)* |  |  |  |  |  |  |  | ✅ |
| [GDELT](https://www.gdeltproject.org) *(incident news, 90 days)* |  |  |  |  |  |  |  | ✅ |
| Threat landscape *(most likely actors: ransomware.live, MISP Galaxy, MITRE ATT&CK, OpenCTI)* |  |  |  |  |  |  |  | ✅ |
| [MISP](https://www.misp-project.org) *(any number of instances)* | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [OpenCTI](https://filigran.io/platforms/opencti/) *(any number of instances, 6.0+)* | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ |  |

## Credentials

**—** means no credential at all; *optional* means the source works without one.

| Source | Credential | Limitations |
|---|---|---|
| [AbuseIPDB](https://www.abuseipdb.com) | [`ABUSEIPDB_API_KEY`](https://www.abuseipdb.com/api) | Free key with a daily request quota. |
| [VirusTotal](https://www.virustotal.com) | [`VIRUSTOTAL_API_KEY`](https://www.virustotal.com/gui/join-us) | Free key: 4 requests / min. Each lookup (and each **Test**) makes 2 requests: the object and its community comments. The public API is not for commercial use. |
| [ThreatFox · abuse.ch](https://threatfox.abuse.ch) | [`ABUSECH_AUTH_KEY`](https://auth.abuse.ch/register) | Free abuse.ch key, shared with URLhaus, MalwareBazaar and YARAify. |
| [URLhaus · abuse.ch](https://urlhaus.abuse.ch) | [`ABUSECH_AUTH_KEY`](https://auth.abuse.ch/register) | Same abuse.ch key as ThreatFox. |
| [MalwareBazaar · abuse.ch](https://bazaar.abuse.ch) | [`ABUSECH_AUTH_KEY`](https://auth.abuse.ch/register) | Same abuse.ch key as ThreatFox. |
| [YARAify · abuse.ch](https://yaraify.abuse.ch) | [`ABUSECH_AUTH_KEY`](https://auth.abuse.ch/register) | Same abuse.ch key as ThreatFox. Community YARA rules are often generic. |
| [SSLBL · abuse.ch](https://sslbl.abuse.ch) | — | Certificate SHA-1 fingerprints only; list refreshed hourly. Its IP and JA3 lists are no longer maintained and not used. |
| [Feodo Tracker · abuse.ch](https://feodotracker.abuse.ch) | — | Aggressive list (every C&C since 2021), refreshed hourly. Almost empty since the takedowns (Emotet 2021, Operation Endgame 2024): matches are mostly historical and score less the older they are. |
| [AlienVault OTX](https://otx.alienvault.com) | [`ALIENVAULT_API_KEY`](https://otx.alienvault.com) | Free key. Actor search is full-text over community pulses, not a curated database. CVE lookups give up after 25 s. |
| [Kaspersky OpenTIP](https://opentip.kaspersky.com) | [`KASPERSKY_OPENTIP_API_KEY`](https://opentip.kaspersky.com/token) | Free key with a daily quota. No SHA-512. |
| [Recorded Future](https://www.recordedfuture.com) | `RECORDED_FUTURE_API_KEY` | Paid licence. Company and Threat Map need the matching API privileges; CVEs are not queried (separate Vulnerability licence). |
| [CrowdSec CTI](https://www.crowdsec.net/cti) | [`CROWDSEC_API_KEY`](https://app.crowdsec.net/settings/cti-api-keys) | Free Community key: about 120 lookups / month. Mind it when bulk-testing. |
| [GreyNoise](https://greynoise.io) | [`GREYNOISE_API_KEY`](https://viz.greynoise.io/account/) | Free Community API: 50 lookups / week. |
| [Spamhaus](https://www.spamhaus.org) | [`SPAMHAUS_DQS_KEY`](https://www.spamhaus.com/free-trial/sign-up-for-a-free-data-query-service-account/) *optional: only needed behind a public DNS resolver* | Refuses queries through public DNS resolvers (8.8.8.8, 1.1.1.1…) unless a DQS key is set. Free for low-volume, non-commercial use. |
| [Google Safe Browsing](https://safebrowsing.google.com) | [`GOOGLE_SAFE_BROWSING_API_KEY`](https://developers.google.com/safe-browsing/v4/get-started) | Free key, for non-commercial use (Google's Web Risk API is the commercial one). |
| [OpenPhish](https://openphish.com) | — | Community feed only: a few hundred currently active URLs, refreshed hourly. |
| [PhishTank](https://phishtank.org) | [`PHISHTANK_API_KEY`](https://phishtank.org/api_register.php) *optional: higher priority* | Works anonymously; the key only gives higher priority. |
| [TweetFeed](https://tweetfeed.live) | — | Unvetted community reports from the last 365 days; never gives a clean verdict. |
| [ANY.RUN](https://any.run) | `ANYRUN_API_KEY` | Paid licence with TI Lookup access. Searches existing sandbox intel (~180 days); never detonates anything. |
| [Hybrid Analysis](https://hybrid-analysis.com) | [`HYBRID_ANALYSIS_API_KEY`](https://hybrid-analysis.com/my-account?tab=%23api-key-tab) | Free key. Searches existing reports only; never submits. |
| [Triage](https://tria.ge) | [`TRIAGE_API_KEY`](https://tria.ge/account) + instance (same row of the Connectors page: public cloud `https://tria.ge`, private cloud `https://private.tria.ge` or Recorded Future Sandbox `https://sandbox.recordedfuture.com`, `us-sandbox…`, `apj-sandbox…`; stored as `TRIAGE_API_URL`, which `.env` can also set) | Free researcher account on the public cloud. Searches existing analyses only; never submits. Reads the overview of the three newest finished analyses. |
| [ipapi.is](https://ipapi.is) | [`IPAPI_IS_API_KEY`](https://ipapi.is/app/signup) | Free account: 1,000 lookups / day. Since 2026-09-01 keyless answers have no VPN / proxy / hosting flags, so the source needs the key. Context only. |
| [Spur](https://spur.us) | [`SPUR_API_TOKEN`](https://app.spur.us/) | Paid plan with Context API access; every lookup and test spends one query. Context only. |
| [urlscan.io](https://urlscan.io) | [`URLSCAN_API_KEY`](https://urlscan.io/user/signup) | Free key. Searches the public scan index only; never submits. |
| [Shodan](https://www.shodan.io) | [`SHODAN_API_KEY`](https://account.shodan.io/register) | Free account key. |
| [IPinfo](https://ipinfo.io) | [`IPINFO_API_KEY`](https://ipinfo.io/signup) | Free key with a monthly request quota. |
| [RIPEstat](https://stat.ripe.net) | — | Routing and registry data only. |
| [Tor Exit Nodes (dan.me.uk)](https://www.dan.me.uk/tornodes) | — | dan.me.uk allows one download every 30 min: refreshed in the background, last copy kept on disk. |
| RDAP | — | Some ccTLDs (.es, .de…) publish no RDAP service. |
| [Tranco](https://tranco-list.eu) | — | About one request per second (spaced by the backend). A subdomain never inherits its parent's rank. |
| Certificate Transparency | — | crt.sh is often overloaded; Cert Spotter then answers, with unexpired certificates only and a small hourly quota. |
| [CIRCL Passive DNS](https://www.circl.lu/services/passive-dns/) | [`CIRCL_PDNS_CREDENTIALS`](https://www.circl.lu/services/passive-dns/) (`user:password`) | Credentials given on request to security teams. |
| [CIRCL hashlookup](https://hashlookup.circl.lu) | — | Known-good files only (NSRL, distribution packages…): most files are not catalogued. |
| [MITRE ATT&CK](https://attack.mitre.org) | — | ~50 MB dataset downloaded from GitHub, cached 24 h; needs internet access. |
| [Malpedia](https://malpedia.caad.fkie.fraunhofer.de) | [`MALPEDIA_API_KEY`](https://malpedia.caad.fkie.fraunhofer.de/user/register) *optional: higher rate limit* | Works without a key; the key raises the rate limit. |
| [ransomware.live](https://www.ransomware.live) | — | Free API: one search per minute, one victims dump every 30 min (cached 6 h, kept on disk). APT groups without a leak site are not tracked. |
| [NVD (NIST)](https://nvd.nist.gov) | [`NVD_API_KEY`](https://nvd.nist.gov/developers/request-an-api-key) *optional: 5 → 50 requests / 30 s* | 5 requests / 30 s without a key, 50 with one. Recent CVEs may not be scored yet. |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | — | Only exploitation CISA has confirmed. Catalog cached 3 h. |
| [VulnCheck KEV](https://vulncheck.com/kev) | [`VULNCHECK_API_KEY`](https://vulncheck.com/settings/tokens) *(Community)* | Free Community token; tokens unused for 30 days expire. |
| [EPSS · FIRST](https://www.first.org/epss) | — | Scores updated daily. |
| [OSV](https://osv.dev) | — | Open source only: proprietary products are not covered. |
| [Exploit-DB](https://www.exploit-db.com) | — | Index (~11 MB) downloaded from OffSec's GitLab mirror every 12 h, kept on disk. Only entries that name the CVE. |
| [Metasploit](https://github.com/rapid7/metasploit-framework) | — | Module index (~12 MB) downloaded from GitHub once a day, kept on disk. |
| [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) | — | Read live from raw.githubusercontent.com. Unverified repositories: some are fake or malware. |
| [Picus](https://www.picussecurity.com) | [`PICUS_REFRESH_TOKEN`](https://apidocs.picussecurity.com/docs/authentication-method) + region (same row of the Connectors page: Global `https://api.picussecurity.com` or EU `https://api.eu.picussecurity.com`; stored as `PICUS_API_URL`, which `.env` can also set) | Customers only. Refresh token from Picus → Settings → Rest API Token, valid up to 6 months. CVEs are only named in free text, so the whole library is indexed once a day. |
| [Wikidata](https://www.wikidata.org) | — | Crowd-sourced: sector, countries and subsidiaries may be missing or out of date. |
| [GLEIF](https://www.gleif.org) | — | Entities with an LEI only; found by exact legal name. |
| [SEC EDGAR](https://www.sec.gov/edgar) | [`SEC_EDGAR_USER_AGENT`](https://www.sec.gov/search-filings/edgar-search-assistance/accessing-edgar-data) — not a key: your organisation and a contact email, e.g. `Acme SOC soc@acme.com` | US-listed registrants only. The SEC refuses requests without a User-Agent naming the operator. |
| [Companies House](https://find-and-update.company-information.service.gov.uk) | [`COMPANIES_HOUSE_API_KEY`](https://developer.company-information.service.gov.uk/get-started) | UK entities only, exact name. |
| [Annuaire des Entreprises](https://annuaire-entreprises.data.gouv.fr) | — | French entities only, exact name or acronym. |
| [BORME](https://www.boe.es/diario_borme/) | — | Exact name, and only companies with an act registered in the last `BORME_DAYS` days (365). The first index download is ~230 MB, in the background. |
| [Hudson Rock](https://www.hudsonrock.com/free-tools) | — | Needs a domain. Counts only: no credentials are retrieved. |
| [Have I Been Pwned](https://haveibeenpwned.com) | — | Needs a domain. Only breaches of the company's own services. |
| [GDELT](https://www.gdeltproject.org) | — | One request every 5 s per IP; news from the last 90 days. A headline is not a confirmed incident. |
| Threat landscape | — | Computed from other sources: only as good as the sector and country they find. |
| [MISP](https://www.misp-project.org) | URL + API key per instance (`MISP_<N>_NAME` / `_URL` / `_KEY` / …) | Searches by value only. Only `to_ids` attributes and the instance's risk tags (set on Connectors) count as a risk verdict. |
| [OpenCTI](https://filigran.io/platforms/opencti/) | URL + a user's API token per instance (`OPENCTI_<N>_NAME` / `_URL` / `_KEY` / …) | OpenCTI 6.0 or newer. Use a dedicated read-only user's token. |

## Where credentials are stored

Keys saved on Connectors go to `backend/data/connectors.json`, with permissions 0600 and in clear like `.env`, so protect the volume and its backups. Each key is listed by its last four characters; an admin can reveal one on demand, and every reveal is logged.

MISP and OpenCTI instances are best added on Connectors (TLS / mTLS options included, see [sources.md](sources.md)). `MISP_<N>_*` / `OPENCTI_<N>_*` variables in `.env` are used only until the first MISP / OpenCTI change on Connectors, which copies them over.
