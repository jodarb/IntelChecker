# Connectors

Every source IntelChecker can query: the indicator types it supports, the credential it needs and whether that credential is free. Per-source notes (how each one is queried, limits, scoring caveats) are in [sources.md](sources.md); scoring rules per source in [admin.md § 6](admin.md#6-reference-defaults-and-scoring-rules-per-source).

Credentials are managed by admins on the **Connectors** page (set, replace, remove, **Test**, no restart). The variable names below also work in `backend/.env` as a fallback; a value saved on Connectors wins. A source without its credential shows as *Not configured* and is left out of both scores.

## Indicator types

| Source | IP | Domain | URL | Hash | ASN | Threat Actor | CVE | Company |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| [AbuseIPDB](https://www.abuseipdb.com) | ✅ |  |  |  |  |  |  |  |
| [VirusTotal](https://www.virustotal.com) | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [ThreatFox · abuse.ch](https://threatfox.abuse.ch) | ✅ |  |  | ✅ |  |  |  |  |
| [URLhaus · abuse.ch](https://urlhaus.abuse.ch) | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [MalwareBazaar · abuse.ch](https://bazaar.abuse.ch) |  |  |  | ✅ |  |  |  |  |
| [YARAify · abuse.ch](https://yaraify.abuse.ch) |  |  |  | ✅ |  |  |  |  |
| [SSLBL · abuse.ch](https://sslbl.abuse.ch) *(certificate SHA-1)* |  |  |  | ✅ |  |  |  |  |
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
| [Hybrid Analysis](https://hybrid-analysis.com) *(Falcon Sandbox)* | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [urlscan.io](https://urlscan.io) |  | ✅ | ✅ |  |  |  |  |  |
| [Shodan](https://www.shodan.io) | ✅ |  |  |  | ✅ |  |  |  |
| [IPinfo](https://ipinfo.io) | ✅ |  |  |  |  |  |  |  |
| [RIPEstat](https://stat.ripe.net) | ✅ |  |  |  | ✅ |  |  |  |
| [Tor Exit Nodes (dan.me.uk)](https://www.dan.me.uk/tornodes) | ✅ |  |  |  |  |  |  |  |
| RDAP *(domain registration / age)* |  | ✅ | ✅ |  |  |  |  |  |
| [Tranco](https://tranco-list.eu) *(top 1M domains)* |  | ✅ |  |  |  |  |  |  |
| [CIRCL Passive DNS](https://www.circl.lu/services/passive-dns/) | ✅ | ✅ |  |  |  |  |  |  |
| [CIRCL hashlookup](https://hashlookup.circl.lu) *(known-good files)* |  |  |  | ✅ |  |  |  |  |
| [MITRE ATT&CK](https://attack.mitre.org) |  |  |  |  |  | ✅ |  |  |
| [Malpedia](https://malpedia.caad.fkie.fraunhofer.de) |  |  |  |  |  | ✅ |  |  |
| [ransomware.live](https://www.ransomware.live) *(leak-site victims, group profiles)* |  |  |  |  |  | ✅ |  | ✅ |
| [NVD (NIST)](https://nvd.nist.gov) *(CVSS, CWE, affected products)* |  |  |  |  |  |  | ✅ |  |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) *(known exploited)* |  |  |  |  |  |  | ✅ |  |
| [VulnCheck KEV](https://vulncheck.com/kev) *(known exploited, earlier and wider than CISA)* |  |  |  |  |  |  | ✅ |  |
| [EPSS · FIRST](https://www.first.org/epss) *(exploitation probability)* |  |  |  |  |  |  | ✅ |  |
| [Wikidata](https://www.wikidata.org) *(sector, countries, subsidiaries)* |  |  |  |  |  |  |  | ✅ |
| [GLEIF](https://www.gleif.org) *(legal entity, LEI, parent / subsidiaries)* |  |  |  |  |  |  |  | ✅ |
| [SEC EDGAR](https://www.sec.gov/edgar) *(US-listed companies: SIC industry, incorporation, subsidiaries)* |  |  |  |  |  |  |  | ✅ |
| [Companies House](https://find-and-update.company-information.service.gov.uk) *(UK register)* |  |  |  |  |  |  |  | ✅ |
| [Annuaire des Entreprises](https://annuaire-entreprises.data.gouv.fr) *(French register)* |  |  |  |  |  |  |  | ✅ |
| [Hudson Rock](https://www.hudsonrock.com/free-tools) *(infostealer infections, by domain)* |  |  |  |  |  |  |  | ✅ |
| [Have I Been Pwned](https://haveibeenpwned.com) *(public breaches, by domain)* |  |  |  |  |  |  |  | ✅ |
| [GDELT](https://www.gdeltproject.org) *(incident news, 90 days)* |  |  |  |  |  |  |  | ✅ |
| Threat landscape *(most likely actors: ransomware.live, MISP Galaxy, MITRE ATT&CK, OpenCTI)* |  |  |  |  |  |  |  | ✅ |
| [MISP](https://www.misp-project.org) *(any number of instances)* | ✅ | ✅ | ✅ | ✅ |  |  |  |  |
| [OpenCTI](https://filigran.io/platforms/opencti/) *(any number of instances, 6.0+)* | ✅ | ✅ | ✅ | ✅ |  | ✅ | ✅ |  |

## Credentials

**—** means no credential at all; *optional* means the source works without one.

| Source | Credential | Free |
|---|---|:---:|
| [AbuseIPDB](https://www.abuseipdb.com) | [`ABUSEIPDB_API_KEY`](https://www.abuseipdb.com/api) | ✅ |
| [VirusTotal](https://www.virustotal.com) | [`VIRUSTOTAL_API_KEY`](https://www.virustotal.com/gui/join-us) | ✅ |
| [ThreatFox · abuse.ch](https://threatfox.abuse.ch) | [`ABUSECH_AUTH_KEY`](https://auth.abuse.ch/register) | ✅ |
| [URLhaus · abuse.ch](https://urlhaus.abuse.ch) | [`ABUSECH_AUTH_KEY`](https://auth.abuse.ch/register) | ✅ |
| [MalwareBazaar · abuse.ch](https://bazaar.abuse.ch) | [`ABUSECH_AUTH_KEY`](https://auth.abuse.ch/register) | ✅ |
| [YARAify · abuse.ch](https://yaraify.abuse.ch) | [`ABUSECH_AUTH_KEY`](https://auth.abuse.ch/register) | ✅ |
| [SSLBL · abuse.ch](https://sslbl.abuse.ch) | — | ✅ |
| [AlienVault OTX](https://otx.alienvault.com) | [`ALIENVAULT_API_KEY`](https://otx.alienvault.com) | ✅ |
| [Kaspersky OpenTIP](https://opentip.kaspersky.com) | [`KASPERSKY_OPENTIP_API_KEY`](https://opentip.kaspersky.com/token) | ✅ daily quota |
| [Recorded Future](https://www.recordedfuture.com) | `RECORDED_FUTURE_API_KEY` | ❌ |
| [CrowdSec CTI](https://www.crowdsec.net/cti) | [`CROWDSEC_API_KEY`](https://app.crowdsec.net/settings/cti-api-keys) | ✅ small monthly quota |
| [GreyNoise](https://greynoise.io) | [`GREYNOISE_API_KEY`](https://viz.greynoise.io/account/) | ✅ 50 / week |
| [Spamhaus](https://www.spamhaus.org) | [`SPAMHAUS_DQS_KEY`](https://www.spamhaus.com/free-trial/sign-up-for-a-free-data-query-service-account/) *optional: only needed behind a public DNS resolver* | ✅ |
| [Google Safe Browsing](https://safebrowsing.google.com) | [`GOOGLE_SAFE_BROWSING_API_KEY`](https://developers.google.com/safe-browsing/v4/get-started) | ✅ |
| [OpenPhish](https://openphish.com) | — | ✅ |
| [PhishTank](https://phishtank.org) | [`PHISHTANK_API_KEY`](https://phishtank.org/api_register.php) *optional: higher priority* | ✅ |
| [TweetFeed](https://tweetfeed.live) | — | ✅ |
| [ANY.RUN](https://any.run) | `ANYRUN_API_KEY` | ❌ |
| [Hybrid Analysis](https://hybrid-analysis.com) | [`HYBRID_ANALYSIS_API_KEY`](https://hybrid-analysis.com/my-account?tab=%23api-key-tab) | ✅ |
| [urlscan.io](https://urlscan.io) | [`URLSCAN_API_KEY`](https://urlscan.io/user/signup) | ✅ |
| [Shodan](https://www.shodan.io) | [`SHODAN_API_KEY`](https://account.shodan.io/register) | ✅ |
| [IPinfo](https://ipinfo.io) | [`IPINFO_API_KEY`](https://ipinfo.io/signup) | ✅ |
| [RIPEstat](https://stat.ripe.net) | — | ✅ |
| [Tor Exit Nodes (dan.me.uk)](https://www.dan.me.uk/tornodes) | — | ✅ |
| RDAP | — | ✅ |
| [Tranco](https://tranco-list.eu) | — | ✅ |
| [CIRCL Passive DNS](https://www.circl.lu/services/passive-dns/) | [`CIRCL_PDNS_CREDENTIALS`](https://www.circl.lu/services/passive-dns/) (`user:password`) | ✅ on request |
| [CIRCL hashlookup](https://hashlookup.circl.lu) | — | ✅ |
| [MITRE ATT&CK](https://attack.mitre.org) | — | ✅ |
| [Malpedia](https://malpedia.caad.fkie.fraunhofer.de) | [`MALPEDIA_API_KEY`](https://malpedia.caad.fkie.fraunhofer.de/user/register) *optional: higher rate limit* | ✅ |
| [ransomware.live](https://www.ransomware.live) | — | ✅ |
| [NVD (NIST)](https://nvd.nist.gov) | [`NVD_API_KEY`](https://nvd.nist.gov/developers/request-an-api-key) *optional: 5 → 50 requests / 30 s* | ✅ |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | — | ✅ |
| [VulnCheck KEV](https://vulncheck.com/kev) | [`VULNCHECK_API_KEY`](https://vulncheck.com/settings/tokens) *(Community)* | ✅ |
| [EPSS · FIRST](https://www.first.org/epss) | — | ✅ |
| [Wikidata](https://www.wikidata.org) | — | ✅ |
| [GLEIF](https://www.gleif.org) | — | ✅ |
| [SEC EDGAR](https://www.sec.gov/edgar) | [`SEC_EDGAR_USER_AGENT`](https://www.sec.gov/search-filings/edgar-search-assistance/accessing-edgar-data) — not a key: your organisation and a contact email, e.g. `Acme SOC soc@acme.com` | ✅ |
| [Companies House](https://find-and-update.company-information.service.gov.uk) | [`COMPANIES_HOUSE_API_KEY`](https://developer.company-information.service.gov.uk/get-started) | ✅ |
| [Annuaire des Entreprises](https://annuaire-entreprises.data.gouv.fr) | — | ✅ |
| [Hudson Rock](https://www.hudsonrock.com/free-tools) | — | ✅ |
| [Have I Been Pwned](https://haveibeenpwned.com) | — | ✅ |
| [GDELT](https://www.gdeltproject.org) | — | ✅ |
| Threat landscape | — | ✅ |
| [MISP](https://www.misp-project.org) | URL + API key per instance (`MISP_<N>_NAME` / `_URL` / `_KEY` / …) | n/a |
| [OpenCTI](https://filigran.io/platforms/opencti/) | URL + a user's API token per instance (`OPENCTI_<N>_NAME` / `_URL` / `_KEY` / …) | n/a |

## Where credentials are stored

Keys saved on Connectors go to `backend/data/connectors.json`, with permissions 0600 and in clear like `.env`, so protect the volume and its backups. Each key is listed by its last four characters; an admin can reveal one on demand, and every reveal is logged.

MISP and OpenCTI instances are best added on Connectors (TLS / mTLS options included, see [sources.md](sources.md)). `MISP_<N>_*` / `OPENCTI_<N>_*` variables in `.env` are used only until the first MISP / OpenCTI change on Connectors, which copies them over.
