# Check tools — what each one does and the API calls it makes

The **Check** tab looks for an artifact in the security tools of each group (a customer, a network, an infrastructure). This document describes, for each kind of tool, what it checks, how the artifact is turned into a search, and every request sent to its API, so they can be reviewed, reproduced by hand or allowed through a proxy / firewall. Setting up groups and credentials is in [admin.md § Check groups and tools](admin.md#check-groups-and-tools); reading the results in [user-guide.md § Checking in our infrastructure](user-guide.md#checking-in-our-infrastructure-check).

Code: `backend/app/services/checktools/` (one module per tool, `common.py` for what they share), groups and credentials in `backend/app/core/checks.py`.

## Contents

- [How a check runs](#how-a-check-runs)
- [CrowdStrike Falcon](#crowdstrike-falcon)
- [Microsoft Defender XDR](#microsoft-defender-xdr)
- [Trend Vision One](#trend-vision-one)
- [Akamai](#akamai)
- [Imperva Cloud WAF](#imperva-cloud-waf)
- [Google SecOps](#google-secops)
- [Google SecOps SOAR](#google-secops-soar)

## How a check runs

1. The browser opens the check with `POST /check/runs {indicator, type}`. The artifact is validated there; nothing is sent to any tool yet.
2. For each enabled tool of the chosen groups that supports the type, the browser calls `POST /check/runs/{id}/tools/{tool_id}`, all at once. The backend asks that one tool, saves its answer in `history.db` (`check_results`) and returns it, so each card appears as soon as its tool answers.
3. Tools that don't support the type aren't asked: their card says *Not applicable*.

**The artifact as each tool searches it** (`common.artifact`):

| Type | Value searched |
|---|---|
| IP | The address in its canonical form (`2001:DB8::1` → `2001:db8::1`); `ipv4` or `ipv6` |
| Hash | Lowercase hexadecimal; MD5 (32), SHA-1 (40) or SHA-256 (64) by its length |
| Domain | Lowercase, without a trailing dot |
| URL | The full URL, plus its **host** (a domain or an IP) and its **path**. Most tools only know hosts, so a URL is usually searched by its host: each section below says so |

Values are validated before they reach any query: hexadecimal hashes, parsed IP addresses, host names of letters, digits, `-`, `_` and `.`. A URL may not contain quotes, backslashes, spaces or control characters. So no value can break out of a KQL query, an FQL, OData or `TMV1-Filter` filter, a `TMV1-Query` or a UDM search.

**What a tool answers**: one or more *sections*, each one a kind of evidence:

| Section | Meaning |
|---|---|
| `seen` | The artifact appears in the tool's telemetry: devices, events, incidents |
| `policy` | It is in a list, IOC, indicator, ACL or rule. Each item has an **effect**: `block`, `detect`, `allow` or `listed` (in a list whose use isn't known) |
| `alerts` | Alerts about it |
| `asset` | The domain is one of the sites the tool serves or protects |

Each section is `found`, `none` or `error`. Lists show at most 50 items.

**Errors**: every request has a 20-second limit (30 s for the whole Defender and Imperva clients; 60 s for the searches of Trend Vision One, Google SecOps and Google SecOps SOAR).

| What happens | Code | Effect |
|---|---|---|
| HTTP 401, a refused token request (also when it is an HTTP 400, as Entra ID and Google answer an unknown app or key), or Imperva's result codes 9403 / 9411 / 9415 | `CheckAuthFailed` | The whole tool fails |
| HTTP 403 | `CheckForbidden` | Only that section fails (the credentials lack that permission); the message names it |
| HTTP 429 | `CheckRateLimited` | The whole tool fails |
| HTTP 5xx, timeout, DNS / TLS / connection error | `CheckHttpError`, `CheckTimeout`, `CheckUnreachable` | The whole tool fails |
| Any other HTTP 4xx | `CheckHttpError` | Only that section fails |

OAuth tokens (CrowdStrike, Defender, Google SecOps and the SOAR's service account) are kept in memory until a minute before they expire, per tool and set of credentials. A refused token is discarded.

**Test** (Check → Groups and tools) signs in and makes one harmless request per permission, listed under each tool as *Test*.

---

## CrowdStrike Falcon

**What it tells**: which hosts ran or contacted the artifact (*seen*), whether it is a custom IOC and with which action (*policy*), and, for a hash, the alerts about it (*alerts*).

| | |
|---|---|
| Types | IP, domain, URL (by its host), hash (MD5 and SHA-256: Falcon has no SHA-1 IOCs) |
| Settings | Cloud (`https://api.crowdstrike.com`, `api.us-2`, `api.eu-1`, `api.laggar.gcw`), client ID, client secret, member CID (optional) |
| API client scopes | **IOCs (Indicators of Compromise): Read**, **Hosts: Read**, **IOC Management: Read**, **Alerts: Read** |
| Code | `checktools/crowdstrike.py` |

**Value searched**: the Falcon IOC type and value. A hash goes as `sha256` or `md5`; an IP as `ipv4` / `ipv6`; a domain as `domain`. A URL goes as its host, so `ipv4` / `ipv6` or `domain`.

### Requests

All go to the chosen cloud with `Authorization: Bearer <token>` and `Accept: application/json`.

**1. Token**

```http
POST /oauth2/token
Content-Type: application/x-www-form-urlencoded

client_id=<client id>&client_secret=<secret>[&member_cid=<member CID>]
```

It reads `access_token` and `expires_in`. With a member CID, the parent's API client acts on that child CID (Flight Control / MSSP).

**2. Seen: how many hosts**, *IOCs (Indicators of Compromise): Read*

```http
GET /indicators/aggregates/devices-count/v1?type=<ioc type>&value=<value>
```

It adds up `resources[].device_count`. HTTP 404 means no host. When the count is 0, the next two requests aren't sent.

**3. Seen: which hosts**, *IOCs (Indicators of Compromise): Read*

```http
GET /indicators/queries/devices/v1?type=<ioc type>&value=<value>&limit=50
```

It reads `resources`, a list of device ids.

**4. Seen: host names**, *Hosts: Read*. Optional: if it's refused, the ids are listed instead.

```http
GET /devices/entities/devices/v2?ids=<id>&ids=<id>…   (up to 50)
```

From each device it reads `hostname`, `platform_name`, `os_version`, `first_seen` and `last_seen`.

**5. Policy: custom IOCs**, *IOC Management: Read*

```http
GET /iocs/combined/indicator/v1?filter=type:'<ioc type>'+value:'<value>'&limit=50
```

From each IOC it reads `action`, `severity`, `applied_globally` / `host_groups`, `platforms`, `created_on`, `expiration` and `description`. The effect of each action:

| `action` | Effect |
|---|---|
| `prevent`, `prevent_no_ui` | block |
| `detect` | detect |
| `allow` | allow |
| `no_action`, other | listed |

**6. Alerts: which ones** (MD5 and SHA-256 hashes only), *Alerts: Read*

```http
GET /alerts/queries/alerts/v2?filter=<md5|sha256>:'<hash>'&limit=20&sort=timestamp.desc
```

It reads `resources` (composite ids) and `meta.pagination.total`.

**7. Alerts: their details**, *Alerts: Read*. Only sent when request 6 found any.

```http
POST /alerts/entities/alerts/v2
Content-Type: application/json

{"composite_ids": ["<id>", …]}
```

From each alert it reads `display_name` / `name`, `status`, `severity_name`, `device.hostname` and `timestamp`.

Requests 2–7 run together after the token. A SHA-1 sends none of them: Falcon's IOC types don't include it, and both sections say so.

### Test

| Permission | Request |
|---|---|
| IOCs: Read | `GET /indicators/aggregates/devices-count/v1?type=domain&value=example.com` |
| Hosts: Read | `GET /devices/queries/devices/v1?limit=1` |
| IOC Management: Read | `GET /iocs/queries/indicators/v1?limit=1` |
| Alerts: Read | `GET /alerts/queries/alerts/v2?limit=1` |

### Limitations

- *Seen* is whatever Falcon keeps of that IOC on hosts (its own retention); it says nothing about when, beyond each host's first and last seen.
- SHA-1 hashes can't be checked, and there are no alerts for IPs or domains.
- A URL is only searched by its host: the path isn't.

---

## Microsoft Defender XDR

**What it tells**: which devices saw the artifact in the last days, with how many events and when (*seen*, Advanced Hunting), and whether it is a custom indicator with which action (*policy*).

| | |
|---|---|
| Types | IP, domain, URL (by its host in the telemetry; the full URL and its host in indicators), hash (MD5, SHA-1, SHA-256) |
| Settings | Tenant ID, client (application) ID, client secret, API region (`api`, `api-eu`, `api-us`, `api-uk` `.securitycenter.microsoft.com`), days to look back (1–30, default 30) |
| Application permissions | API *WindowsDefenderATP*: **AdvancedQuery.Read.All**, **Ti.Read.All**, with admin consent |
| Code | `checktools/defender.py` |

### Requests

**1. Token** (Entra ID)

```http
POST https://login.microsoftonline.com/<tenant id>/oauth2/v2.0/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=<client id>&client_secret=<secret>&scope=https://api.securitycenter.microsoft.com/.default
```

It reads `access_token` and `expires_in`. On a refusal, the first line of Entra ID's `error_description` is shown (e.g. `AADSTS7000215: Invalid client secret provided`).

The next two go to the chosen region with `Authorization: Bearer <token>` and run together.

**2. Seen: Advanced Hunting**, *AdvancedQuery.Read.All*

```http
POST /api/advancedqueries/run
Content-Type: application/json

{"Query": "<KQL below>"}
```

Every query groups by device and keeps the latest 51 devices. It shows 50; the 51st only tells that there are more (*More devices than the ones listed*). `<N>` is the number of days to look back.

*Hash*: the column is `MD5`, `SHA1` or `SHA256` depending on the hash. `=~` ignores case.

```kusto
let v = "<hash>";
union (DeviceProcessEvents | where Timestamp > ago(<N>d) and SHA256 =~ v), (DeviceFileEvents | where Timestamp > ago(<N>d) and SHA256 =~ v), (DeviceImageLoadEvents | where Timestamp > ago(<N>d) and SHA256 =~ v), (DeviceEvents | where Timestamp > ago(<N>d) and SHA256 =~ v)
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Actions = make_set(ActionType, 5) by DeviceName
| order by LastSeen desc
| take 51
```

*IP*, or a URL whose host is an IP:

```kusto
let v = "<ip>";
union (DeviceNetworkEvents | where Timestamp > ago(<N>d) and (RemoteIP == v or LocalIP == v)), (DeviceLogonEvents | where Timestamp > ago(<N>d) and RemoteIP == v)
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Actions = make_set(ActionType, 5) by DeviceName
| order by LastSeen desc
| take 51
```

*Domain*, or a URL's host. `has` matches whole terms, so `example.com` also finds `www.example.com`, but not `badexample.com`.

```kusto
let v = "<domain>";
DeviceNetworkEvents | where Timestamp > ago(<N>d) and RemoteUrl has v
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Actions = make_set(ActionType, 5) by DeviceName
| order by LastSeen desc
| take 51
```

It reads `Results[]`: `DeviceName`, `Events`, `FirstSeen`, `LastSeen` and `Actions` (up to 5 `ActionType` values, e.g. `ConnectionSuccess`, `ProcessCreated`, `AntivirusDetection`).

**3. Policy: custom indicators**, *Ti.Read.All*

```http
GET /api/indicators?$filter=indicatorValue eq '<v1>' or indicatorValue eq '<v2>'&$top=50
```

The values asked for:

| Type | Values |
|---|---|
| Hash | The hash in lowercase and in uppercase |
| URL | The full URL and its host |
| IP, domain | The value |

Single quotes are doubled, as OData requires. From each indicator it reads `title`, `indicatorValue`, `indicatorType`, `action`, `severity`, `rbacGroupNames`, `creationTimeDateTimeUtc` and `expirationTime`. The effect of each action:

| `action` | Effect |
|---|---|
| `Block`, `AlertAndBlock`, `BlockAndRemediate` | block |
| `Alert`, `Audit`, `Warn` | detect |
| `Allowed` | allow |

### Test

| Permission | Request |
|---|---|
| AdvancedQuery.Read.All | `POST /api/advancedqueries/run` with `DeviceInfo \| take 1` |
| Ti.Read.All | `GET /api/indicators?$filter=indicatorValue eq 'example.com'&$top=50` |

### Limitations

- Advanced Hunting keeps 30 days, and its API has quotas per tenant (calls per minute and hour, CPU time): many checks in a row can hit them, which shows up as *rate limit reached*.
- Only the device tables (Defender for Endpoint): neither email (Defender for Office) nor identity (Defender for Identity).
- URLs are searched in the telemetry by their host, because `RemoteUrl` usually holds only the host.

---

## Trend Vision One

**What it tells**: which endpoints saw the artifact in the last days, with how many events and when (*seen*, endpoint activity data), and whether it is a suspicious object (block or log) or a suspicious object exception (allow) (*policy*).

| | |
|---|---|
| Types | IP, domain, URL (the full URL in the telemetry; the URL and its host among suspicious objects), hash (MD5, SHA-1, SHA-256; MD5 only in the telemetry) |
| Settings | API region (`api.xdr.trendmicro.com` US, `api.eu.` EU, `api.xdr.trendmicro.co.jp` Japan, `api.sg.` Singapore, `api.au.` Australia, `api.in.` India, `api.mea.` Middle East and Africa), API key, days to look back (1–30, default 30) |
| Role of the API key | **Search**: *View, filter, and search*; **Threat Intelligence → Suspicious Object Management**: *View, filter, and search* |
| Code | `checktools/trendvisionone.py` |

### Requests

Every request goes to `https://<region>/v3.0` with `Authorization: Bearer <API key>` (the key is the token: there is no sign-in step). The two sections run together.

**1. Seen: endpoint activity search**, *Search*

```http
GET /v3.0/search/endpointActivities?startDateTime=<now − N days>&endDateTime=<now>&top=500
TMV1-Query: <query below>
```

Dates are `yyyy-MM-ddThh:mm:ssZ` (UTC). The query is an exact match (`field:"value"`) on every field that can hold the value, joined with `or`:

| Type | `TMV1-Query` |
|---|---|
| SHA-256 | `objectFileHashSha256:"<hash>" or processFileHashSha256:"<hash>" or parentFileHashSha256:"<hash>" or srcFileHashSha256:"<hash>"` |
| SHA-1 | the same fields ending in `Sha1` |
| MD5 | the same fields ending in `Md5` |
| IP | `dst:"<ip>" or src:"<ip>" or objectIp:"<ip>" or objectIps:"<ip>"` |
| Domain | `hostName:"<domain>" or objectHostName:"<domain>"` |
| URL | `request:"<url>"` |

It reads one page of up to 500 events from `items[]` and groups them by `endpointHostName` (or `endpointGuid`): number of events, first and last `eventTime`, and the first `processFilePath` / `objectFilePath` / `request` as detail. If the answer has a `nextLink` there are more events than the ones read (*More events than the ones read*).

**2. Policy: suspicious objects and exceptions**, *Suspicious Object Management*

```http
GET /v3.0/threatintel/suspiciousObjects
TMV1-Filter: fileSha256 eq '<hash>'

GET /v3.0/threatintel/suspiciousObjectExceptions
TMV1-Filter: fileSha256 eq '<hash>'
```

The filter by type:

| Type | `TMV1-Filter` |
|---|---|
| SHA-256 / SHA-1 | `fileSha256 eq '<hash>'` / `fileSha1 eq '<hash>'` |
| MD5 | not asked: a suspicious object can't be an MD5 (*Suspicious objects can't be MD5*) |
| IP / domain | `ip eq '<ip>'` / `domain eq '<domain>'` |
| URL | `url eq '<url>' or domain eq '<host>'` (`ip eq` when the host is an IP) |

Whatever the server returns is matched again here (type and value, ignoring case), so only the artifact's own objects are shown. If a tenant refuses the filter (HTTP 400), the whole list is read page by page following `nextLink` (only on the same API host, so the key never goes elsewhere), up to 20 pages; a longer list is reported as *only its first pages were checked*.

From each suspicious object it reads `type`, the value (the field named by `type`), `scanAction`, `riskLevel`, `description`, `inExceptionList`, `lastModifiedDateTime` and `expiredDateTime`; from each exception `type`, the value, `description` and `lastModifiedDateTime`.

| Item | Effect |
|---|---|
| Suspicious object with `scanAction` `block` | block |
| Suspicious object with `scanAction` `log` | detect |
| Exception | allow |

### Test

| Permission | Request |
|---|---|
| (the key) | `GET /v3.0/healthcheck/connectivity` |
| Search | `GET /v3.0/search/endpointActivities?…&top=1&mode=countOnly` with `TMV1-Query: endpointHostName:"intelchecker-test"`, last day |
| Suspicious Object Management | `GET /v3.0/threatintel/suspiciousObjects` with `TMV1-Filter: domain eq 'intelchecker-test.invalid'` |

### Limitations

- Endpoint activity only (Trend's endpoint sensors): network, email and cloud activity data aren't searched.
- The search is limited to the retention of the tenant (30 days by default) and can take up to a minute; the request waits 60 seconds.
- Only the first 500 events are grouped: an artifact seen very often may show fewer endpoints than it reached.
- Exact matches only: a URL must match the `request` field exactly (scheme, path and query included).

---

## Akamai

**What it tells**: whether an IP is in a **network list** (*policy*), and whether a domain is a hostname of one of the account's **properties**, served and protected by Akamai (*asset*).

| | |
|---|---|
| Types | IP, domain, URL (by its host). Hashes don't apply |
| Settings | API host (`akab-….luna.akamaiapis.net`), client token, client secret, access token, account switch key (optional, for partners managing several accounts) |
| API client access | **Network Lists: READ**, **Property Manager (PAPI): READ** |
| Code | `checktools/akamai.py` |

### Authentication: EdgeGrid

Each request is signed with EdgeGrid (`EG1-HMAC-SHA256`), with no token request first:

1. A UTC `timestamp` (`20261221T08:30:00+0000`) and a random `nonce`.
2. `signing key = Base64(HMAC-SHA256(client secret, timestamp))`.
3. The data to sign: method, `https`, host, path with its query string, empty canonical headers, the content hash (`Base64(SHA-256(body))` of a POST, empty otherwise) and the header below without its signature, joined with tabs.
4. `signature = Base64(HMAC-SHA256(signing key, data))`.

```http
Authorization: EG1-HMAC-SHA256 client_token=<client token>;access_token=<access token>;timestamp=<timestamp>;nonce=<nonce>;signature=<signature>
```

With an account switch key, every request also carries `accountSwitchKey=<key>` in its query string.

### Requests

**1. Policy: network lists** (IP, or a URL whose host is an IP), *Network Lists: READ*

```http
GET /network-list/v2/network-lists?listType=IP&includeElements=true&extended=true
```

It downloads every IP list of the account with its elements, then checks them here. The IP matches an element that is the same address, a CIDR block holding it, or a range `a-b` around it. From each list that holds it, it reads `name`, `uniqueId`, `description`, `productionActivationStatus` and `updateDate`.

The effect is always *listed*: whether a list blocks or allows depends on the App & API Protector / Kona policy that uses it, which this request doesn't read. The name usually says it.

**2. Asset: properties** (domain, or a URL whose host is a name), *Property Manager: READ*

```http
POST /papi/v1/search/find-by-value
Content-Type: application/json

{"hostname": "<host>"}
```

It reads `versions.items[]`: `propertyName`, `propertyId`, `propertyVersion`, `productionStatus`, `stagingStatus` and `updatedDate`. It keeps one row per property, preferably an active version.

### Test

| Permission | Request |
|---|---|
| Network Lists: READ | `GET /network-list/v2/network-lists?listType=IP` |
| Property Manager: READ | `POST /papi/v1/search/find-by-value` with `{"hostname": "example.com"}` |

### Limitations

- **No *seen***: Akamai has no API to search past traffic for one value. Its SIEM API only delivers the event stream, and the security dashboards have no search by IP.
- Properties are matched by the **exact** hostname: `example.com` doesn't find `www.example.com`.
- Accounts with very large network lists download all of them on each IP check.

---

## Imperva Cloud WAF

**What it tells**: whether an IP or a URL is in a site ACL or an account policy (*policy*), whether an IP led an Attack Analytics incident (*seen*), and whether a domain is one of the account's sites (*asset*).

| | |
|---|---|
| Types | IP, domain, URL. Hashes don't apply |
| Settings | API ID, API key, account ID (optional: empty = the key's own account), days to look back (1–90, default 30) |
| Role of the key | Read sites, policies and Attack Analytics |
| Code | `checktools/imperva.py` |

### Authentication and API conventions

Every request carries `x-API-Id: <API ID>` and `x-API-Key: <API key>`. There are two APIs:

- **v1** (`https://my.imperva.com`): `POST` with form parameters. Errors come back as HTTP 200 with `res` other than 0 and a `res_message`. Codes 9403, 9411 and 9415 mean the key or the account (`CheckAuthFailed`); any other one only fails that section.
- **v2** (`https://api.imperva.com`): `GET` with query parameters; errors are HTTP statuses.

When an account ID is set, every v1 request also sends `account_id=<account ID>`.

### Requests

**1. Account** (only when no account ID is set), *Account: read*

```http
POST https://my.imperva.com/api/prov/v1/account
```

It reads `account.account_id`, used as `caid` below.

**2. Sites** (every check), *Sites: read*

```http
POST https://my.imperva.com/api/prov/v1/sites/list
Content-Type: application/x-www-form-urlencoded

page_size=100&page_num=0[&account_id=<account ID>]
```

It asks for the next page while one comes back full, up to 10 pages (1,000 sites). From each site it reads `site_id`, `domain`, `status` and `security.acls.rules[]`:

| Rule | Effect |
|---|---|
| `api.acl.blacklisted_ips` (`ips`) | block |
| `api.acl.whitelisted_ips` (`ips`) | allow |
| `api.acl.blacklisted_urls` (`urls[].value`, `urls[].pattern`) | block |

**3. Account policies** (IP, URL), *Policies: read*. If it's refused, the check goes on with the site ACLs only and says so (*account policies couldn't be read*).

```http
GET https://api.imperva.com/policies/v2/policies?extended=true&caid=<account>
```

It reads `value[]`: `name`, `policyType`, `enabled` and `policySettings[]` (`policySettingType`, `settingsAction`, `data.ips`, `data.urls[]` with `pattern` and `url`). The effect:

| Policy | Effect |
|---|---|
| `policyType` `WHITELIST`, or action `ALLOW` | allow |
| Action `BLOCK`, `BLOCK_IP`, `BLOCK_USER`, `BLOCK_REQUEST` | block |
| Action `ALERT` | detect |
| Other | listed |

**4. Seen: Attack Analytics incidents** (IP), *Attack Analytics: read*

```http
GET https://api.imperva.com/analytics/v1/incidents?caid=<account>&from_timestamp=<now − N days, ms>&to_timestamp=<now, ms>
```

It keeps the incidents whose `dominant_attack_ip.ip` is that IP (an address, a CIDR block or a range). From each one it reads `main_sentence`, `events_count`, `severity`, `dominant_attacked_host.value`, `first_event_time` and `last_event_time`.

### How each type is checked

| Type | Sections |
|---|---|
| IP | *Policy*: the IP in `blacklisted_ips` / `whitelisted_ips` of each site and in the policies' `IP` settings (an address, a CIDR block or a range). *Seen*: request 4 |
| Domain | *Asset*: the sites whose `domain` is that one or a subdomain of it (`example.com` finds `shop.example.com`) |
| URL | *Asset*, by the host as above. *Policy* only if the host is exactly one of the sites: its path against the site's `blacklisted_urls` and the policies' `URL` settings (otherwise the note *isn't one of the sites*) |

URL patterns: `equals`, `prefix`, `suffix` and `contains`, compared with the URL's path. Negative patterns (`not_…`) are exceptions, so they never count as a match.

### Test

| Permission | Request |
|---|---|
| (account) | Request 1, if no account ID is set |
| Sites: read | `POST /api/prov/v1/sites/list` with `page_size=1&page_num=0` |
| Policies: read | `GET /policies/v2/policies?extended=true&caid=<account>` |
| Attack Analytics: read | `GET /analytics/v1/incidents` for the last 24 hours |

### Limitations

- **Seen** only covers incidents in which that IP was the *main* attacker. Imperva has no API to search every request or event by IP; an IP that took a minor part in an incident isn't found.
- The account policies matched by a URL rule are shown whichever sites they apply to: the request doesn't tell which sites use each policy.
- Each check downloads the site list (up to 1,000 sites) and, for IPs and URLs, every account policy.

---

## Google SecOps

**What it tells**: which assets appear in events with the artifact in the last days, with how many events, when and from which log sources (*seen*). It searches everything the SIEM ingests (EDR, proxy, DNS, firewall, cloud…) through the UDM search of the Chronicle API. A SIEM holds no block lists, so it has no *policy* section.

| | |
|---|---|
| Types | IP, domain, URL (the full URL), hash (MD5, SHA-1, SHA-256) |
| Settings | Region of the instance (`us`, `europe`, `europe-west2`, `asia-southeast1`…), Google Cloud project ID, customer ID (the instance; SecOps → *SIEM Settings → Profile*), service account key (the JSON file pasted whole), days to look back (1–90, default 30) |
| Permission | A Google Cloud service account of the project bound to the instance, with a role that has **chronicle.events.udmSearch** on it (e.g. *Chronicle API Viewer*) |
| Code | `checktools/googlesecops.py` |

The key file is checked when it is saved (a `service_account` with a `client_email` and a readable RSA `private_key`); it is stored like every other secret and never shown again. Its `token_uri` is ignored: the token is always asked to Google's own endpoint.

### Requests

**1. Token** (Google OAuth, service account)

```http
POST https://oauth2.googleapis.com/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<signed JWT>
```

The JWT is signed here with the key file's private key (RS256, `kid` = `private_key_id`) and claims `iss` = `client_email`, `scope` = `https://www.googleapis.com/auth/cloud-platform`, `aud` = `https://oauth2.googleapis.com/token`, `iat` = now, `exp` = now + 1 hour. It reads `access_token` and `expires_in`; a refusal (`invalid_grant`…) fails the tool with Google's explanation.

**2. Seen: UDM search**, *chronicle.events.udmSearch*

```http
GET https://<region>-chronicle.googleapis.com/v1/projects/<project>/locations/<region>/instances/<customer id>:udmSearch?query=<query below>&timeRange.start_time=<now − N days>&timeRange.end_time=<now>&limit=1000
Authorization: Bearer <token>
```

Each value is matched exactly in every UDM field that can hold it, joined with `OR`; `nocase` ignores case for text:

| Type | `query` |
|---|---|
| IP | `principal.ip = "<ip>" OR target.ip = "<ip>" OR src.ip = "<ip>"` |
| Domain | `target.hostname = "<domain>" nocase OR network.dns.questions.name = "<domain>" nocase` |
| URL | `target.url = "<url>" nocase` |
| Hash | `target.file.<k> = "<hash>" nocase OR principal.process.file.<k> = "<hash>" nocase OR target.process.file.<k> = "<hash>" nocase OR src.file.<k> = "<hash>" nocase`, with `<k>` = `md5`, `sha1` or `sha256` |

It reads up to 1,000 events from `events[]` and groups them by asset: `udm.principal.hostname`, else `udm.principal.asset.hostname`, else the first `udm.principal.ip`. For each one: number of events, first and last `udm.metadata.eventTimestamp`, and the `udm.metadata.productName` values (the log sources, up to 5). `moreDataAvailable: true` means there are more events than the ones read.

### Test

| Permission | Request |
|---|---|
| (the key) | the token request above |
| chronicle.events.udmSearch | `:udmSearch` with `principal.ip = "192.0.2.1"`, last day, `limit=1` |

### Limitations

- Only events (UDM): neither IOC matches nor detections or rule alerts.
- Up to 90 days, and the search can take up to a minute; the request waits 60 seconds. The Chronicle API has per-project quotas: many checks in a row can hit them (*rate limit reached*).
- Only the first 1,000 events are grouped.
- Exact matches only: a URL must match `target.url` as the log source wrote it.

---

## Google SecOps SOAR

**What it tells**: the SOAR cases in which the artifact is an involved entity, open or closed and why (*alerts*), and the entity as the SOAR knows it in each environment: in how many cases, whether it is marked suspicious or an internal asset (*seen*). It complements the SIEM tool: the SOAR holds what was triaged, not every event.

| | |
|---|---|
| Types | IP, domain, URL (the full URL), hash (MD5, SHA-1, SHA-256) |
| Settings | Authentication (see below), environments (optional, comma-separated, as the SOAR names them), days to look back (1–365, default 90) |
| Code | `checktools/googlesecopssoar.py` |

Two ways in, chosen with *Authentication*; the searches and their bodies are the same:

| Authentication | Settings | Permission |
|---|---|---|
| SOAR API key | SOAR URL (`https://<tenant>.siemplify-soar.com`), API key (*Settings → Advanced → API Keys*) | The key's permission group needs **Search** (cases and entities), its environments and a SOC role. **Google turns this API and its keys off on March 31, 2027**: switch to a service account before then |
| Service account | Region, Google Cloud project ID, customer ID, service account key (the JSON file pasted whole, checked when saved) — as for [Google SecOps](#google-secops) | **chronicle.legacySearches.searchCases** and **chronicle.legacySearches.searchEntities** on the instance, and the account mapped to a SOAR permission group in *Settings → Advanced → Group Mappings (for SOAR Migration)*; without the mapping Google answers 401 |

When the tool is saved, the fields of the chosen way in are required; the others are kept but not used.

**Environments**: a multi-customer (MSSP) SOAR holds every customer's cases. Set the group's environments so a check of one customer doesn't show another's cases; empty searches every environment the key or account can see.

The value is searched in **upper case**, as the SOAR stores entity identifiers (`evil.example.com` → `EVIL.EXAMPLE.COM`).

### Requests

**Where they go**

```http
API key:          POST https://<tenant>.siemplify-soar.com/api/external/v1/search/<Search>
                  AppKey: <API key>
Service account:  POST https://<region>-chronicle.googleapis.com/v1alpha/projects/<project>/locations/<region>/instances/<customer id>/legacySearches:<legacySearch>
                  Authorization: Bearer <token>
```

The service account's token is asked as in [Google SecOps, request 1](#google-secops), and shared with it per tool and key.

**1. Alerts: cases with the entity** (`CaseSearchEverything` · `legacyCaseSearchEverything`)

```json
{"involvedEntity": "<VALUE>", "timeRangeFilter": 0,
 "startTime": "<now − N days>", "endTime": "<now>",
 "environments": ["<environment>", "…"],
 "requestedPage": 0, "pageSize": 50, "sortBy": {"sortBy": "Time", "sortOrder": 0}}
```

`timeRangeFilter: 0` is the custom range, by case creation time; `environments` only goes when set. It reads up to 50 cases, newest first, from `results[]`: `id` and `title` (the name), open or closed with its `closeReason` (`Malicious`, `Not malicious`, `Maintenance`, `Inconclusive`, `Unknown`), `alertsCount`, `time` (created), `closingTime`, and `environment`, `priority`, `stage`, `alertNames` (up to 3) and `products` (up to 3). `totalCount` is the number of cases. Numeric enums (API key) and named ones (Chronicle API, `PRIORITY_HIGH`…) are both read.

**2. Seen: the entity in each environment** (`EntitySearchEverything` · `legacyEntitySearchEverything`)

```json
{"term": "<VALUE>", "requestedPage": 0, "pageSize": 100,
 "environmentsName": ["<environment>", "…"]}
```

The search also matches parts of identifiers (`1.2.3.4` finds `1.2.3.45`), so only results whose `entity.identifier` equals the value count. One item per `environment`: its `entityType`, `casesCount`, and whether it is `isSuspicious`, `isInternal` (an internal asset) or `isEnriched`. With more than 100 results the note *some may be missing* is shown.

Both searches run together.

### Test

| Permission | Request |
|---|---|
| (service account) | the token request |
| *a permission group with access to Search (cases)* · `chronicle.legacySearches.searchCases` | Request 1 with `192.0.2.1`, last day, `pageSize` 1 |
| *… Search (entities)* · `chronicle.legacySearches.searchEntities` | Request 2 with `192.0.2.1`, `pageSize` 1 |

### Limitations

- Which cases contain the entity is decided by the SOAR (`involvedEntity`): the cases list doesn't carry every entity to check it again.
- The entity search has no time window, and on a big tenant it takes about 30 seconds; the request waits 60 seconds.
- Up to 50 cases are listed; the count is the total.
