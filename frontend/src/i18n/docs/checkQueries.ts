// Requests and queries of the Check tools (pages/DocsPage.tsx → "How each Check tool searches"),
// the same in every language. Mirrors backend/app/services/checktools/ and docs/check-tools.md.
// The three KQL_* are checked against defender.kql() by backend/tests/check_tools_check.py.

export const CHECK_CODE = {
  csToken: `POST https://<cloud>/oauth2/token
Content-Type: application/x-www-form-urlencoded

client_id=<client id>&client_secret=<secret>[&member_cid=<member CID>]`,
  csSeen: `GET /indicators/aggregates/devices-count/v1?type=<ioc type>&value=<value>
GET /indicators/queries/devices/v1?type=<ioc type>&value=<value>&limit=50
GET /devices/entities/devices/v2?ids=<id>&ids=<id>…`,
  csIocs: `GET /iocs/combined/indicator/v1?filter=type:'<ioc type>'+value:'<value>'&limit=50`,
  csAlerts: `GET /alerts/queries/alerts/v2?filter=<md5|sha256>:'<hash>'&limit=20&sort=timestamp.desc
POST /alerts/entities/alerts/v2
{"composite_ids": ["<id>", …]}`,

  mdeToken: `POST https://login.microsoftonline.com/<tenant id>/oauth2/v2.0/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=<client id>&client_secret=<secret>
&scope=https://api.securitycenter.microsoft.com/.default`,
  mdeHunt: `POST https://<region>.securitycenter.microsoft.com/api/advancedqueries/run
{"Query": "<KQL>"}`,
  KQL_HASH: `let v = "<hash>";
union (DeviceProcessEvents | where Timestamp > ago(<N>d) and SHA256 =~ v), (DeviceFileEvents | where Timestamp > ago(<N>d) and SHA256 =~ v), (DeviceImageLoadEvents | where Timestamp > ago(<N>d) and SHA256 =~ v), (DeviceEvents | where Timestamp > ago(<N>d) and SHA256 =~ v)
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Actions = make_set(ActionType, 5) by DeviceName
| order by LastSeen desc
| take 51`,
  KQL_IP: `let v = "<ip>";
union (DeviceNetworkEvents | where Timestamp > ago(<N>d) and (RemoteIP == v or LocalIP == v)), (DeviceLogonEvents | where Timestamp > ago(<N>d) and RemoteIP == v)
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Actions = make_set(ActionType, 5) by DeviceName
| order by LastSeen desc
| take 51`,
  KQL_DOMAIN: `let v = "<domain>";
DeviceNetworkEvents | where Timestamp > ago(<N>d) and RemoteUrl has v
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Actions = make_set(ActionType, 5) by DeviceName
| order by LastSeen desc
| take 51`,
  mdeIndicators: `GET https://<region>.securitycenter.microsoft.com/api/indicators
    ?$filter=indicatorValue eq '<v1>' or indicatorValue eq '<v2>'&$top=50`,

  akSign: `signing key = Base64(HMAC-SHA256(<client secret>, <timestamp>))
data         = METHOD \\t https \\t <host> \\t <path?query> \\t "" \\t <Base64(SHA-256(body)) | ""> \\t <header>
signature    = Base64(HMAC-SHA256(<signing key>, data))

Authorization: EG1-HMAC-SHA256 client_token=<client token>;access_token=<access token>;
               timestamp=<20261221T08:30:00+0000>;nonce=<uuid>;signature=<signature>`,
  akLists: `GET https://<host>/network-list/v2/network-lists?listType=IP&includeElements=true&extended=true[&accountSwitchKey=<key>]`,
  akPapi: `POST https://<host>/papi/v1/search/find-by-value[?accountSwitchKey=<key>]
{"hostname": "<host>"}`,

  impHeaders: `x-API-Id: <API ID>
x-API-Key: <API key>`,
  impAccount: `POST https://my.imperva.com/api/prov/v1/account`,
  impSites: `POST https://my.imperva.com/api/prov/v1/sites/list
page_size=100&page_num=<0…9>[&account_id=<account ID>]`,
  impPolicies: `GET https://api.imperva.com/policies/v2/policies?extended=true&caid=<account>`,
  impIncidents: `GET https://api.imperva.com/analytics/v1/incidents?caid=<account>
    &from_timestamp=<now − N days, ms>&to_timestamp=<now, ms>`,
  tv1Seen: `GET https://<region>/v3.0/search/endpointActivities
    ?startDateTime=<now − N days>&endDateTime=<now>&top=500
Authorization: Bearer <API key>
TMV1-Query: objectFileHashSha256:"<hash>" or processFileHashSha256:"<hash>"
            or parentFileHashSha256:"<hash>" or srcFileHashSha256:"<hash>"`,
  tv1Queries: `SHA-1 / MD5  the same four fields ending in Sha1 / Md5
IP           dst:"<ip>" or src:"<ip>" or objectIp:"<ip>" or objectIps:"<ip>"
Domain       hostName:"<domain>" or objectHostName:"<domain>"
URL          request:"<url>"`,
  tv1Objects: `GET https://<region>/v3.0/threatintel/suspiciousObjects
GET https://<region>/v3.0/threatintel/suspiciousObjectExceptions
Authorization: Bearer <API key>
TMV1-Filter: fileSha256 eq '<hash>'      (fileSha1 / ip / domain)
TMV1-Filter: url eq '<url>' or domain eq '<host>'   (a URL)`,

  gsoToken: `POST https://oauth2.googleapis.com/token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<JWT>

JWT (RS256, signed with the key file's private_key, kid = private_key_id):
{"iss": "<client_email>", "scope": "https://www.googleapis.com/auth/cloud-platform",
 "aud": "https://oauth2.googleapis.com/token", "iat": <now>, "exp": <now + 1 h>}`,
  gsoSearch: `GET https://<region>-chronicle.googleapis.com/v1/projects/<project>/locations/<region>
    /instances/<customer id>:udmSearch?query=<query>
    &timeRange.start_time=<now − N days>&timeRange.end_time=<now>&limit=1000
Authorization: Bearer <token>`,
  gsoQueries: `IP      principal.ip = "<ip>" OR target.ip = "<ip>" OR src.ip = "<ip>"
Domain  target.hostname = "<domain>" nocase OR network.dns.questions.name = "<domain>" nocase
URL     target.url = "<url>" nocase
Hash    target.file.<k> = "<hash>" nocase OR principal.process.file.<k> = "<hash>" nocase
        OR target.process.file.<k> = "<hash>" nocase OR src.file.<k> = "<hash>" nocase
        (<k> = md5, sha1 or sha256)`,

  soarHosts: `API key          POST https://<tenant>.siemplify-soar.com/api/external/v1/search/<Search>
                 AppKey: <API key>
Service account  POST https://<region>-chronicle.googleapis.com/v1alpha/projects/<project>
                     /locations/<region>/instances/<customer id>/legacySearches:<legacySearch>
                 Authorization: Bearer <token>   (token: as Google SecOps, step 1)`,
  soarCases: `CaseSearchEverything  ·  legacyCaseSearchEverything
{"involvedEntity": "<VALUE>", "timeRangeFilter": 0,
 "startTime": "<now − N days>", "endTime": "<now>",
 "environments": ["<environment>", …],          (only if set)
 "requestedPage": 0, "pageSize": 50, "sortBy": {"sortBy": "Time", "sortOrder": 0}}`,
  soarEntities: `EntitySearchEverything  ·  legacyEntitySearchEverything
{"term": "<VALUE>", "requestedPage": 0, "pageSize": 100,
 "environmentsName": ["<environment>", …]}      (only if set)`,
}

export type CheckCodeKey = keyof typeof CHECK_CODE
