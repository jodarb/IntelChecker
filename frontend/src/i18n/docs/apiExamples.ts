// Code samples of the API section (pages/DocsPage.tsx), the same in every language.
// `{api}` is replaced with this deployment's base URL. Mirrors docs/api.md.

export const CURL_EXAMPLE = `TOKEN=ick_...
curl -s -X POST {api}/lookup \\
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \\
  -d '{"indicator": "185.220.101.1", "type": "ip"}'`

export const RESPONSE_EXAMPLE = `{
  "history_id": 128,
  "indicator": "185.220.101.1",
  "type": "ip",
  "risk": 8,
  "knowledge": 10,
  "quadrant": "confirmed_malicious",
  "thresholds": { "knowledge": 4, "risk": 5 },
  "responded": 9,
  "queried": 10,
  "sources": {
    "virustotal": { "label": "VirusTotal", "outcome": "hit", "subscore": 10, "depth": 1, "error": null },
    "greynoise":  { "label": "GreyNoise", "outcome": "excluded", "subscore": null, "depth": null,
                    "error": { "code": "RateLimitExceeded", "message": "…" } }
  },
  "contributions": { "risk": […], "knowledge": […], "knowledgeFullAt": 70 }
}`

export const PYTHON_EXAMPLE = `import httpx

API = "{api}"
HEADERS = {"Authorization": "Bearer ick_..."}

def lookup(indicator: str, type_: str) -> dict:
    r = httpx.post(f"{API}/lookup", headers=HEADERS,
                   json={"indicator": indicator, "type": type_}, timeout=60)
    r.raise_for_status()
    return r.json()

# One indicator per call: go through a list one by one.
for ip in ["185.220.101.1", "8.8.8.8"]:
    v = lookup(ip, "ip")
    print(ip, v["risk"], v["knowledge"], v["quadrant"])`
