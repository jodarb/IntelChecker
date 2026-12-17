// Building a MISP event from artifacts (pages/MispEventPage.tsx). Pure logic, tested in
// tests/mispEvent.test.ts. The types and categories mirror ATTRIBUTE_TYPES / NO_IDS in
// backend/app/services/misp_push.py, which validates every event again.
import type { ArtifactType } from '@/lib/detect'
import type { Quadrant } from '@/verdictEngine'

const NETWORK = ['Network activity', 'Payload delivery', 'External analysis']
const FILE = ['Payload delivery', 'Artifacts dropped', 'Payload installation', 'External analysis']

/** Categories of each MISP attribute type; the first is the default. */
export const CATEGORIES: Record<string, string[]> = {
  'ip-dst': NETWORK, 'ip-src': NETWORK, domain: NETWORK, hostname: NETWORK, url: NETWORK,
  md5: FILE, sha1: FILE, sha256: FILE, sha512: FILE,
  AS: NETWORK,
  vulnerability: ['External analysis', 'Payload delivery', 'Payload installation'],
}

/** At most this many attributes per event (MAX_ATTRIBUTES in the backend). */
export const MAX_ATTRIBUTES = 500

const HASH_TYPES: Record<number, string> = { 32: 'md5', 40: 'sha1', 64: 'sha256', 128: 'sha512' }

/** MISP types an artifact can be uploaded as; empty when it can't (actors, companies…). */
export function mispTypesFor(type: string, value: string): string[] {
  switch (type) {
    case 'ip': return ['ip-dst', 'ip-src']
    case 'domain': return ['domain', 'hostname']
    case 'url': return ['url']
    case 'hash': return HASH_TYPES[value.trim().length] ? [HASH_TYPES[value.trim().length]] : []
    case 'asn': return ['AS']
    case 'cve': return ['vulnerability']
    default: return []
  }
}

/** ASNs and CVEs are context: nothing a sensor can match. */
export const canFlagIds = (mispType: string) => mispType !== 'AS' && mispType !== 'vulnerability'

export interface EventArtifact {
  /** Artifact type and value: one row each */
  key: string
  artifactType: ArtifactType
  value: string
  mispType: string
  category: string
  toIds: boolean
  comment: string
  /** The lookup it comes from; null when typed by hand */
  historyId: number | null
}

export interface HistoryArtifact {
  id: number
  indicator: string
  type: string
  timestamp: string
  score: number | null
  knowledge_score: number | null
  quadrant: Quadrant | null
}

/** A row for an artifact, or null if MISP has no type for it. */
export function toArtifact(type: string, indicator: string, extra: Partial<EventArtifact> = {}): EventArtifact | null {
  const value = type === 'asn' ? indicator.trim().replace(/^ASN?\s*/i, '') : indicator.trim()
  const mispType = mispTypesFor(type, value)[0]
  if (!mispType) return null
  return {
    key: `${type}|${value.toLowerCase()}`, artifactType: type as ArtifactType, value, mispType,
    category: CATEGORIES[mispType][0], toIds: false, comment: '', historyId: null, ...extra,
  }
}

/**
 * Rows from history entries, newest lookup first: the same artifact looked up twice
 * gives one row. Flagged for detection only when the risk reached the threshold.
 */
export function fromHistory(entries: HistoryArtifact[], riskThreshold: number,
  comment: (entry: HistoryArtifact) => string): EventArtifact[] {
  const rows = [...entries].sort((a, b) => b.id - a.id).flatMap(e => {
    const row = toArtifact(e.type, e.indicator, { historyId: e.id, comment: comment(e) })
    return row ? [{ ...row, toIds: canFlagIds(row.mispType) && e.score != null && e.score >= riskThreshold }] : []
  })
  return addArtifacts([], rows)
}

/** Adds rows, skipping the artifacts already there. */
export function addArtifacts(rows: EventArtifact[], added: EventArtifact[]): EventArtifact[] {
  const seen = new Set(rows.map(r => r.key))
  const out = [...rows]
  for (const row of added) {
    if (seen.has(row.key)) continue
    seen.add(row.key)
    out.push(row)
  }
  return out
}

/** Random UUID v4. Not crypto.randomUUID(): browsers only offer it over HTTPS. */
export function newUuid(): string {
  const b = crypto.getRandomValues(new Uint8Array(16))
  b[6] = (b[6] & 0x0f) | 0x40
  b[8] = (b[8] & 0x3f) | 0x80
  const hex = [...b].map(x => x.toString(16).padStart(2, '0')).join('')
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-')
}

export const mispEventUrl = (historyIds: number[]) => `/misp?history=${historyIds.join(',')}`

/** Local date as YYYY-MM-DD (toISOString would give the UTC day). */
export function today(now = new Date()): string {
  return [now.getFullYear(), String(now.getMonth() + 1).padStart(2, '0'), String(now.getDate()).padStart(2, '0')].join('-')
}
