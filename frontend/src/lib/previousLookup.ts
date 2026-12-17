import type { Quadrant } from '@/verdictEngine'
import { apiJson } from '@/lib/api'

// Lookups are never cached; instead, before running one, the UI offers the latest one of
// the same indicator in History. The backend decides which are worth rereading
// (POST /history/latest): not those that most sources didn't answer.

export interface PreviousLookup {
  id: number
  username: string | null
  via: 'ui' | 'api' | null
  score: number | null
  knowledge_score: number | null
  quadrant: Quadrant | null
  responded: number
  queried: number
  age_seconds: number
  /** Recent enough to suggest opening it rather than a live lookup (set in Admin) */
  fresh: boolean
  /** UTC, "YYYY-MM-DD HH:MM:SS" */
  timestamp: string
}

export interface ArtifactRef { indicator: string; type: string }

/** Choices for the bulk lookup, in hours. */
export const BULK_WINDOWS = [1, 8, 24, 72, 168]
export const BULK_DEFAULT_HOURS = 24

export const artifactKey = (a: ArtifactRef) => `${a.type}|${a.indicator}`

/** The latest lookup of each artifact, by any user, in the last `hours` (default: the window set
 *  in Admin), by artifactKey; those without one are missing. */
export async function latestLookups(artifacts: ArtifactRef[], hours?: number): Promise<Map<string, PreviousLookup>> {
  if (artifacts.length === 0) return new Map()
  const found = await apiJson<(PreviousLookup | null)[]>('/history/latest', 'POST', {
    artifacts: artifacts.map(({ indicator, type }) => ({ indicator, type })), hours,
  })
  return new Map(artifacts.flatMap((a, i) => (found[i] ? [[artifactKey(a), found[i]] as const] : [])))
}

/** "2 hours ago", "hace 5 minutos". */
export function agoText(seconds: number, locale: string): string {
  const rtf = new Intl.RelativeTimeFormat(locale, { numeric: 'always' })
  const minutes = Math.max(1, Math.round(seconds / 60))
  if (minutes < 60) return rtf.format(-minutes, 'minute')
  const hours = Math.round(minutes / 60)
  return hours < 48 ? rtf.format(-hours, 'hour') : rtf.format(-Math.round(hours / 24), 'day')
}
