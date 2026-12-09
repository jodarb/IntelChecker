import type { QueryResult } from '@/registry'

// The company report's "most likely actors": the threat landscape source (actors that
// target the company's sector / country, backend/app/services/landscape.py) merged
// with what is known about the company itself — ransomware groups that already
// claimed it (ransomware.live) and actors Recorded Future links to it. Those two go
// first, as "high", whatever their landscape score.

// ransomware.live's victim categories (backend/app/core/sectors.py): the sectors the
// landscape knows, shown translated (i18n `sector.<name>`).
export const SECTORS = [
  'Healthcare', 'Financial Services', 'Technology', 'Transportation', 'Energy & Utilities', 'Government & Defense',
  'Education', 'Retail & E-Commerce', 'Hospitality', 'Agriculture and Food Production', 'Manufacturing', 'Professional Services',
]

export type Tier = 'high' | 'medium' | 'low'

export interface LandscapeProfile {
  sector: string | null
  sector_from?: string | null
  sector_source?: string | null
  country: string | null
  country_name?: string | null
  country_source?: string | null
  /** Other countries where the company has entities (subsidiaries, offices), with their sources */
  presence?: LandscapePresence[]
}

export interface LandscapePresence { code: string; name?: string | null; sources: string[]; subsidiaries?: number | null }

export interface LandscapeGroup {
  group: string
  score: number
  tier: Tier
  sector_country: number
  sector: number
  country: number
  /** Victims in the sector in the company's other countries (presence) — missing in older lookups */
  sector_presence?: number
  presence_countries?: string[]
  claims_90d: number
  last_claim: string | null
  active: boolean
}

export interface LandscapeEvidence {
  source: string
  sector: boolean
  country: boolean
  /** The company's other countries the source names with the sector — missing in older lookups */
  presence?: string[]
}

export interface LandscapeActor {
  name: string
  aliases: string[]
  origin: string | null
  score: number
  tier: Tier
  evidence: LandscapeEvidence[]
  link: string | null
}

export interface LandscapeResponse {
  found?: boolean
  reason?: string
  profile?: LandscapeProfile
  window_days?: number
  ransomware?: LandscapeGroup[]
  ransomware_total?: number
  apt?: LandscapeActor[]
  apt_total?: number
  consulted?: string[]
  errors?: { source: string; code: string; message: string }[]
  sectors?: string[]
}

/** A ransomware group, with what ties it to the company itself. */
export interface LikelyGroup extends Partial<LandscapeGroup> {
  group: string
  tier: Tier
  /** Victims of this group that are the company (ransomware.live) */
  claimed?: { count: number; last: string | null }
  /** Recorded Future links it to the company */
  rfLinked?: boolean
}

export interface LikelyActor extends Partial<LandscapeActor> {
  name: string
  tier: Tier
  rfLinked?: boolean
}

export interface LikelyActors {
  groups: LikelyGroup[]
  actors: LikelyActor[]
}

// ── Raw source responses (only the fields read here) ─────────────────────────

interface RansomwareLiveCompany { listed?: unknown; matches?: unknown }
interface RfCompany { kind?: unknown; found?: unknown; insikt_links?: { actors?: unknown } }

const arr = <T = unknown>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : [])
const ok = (r: QueryResult | undefined): unknown =>
  r && !r.loading && !r.error && r.data && !(r.data as { error?: unknown }).error ? r.data : null

export const actorKey = (v: string) => v.toLowerCase().replace(/^the(?=.{4})/, '').replace(/[^a-z0-9]/g, '')

const TIER_ORDER: Record<Tier, number> = { high: 0, medium: 1, low: 2 }

export function mergeLikelyActors(results: Record<string, QueryResult | undefined>, landscape: LandscapeResponse | null): LikelyActors {
  // Groups that claimed the company (ransomware.live), with how many times and when last.
  const claimed = new Map<string, { group: string; count: number; last: string | null }>()
  const rl = ok(results.ransomwarelive) as RansomwareLiveCompany | null
  if (rl?.listed === true) {
    for (const m of arr<{ group?: unknown; discovered?: unknown; attack_date?: unknown }>(rl.matches)) {
      if (typeof m?.group !== 'string' || !m.group) continue
      const date = typeof m.discovered === 'string' ? m.discovered : typeof m.attack_date === 'string' ? m.attack_date : null
      const c = claimed.get(actorKey(m.group)) ?? { group: m.group, count: 0, last: null }
      c.count++
      if (date && (!c.last || date > c.last)) c.last = date
      claimed.set(actorKey(m.group), c)
    }
  }
  // Actors Recorded Future links to the company.
  const rf = ok(results.recordedfuture) as RfCompany | null
  const rfNames = rf?.kind === 'company' && rf.found === true
    ? arr<{ name?: unknown }>(rf.insikt_links?.actors).map(a => a?.name).filter((n): n is string => typeof n === 'string' && !!n.trim())
    : []

  const groups: LikelyGroup[] = (landscape?.ransomware ?? []).map(g => ({ ...g }))
  const byGroup = new Map(groups.map(g => [actorKey(g.group), g]))
  for (const [k, c] of claimed) {
    const g = byGroup.get(k) ?? { group: c.group, tier: 'high' as Tier }
    g.claimed = { count: c.count, last: c.last }
    g.tier = 'high'
    if (!byGroup.has(k)) { groups.push(g); byGroup.set(k, g) }
  }

  const actors: LikelyActor[] = (landscape?.apt ?? []).map(a => ({ ...a }))
  const byActor = new Map<string, LikelyActor>()
  for (const a of actors) for (const n of [a.name, ...(a.aliases ?? [])]) if (!byActor.has(actorKey(n))) byActor.set(actorKey(n), a)
  for (const name of rfNames) {
    const k = actorKey(name)
    const g = byGroup.get(k)
    if (g) { g.rfLinked = true; g.tier = 'high'; continue }
    const a = byActor.get(k)
    if (a) { a.rfLinked = true; a.tier = 'high'; continue }
    const added: LikelyActor = { name, tier: 'high', rfLinked: true }
    actors.push(added)
    byActor.set(k, added)
  }

  // What ties it to the company first, then tier, then the landscape's points.
  const tied = (x: { claimed?: unknown; rfLinked?: boolean }) => (x.claimed || x.rfLinked ? 0 : 1)
  groups.sort((a, b) => tied(a) - tied(b) || TIER_ORDER[a.tier] - TIER_ORDER[b.tier] || (b.score ?? 0) - (a.score ?? 0))
  actors.sort((a, b) => tied(a) - tied(b) || TIER_ORDER[a.tier] - TIER_ORDER[b.tier] || (b.score ?? 0) - (a.score ?? 0))
  return { groups, actors }
}
