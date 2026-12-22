// The Check tab (pages/CheckPage.tsx): types of what /check/* returns and the summary of a
// check. Each tool answers with sections (backend/app/services/checktools/common.py).
import { detectArtifact } from '@/lib/detect'
import { messages } from '@/i18n/messages'
import type { MessageKey } from '@/i18n/types'

export type CheckType = 'ip' | 'domain' | 'url' | 'hash'
export const CHECK_TYPES: CheckType[] = ['ip', 'domain', 'url', 'hash']
export type GroupKind = 'client' | 'network' | 'infra' | 'other'
export const GROUP_KINDS: GroupKind[] = ['client', 'network', 'infra', 'other']

export interface CheckError {
  code: string
  message: string
}

export interface CheckItem {
  name: string
  action: string | null
  /** What the list / IOC / rule does with it */
  effect: 'block' | 'detect' | 'allow' | 'listed' | null
  count: number | null
  first: string | null
  last: string | null
  info: string | null
}

export interface CheckSection {
  kind: 'seen' | 'policy' | 'alerts' | 'asset'
  status: 'found' | 'none' | 'error'
  count: number | null
  items: CheckItem[]
  error: CheckError | null
  note: string | null
}

export interface CheckResult {
  queried?: string
  sections?: CheckSection[]
  error?: CheckError
}

export interface CheckToolResult {
  group_id: string
  group_name: string
  tool_id: string
  tool_name: string
  tool_type: string
  /** "seen,block", "none", "error", "na"… (core/checks.py outcome) */
  outcome: string
  result?: CheckResult
  timestamp?: string
}

export interface CheckField {
  name: string
  kind: 'text' | 'secret' | 'select' | 'number'
  required: boolean
  default?: string | number
  choices?: string[]
  min?: number
  max?: number
  /** A secret pasted as a whole file (a service account JSON): a text area. */
  multiline?: boolean
  /** Shown only while the select `when[0]` has the value `when[1]` (one of two ways to sign in). */
  when?: [string, string]
}

export interface CheckToolType {
  type: string
  label: string
  supports: CheckType[]
  fields: CheckField[]
}

export interface CheckTool {
  id: string
  type: string
  label: string
  name: string
  enabled: boolean
  supports: CheckType[]
  /** Admins only */
  settings?: Record<string, string | number>
  /** Admins only: last four characters of each stored secret ("" when too short to show) */
  secrets?: Record<string, string>
}

export interface CheckGroup {
  id: string
  name: string
  kind: GroupKind
  description: string
  tools: CheckTool[]
  /** Admins only: user ids of the analysts who can use it */
  members?: number[]
}

export interface CheckRun {
  id: number
  timestamp: string
  username: string | null
  indicator: string
  type: CheckType
  results: CheckToolResult[]
}

/** The artifact's type when it is one Check can search, else null. */
export function detectCheckType(value: string): { indicator: string; type: CheckType } | null {
  const found = detectArtifact(value)
  return found && (CHECK_TYPES as string[]).includes(found.type) ? (found as { indicator: string; type: CheckType }) : null
}

/**
 * The Check tab with this artifact already typed in its search box (not run), or null when
 * Check can't search this kind of artifact. 'auto' is resolved here, so the link only shows
 * for an ip / domain / url / hash.
 */
export function checkUrl(type: string, indicator: string): string | null {
  const found = type === 'auto' ? detectCheckType(indicator)
    : (CHECK_TYPES as string[]).includes(type) && indicator.trim() ? { indicator: indicator.trim(), type } : null
  return found ? `/check?indicator=${encodeURIComponent(found.indicator)}&type=${encodeURIComponent(found.type)}` : null
}

export type SummaryKey = 'seen' | 'block' | 'allow' | 'listed' | 'none' | 'error'

/** How many tools found what: a tool counts once in each kind it found. "Listed" takes
 *  lists without a blocking effect, detections and alerts; tools that can't check the
 *  type are left out. */
export function summarize(outcomes: string[]): Record<SummaryKey, number> {
  const out: Record<SummaryKey, number> = { seen: 0, block: 0, allow: 0, listed: 0, none: 0, error: 0 }
  for (const outcome of outcomes) {
    const flags = new Set(outcome.split(','))
    if (flags.has('na')) continue
    if (flags.has('error')) out.error++
    if (flags.has('none')) out.none++
    if (flags.has('seen')) out.seen++
    if (flags.has('block')) out.block++
    if (flags.has('allow')) out.allow++
    if (flags.has('listed') || flags.has('detect') || flags.has('alerts')) out.listed++
  }
  return out
}

/** Colour of an outcome badge. */
export function flagTone(flag: string): string {
  switch (flag) {
    case 'seen': case 'alerts': return 'bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/40'
    case 'block': return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/40'
    case 'allow': return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40'
    case 'detect': case 'listed': case 'asset': return 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/40'
    case 'error': case 'partial': return 'bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/40'
    default: return 'bg-muted text-muted-foreground border-border'
  }
}

/** A tool's error in the user's language: by code, or the backend's message (English, or a code
 *  without translation). */
export function errorText(t: (key: MessageKey, vars?: Record<string, string | number>) => string,
  lang: string, err: { code?: string; message?: string } | undefined | null, source: string): string {
  if (!err) return ''
  const key = `check.error.${err.code}` as MessageKey
  // English keeps the backend's message, which often says more (what permission is missing…).
  if ((lang === 'en' && err.message) || !(key in messages.en)) return err.message ?? ''
  return t(key, { source })
}

/** Which groups a check asks: every one ("all"), or the ones the analyst picks. */
export type GroupChoice = { mode: 'all' } | { mode: 'pick'; ids: Set<string> }

export function chosenGroups<G extends { id: string }>(groups: G[], choice: GroupChoice): G[] {
  return choice.mode === 'all' ? groups : groups.filter(g => choice.ids.has(g.id))
}
