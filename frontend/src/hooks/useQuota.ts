import { createContext, useContext } from 'react'

// The user's lookup tokens (GET /quota), apart from QuotaProvider so that file only
// exports a component (React fast refresh). Not the API tokens, which are credentials.

/** How many tokens, every how long, and how long unused ones are kept (0 = not kept). */
export interface QuotaSettings {
  amount: number
  period_hours: number
  carry_hours: number
}

export interface QuotaPolicy extends QuotaSettings {
  /** Tokens earned per event shared to a MISP */
  share_reward: number
}

export interface Quota extends QuotaPolicy {
  /** current + carried + extra */
  available: number
  /** Left of the current period */
  current: number
  /** Unused ones of past periods, still valid */
  carried: number
  /** Given by an admin or earned by sharing: they never expire */
  extra: number
  /** Settings of their own instead of the general ones */
  custom: boolean
  renews_at: string | null
  /** When the first of the carried ones expire */
  carried_expire_at: string | null
}

export interface QuotaValue {
  /** null for admins (no limit), and until it loads */
  quota: Quota | null
  /** After anything that spends or earns tokens */
  refresh: () => void
}

export const QuotaContext = createContext<QuotaValue>({ quota: null, refresh: () => {} })

export function useQuota(): QuotaValue {
  return useContext(QuotaContext)
}
