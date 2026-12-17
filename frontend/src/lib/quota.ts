import type { QuotaSettings } from '@/hooks/useQuota'
import type { TFunction, TnFunction } from '@/i18n/types'

// Durations of the lookup token settings: hours in the API, hours or days on screen.

export type DurationUnit = 'hours' | 'days'
export interface Duration { n: string; unit: DurationUnit }

export const MAX_HOURS = 8760
export const MAX_TOKENS = 1_000_000

export const toDuration = (hours: number): Duration =>
  hours > 0 && hours % 24 === 0 ? { n: String(hours / 24), unit: 'days' } : { n: String(hours), unit: 'hours' }

/** A whole number within range, or null for anything else typed. */
export function toInt(text: string, min: number, max: number): number | null {
  const n = /^\d+$/.test(text.trim()) ? Number(text) : NaN
  return n >= min && n <= max ? n : null
}

export function toHours({ n, unit }: Duration): number | null {
  const per = unit === 'days' ? 24 : 1
  const value = toInt(n, 1, MAX_HOURS / per)
  return value == null ? null : value * per
}

/** The settings as edited: texts, so that a field can be empty while typing. */
export interface QuotaForm { amount: string; period: Duration; carries: boolean; carry: Duration }

export const toForm = (q: QuotaSettings): QuotaForm => ({
  amount: String(q.amount),
  period: toDuration(q.period_hours),
  carries: q.carry_hours > 0,
  carry: toDuration(q.carry_hours || q.period_hours),
})

/** null while something is missing or out of range. */
export function fromForm(f: QuotaForm): QuotaSettings | null {
  const amount = toInt(f.amount, 0, MAX_TOKENS)
  const period_hours = toHours(f.period)
  const carry_hours = f.carries ? toHours(f.carry) : 0
  return amount == null || period_hours == null || carry_hours == null ? null : { amount, period_hours, carry_hours }
}

export function durationText(hours: number, tn: TnFunction): string {
  const { n, unit } = toDuration(hours)
  return tn(unit === 'days' ? 'quota.days' : 'quota.hours', Number(n))
}

/** "20 every 1 day · unused ones are kept for 3 days" */
export function settingsText(q: QuotaSettings, t: TFunction, tn: TnFunction): string {
  const every = t('quota.every', { amount: q.amount, period: durationText(q.period_hours, tn) })
  return `${every} · ${q.carry_hours ? t('quota.kept', { time: durationText(q.carry_hours, tn) }) : t('quota.notKept')}`
}

export const quotaDate = (iso: string, locale: string): string =>
  new Date(iso).toLocaleString(locale, { dateStyle: 'medium', timeStyle: 'short' })
