import type { IndicatorType } from '@/registry'
import { companyReportUrl } from '@/lib/company'

/**
 * A live lookup of a history entry, as if it were searched again. The saved indicator
 * is already resolved (actor name picked, company pinned with its domain / Q-id / LEI),
 * so it skips the candidate pickers.
 */
export const rerunUrl = (type: IndicatorType | string, indicator: string) =>
  type === 'company'
    ? companyReportUrl(indicator)
    : `/results?indicator=${encodeURIComponent(indicator)}&type=${encodeURIComponent(type)}`

/** Link state of "run again": the lookup runs without offering the saved one first. */
export const LIVE_RUN = { live: true }
export const isLiveRun = (state: unknown) => (state as { live?: boolean } | null)?.live === true
