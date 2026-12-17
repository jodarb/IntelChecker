import { Coins } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useAuth } from '@/auth/context'
import { useQuota, type Quota } from '@/hooks/useQuota'
import { useI18n } from '@/i18n/useI18n'
import { quotaDate } from '@/lib/quota'

/** Header: the lookup tokens left. Nothing for who has no limit. */
export function QuotaChip() {
  const { quota } = useQuota()
  const { t, tn, locale } = useI18n()
  if (!quota) return null
  const title = [tn('quota.available', quota.available),
    quota.renews_at && t('quota.renews', { date: quotaDate(quota.renews_at, locale) })].filter(Boolean).join(' · ')
  return (
    <Link to="/account" title={title} aria-label={title}
      className={`inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md border px-2 text-sm font-medium tabular-nums transition-colors hover:bg-muted/60 ${
        quota.available > 0 ? 'border-border text-foreground' : 'border-amber-500/60 text-amber-600 dark:text-amber-400'}`}>
      <Coins className="h-4 w-4" aria-hidden />{quota.available}
    </Link>
  )
}

/** The balance in full: what is left, of which kind, and when it renews. */
export function QuotaDetails({ quota }: { quota: Quota }) {
  const { t, tn, locale } = useI18n()
  const date = (iso: string) => quotaDate(iso, locale)
  const rows: [string, number, string | null][] = [
    [t('quota.current'), quota.current, quota.renews_at && t('quota.renews', { date: date(quota.renews_at) })],
    ...(quota.carried ? [[t('quota.carried'), quota.carried,
      quota.carried_expire_at && t('quota.carriedExpire', { date: date(quota.carried_expire_at) })] as [string, number, string | null]] : []),
    ...(quota.extra ? [[t('quota.extra'), quota.extra, t('quota.extraKeep')] as [string, number, string | null]] : []),
  ]
  return (
    <div className="flex flex-col gap-2 text-sm">
      <p className="flex items-center gap-2 font-medium text-foreground">
        <Coins className="h-4 w-4" aria-hidden />{tn('quota.available', quota.available)}
      </p>
      <dl className="flex flex-col gap-1 text-xs">
        {rows.map(([label, n, note]) => (
          <div key={label} className="flex flex-wrap gap-x-2">
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="text-foreground tabular-nums">{n}{note && <span className="text-muted-foreground"> · {note}</span>}</dd>
          </div>
        ))}
      </dl>
    </div>
  )
}

/** Instead of the results, when the lookup was refused for lack of tokens. */
export function NoTokensNotice() {
  const { can } = useAuth()
  const { quota } = useQuota()
  const { t, tn, locale } = useI18n()
  return (
    <section role="alert" className="flex flex-col gap-2 rounded-lg border border-amber-500/50 bg-amber-500/10 p-4 text-sm">
      <p className="flex items-center gap-2 font-medium text-foreground">
        <Coins className="h-5 w-5 text-amber-600 dark:text-amber-400" aria-hidden />{t('quota.none')}
      </p>
      <p className="text-muted-foreground">
        {quota?.renews_at ? `${t('quota.renews', { date: quotaDate(quota.renews_at, locale) })}. ` : ''}{t('quota.noneHelp')}
        {can('share') && !!quota?.share_reward && ` ${tn('quota.shareReward', quota.share_reward)}`}
      </p>
    </section>
  )
}
