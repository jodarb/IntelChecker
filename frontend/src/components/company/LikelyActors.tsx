import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Crosshair, ExternalLink, Loader2, RotateCcw, SlidersHorizontal } from 'lucide-react'
import type { QueryResult } from '@/registry'
import { useI18n } from '@/i18n/useI18n'
import { useAuth } from '@/auth/context'
import { apiJson } from '@/lib/api'
import { fmtDate } from '@/lib/format'
import { countryName } from '@/lib/countries'
import { useSectorLabel } from '@/hooks/useSectorLabel'
import { SECTORS, mergeLikelyActors, type LandscapeResponse, type LikelyActor, type LikelyGroup, type Tier } from '@/lib/landscape'

// "Most likely actors" in the company report: the threat landscape source merged with
// the groups that already claimed the company and the actors Recorded Future links to
// it (lib/landscape.ts). The analyst can pick another sector / country: that result
// comes from GET /company/landscape and is not saved with the lookup.

const SHOWN = 5

const TIER_CLASS: Record<Tier, string> = {
  high: 'text-red-700 dark:text-red-400 bg-red-500/10 border-red-500/30',
  medium: 'text-amber-700 dark:text-amber-400 bg-amber-500/10 border-amber-500/30',
  low: 'text-muted-foreground bg-muted/40 border-border',
}

export function TierBadge({ tier }: { tier: Tier }) {
  const { t } = useI18n()
  return (
    <span className={`inline-block min-w-14 text-center rounded border px-1.5 py-0.5 text-[0.7rem] font-semibold uppercase tracking-wide ${TIER_CLASS[tier]}`}>
      {t(`ls.tier.${tier}`)}
    </span>
  )
}

function Reason({ children, strong = false, title }: { children: React.ReactNode; strong?: boolean; title?: string }) {
  return (
    <span title={title} className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs ${strong ? 'bg-red-500/10 text-red-700 dark:text-red-400 font-medium' : 'bg-muted/60 text-muted-foreground'}`}>
      {children}
    </span>
  )
}

function ActorLink({ name }: { name: string }) {
  const { t } = useI18n()
  if (!useAuth().can('analyze')) return null
  return (
    <Link to={`/results?indicator=${encodeURIComponent(name)}&type=threat-actor`} className="text-xs text-primary hover:underline whitespace-nowrap">
      {t('tl.openActor')}
    </Link>
  )
}

function GroupRow({ g }: { g: LikelyGroup }) {
  const { t, tn, locale } = useI18n()
  const last = g.last_claim ?? g.claimed?.last
  // Context in one muted line: victims in the sector / country anywhere, and activity.
  const context = [
    g.sector ? t('ls.r.sector', { n: g.sector }) : '',
    g.country ? t('ls.r.country', { n: g.country }) : '',
    last ? t(g.active ? 'ls.r.active' : 'ls.r.inactive', { date: fmtDate(last, locale) ?? '—' }) : '',
  ].filter(Boolean)
  return (
    <li className="grid grid-cols-[4.5rem_minmax(0,1fr)_auto] items-start gap-3 py-2 border-t border-border first:border-t-0">
      <TierBadge tier={g.tier} />
      <div className="flex flex-col gap-1 min-w-0">
        <span className="font-medium text-foreground">{g.group}</span>
        <div className="flex flex-wrap gap-1">
          {g.claimed && <Reason strong title="ransomware.live">{t('ls.r.claimed', { n: g.claimed.count })}</Reason>}
          {g.rfLinked && <Reason strong title="Recorded Future">{t('ls.r.rf')}</Reason>}
          {!!g.sector_country && <Reason title="ransomware.live">{tn('ls.r.sectorCountry', g.sector_country)}</Reason>}
          {!!g.sector_presence && (
            <Reason title="ransomware.live">
              {tn('ls.r.sectorPresence', g.sector_presence, { list: (g.presence_countries ?? []).map(c => countryName(c, locale)).join(', ') })}
            </Reason>
          )}
        </div>
        {context.length > 0 && <span className="text-xs text-muted-foreground" title="ransomware.live">{context.join(' · ')}</span>}
      </div>
      <div className="flex flex-col items-end gap-1">
        {g.score != null && <span className="text-xs tabular-nums text-muted-foreground">{t('ls.points', { n: g.score })}</span>}
        <ActorLink name={g.group} />
      </div>
    </li>
  )
}

function ActorRow({ a }: { a: LikelyActor }) {
  const { t, locale } = useI18n()
  return (
    <li className="grid grid-cols-[4.5rem_minmax(0,1fr)_auto] items-start gap-3 py-2 border-t border-border first:border-t-0">
      <TierBadge tier={a.tier} />
      <div className="flex flex-col gap-1 min-w-0">
        <span className="font-medium text-foreground">
          {a.link ? <a href={a.link} target="_blank" rel="noreferrer" className="hover:underline inline-flex items-center gap-1">{a.name}<ExternalLink className="h-3 w-3 text-muted-foreground" /></a> : a.name}
          {a.origin && <span className="ml-2 text-xs font-normal text-muted-foreground">{t('ls.origin', { country: countryName(a.origin, locale) })}</span>}
        </span>
        {!!a.aliases?.length && <span className="text-xs text-muted-foreground truncate" title={a.aliases.join(', ')}>{a.aliases.slice(0, 5).join(' · ')}</span>}
        <div className="flex flex-wrap gap-1">
          {a.rfLinked && <Reason strong title="Recorded Future">{t('ls.r.rf')}</Reason>}
          {(a.evidence ?? []).map(e => (
            <Reason key={e.source}>
              {e.sector && !e.country && e.presence?.length
                ? t('ls.r.sectorPresenceSrc', { source: e.source, list: e.presence.map(c => countryName(c, locale)).join(', ') })
                : t(e.sector && e.country ? 'ls.r.both' : e.sector ? 'ls.r.sectorOnly' : 'ls.r.countryOnly', { source: e.source })}
            </Reason>
          ))}
        </div>
      </div>
      <div className="flex flex-col items-end gap-1">
        {a.score != null && <span className="text-xs tabular-nums text-muted-foreground">{t('ls.points', { n: a.score })}</span>}
        <ActorLink name={a.name} />
      </div>
    </li>
  )
}

function Section<T>({ title, hint, items, render, empty }: {
  title: string; hint: string; items: T[]; render: (x: T, i: number) => React.ReactNode; empty: string
}) {
  const { t } = useI18n()
  const [all, setAll] = useState(false)
  return (
    <div className="flex flex-col gap-1 min-w-0">
      <p className="text-sm font-semibold text-foreground">{title}</p>
      <p className="text-xs text-muted-foreground">{hint}</p>
      {items.length === 0
        ? <p className="text-sm text-muted-foreground py-2">{empty}</p>
        : <ul className="flex flex-col">{(all ? items : items.slice(0, SHOWN)).map(render)}</ul>}
      {items.length > SHOWN && (
        <button type="button" onClick={() => setAll(a => !a)} className="w-fit text-xs text-primary hover:underline">
          {all ? t('ls.less') : t('ls.more', { n: items.length })}
        </button>
      )}
    </div>
  )
}

/** Every ISO country code the browser can name, sorted by name. */
function useCountries(locale: string): { code: string; name: string }[] {
  return useMemo(() => {
    const out: { code: string; name: string }[] = []
    try {
      const dn = new Intl.DisplayNames([locale], { type: 'region' })
      for (let a = 65; a <= 90; a++) for (let b = 65; b <= 90; b++) {
        const code = String.fromCharCode(a, b)
        const name = dn.of(code)
        if (name && name !== code && !['EU', 'EZ', 'UN', 'ZZ', 'QO', 'XA', 'XB'].includes(code)) out.push({ code, name })
      }
    } catch { /* no Intl: no list */ }
    return out.sort((x, y) => x.name.localeCompare(y.name, locale))
  }, [locale])
}

function englishName(code: string): string {
  try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(code) ?? code } catch { return code }
}

export default function LikelyActors({ results }: { results: Record<string, QueryResult> }) {
  const { t, tn, locale } = useI18n()
  const sectorLabel = useSectorLabel()
  const canAnalyze = useAuth().can('analyze')
  const countries = useCountries(locale)
  const r = results.landscape
  const saved = r && !r.loading && !r.error ? (r.data as LandscapeResponse | null) : null
  const savedError = !!r && !r.loading && (!!r.error || !!(r.data as { error?: unknown } | null)?.error)

  const [manual, setManual] = useState<LandscapeResponse | null>(null)
  const [editing, setEditing] = useState(false)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const [sector, setSector] = useState('')
  const [country, setCountry] = useState('')

  const data = manual ?? saved
  const profile = manual?.profile ?? saved?.profile
  const merged = useMemo(() => mergeLikelyActors(results, data?.found ? data : null), [results, data])

  const startEdit = () => {
    setSector(profile?.sector ?? '')
    setCountry(profile?.country ?? '')
    setEditing(true)
  }
  const apply = async () => {
    if (!sector && !country) return
    setBusy(true)
    setFailed(false)
    try {
      // The company's other countries are facts about it, not a choice: they stay.
      const presence = (profile?.presence ?? []).filter(p => p.code !== country)
      const q = new URLSearchParams({ sector, country, presence: presence.map(p => p.code).join(',') })
      const res = await apiJson<LandscapeResponse>(`/company/landscape?${q}`)
      setManual({ ...res, profile: { sector: sector || null, country: country || null, country_name: country ? englishName(country) : null, presence } })
      setEditing(false)
    } catch {
      setFailed(true)
    } finally {
      setBusy(false)
    }
  }

  if (!r) return (
    <Box><p className="text-sm text-muted-foreground">{t('ls.off')}</p></Box>
  )

  const sel = 'rounded-md border border-border bg-background px-2 py-1 text-sm text-foreground'
  const btn = 'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-border text-xs font-medium hover:bg-muted/60 transition-colors'
  const source = (s?: string | null, raw?: string | null) => (s ? (raw ? t('ls.fromRaw', { source: s, raw }) : t('ls.from', { source: s })) : '')
  const presenceTitle = (p: { sources: string[]; subsidiaries?: number | null }) =>
    [t('ls.from', { source: p.sources.join(', ') }), p.subsidiaries ? tn('ls.subsidiaries', p.subsidiaries) : ''].filter(Boolean).join(' · ')

  return (
    <Box>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
        <span>
          <span className="text-xs uppercase tracking-wide text-muted-foreground mr-1.5">{t('ls.sector')}</span>
          <span className="font-medium text-foreground">{sectorLabel(profile?.sector)}</span>
          {profile?.sector_source && !manual && (
            <span className="ml-1.5 text-xs text-muted-foreground">{source(profile.sector_source, profile.sector_from)}</span>
          )}
        </span>
        <span>
          <span className="text-xs uppercase tracking-wide text-muted-foreground mr-1.5">{t('ls.country')}</span>
          <span className="font-medium text-foreground">{profile?.country ? countryName(profile.country, locale) : t('ls.unknown')}</span>
          {profile?.country_source && !manual && <span className="ml-1.5 text-xs text-muted-foreground">{source(profile.country_source)}</span>}
        </span>
        {!!profile?.presence?.length && (
          <span>
            <span className="text-xs uppercase tracking-wide text-muted-foreground mr-1.5">{t('ls.presence')}</span>
            {profile.presence.map((p, i) => (
              <span key={p.code} className="text-foreground" title={presenceTitle(p)}>
                {i > 0 && ', '}{countryName(p.code, locale)}
              </span>
            ))}
          </span>
        )}
        {canAnalyze && !editing && (r.data != null || savedError) && (
          <button type="button" onClick={startEdit} className={btn}><SlidersHorizontal className="h-3.5 w-3.5" />{t('ls.change')}</button>
        )}
        {manual && (
          <button type="button" onClick={() => { setManual(null); setFailed(false) }} className={btn}><RotateCcw className="h-3.5 w-3.5" />{t('ls.reset')}</button>
        )}
      </div>
      {editing && (
        <div className="flex flex-wrap items-center gap-2">
          <select value={sector} onChange={e => setSector(e.target.value)} className={sel} aria-label={t('ls.sector')}>
            <option value="">{t('ls.anySector')}</option>
            {SECTORS.map(s => <option key={s} value={s}>{sectorLabel(s)}</option>)}
          </select>
          <select value={country} onChange={e => setCountry(e.target.value)} className={sel} aria-label={t('ls.country')}>
            <option value="">{t('ls.anyCountry')}</option>
            {countries.map(c => <option key={c.code} value={c.code}>{c.name}</option>)}
          </select>
          <button type="button" onClick={apply} disabled={busy || (!sector && !country)} className={`${btn} text-primary disabled:opacity-50`}>
            {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}{t('ls.apply')}
          </button>
          <button type="button" onClick={() => setEditing(false)} className={btn}>{t('ls.cancel')}</button>
        </div>
      )}
      {manual && <p className="text-xs text-amber-700 dark:text-amber-400">{t('ls.manual')}</p>}
      {failed && <p className="text-xs text-red-700 dark:text-red-400">{t('ls.failed')}</p>}

      {r.loading && !manual
        ? <p className="text-sm text-muted-foreground inline-flex items-center gap-2"><Loader2 className="h-4 w-4 animate-spin" />{t('ls.loading')}</p>
        : savedError && !manual
          ? <p className="text-sm text-muted-foreground">{t('ls.failed')}</p>
          : data && !data.found && !manual
            ? <p className="text-sm text-muted-foreground">{t('ls.noProfile')}</p>
            : (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <Section title={t('ls.ransomware')} hint={t('ls.ransomwareHint', { days: data?.window_days ?? 365 })}
                  items={merged.groups} empty={t('ls.none')} render={g => <GroupRow key={g.group} g={g} />} />
                <Section title={t('ls.apt')} hint={t('ls.aptHint')}
                  items={merged.actors} empty={t('ls.none')} render={a => <ActorRow key={a.name} a={a} />} />
              </div>
            )}
      {!!data?.consulted?.length && (
        <p className="text-xs text-muted-foreground">
          {t('ls.consulted', { list: data.consulted.join(', ') })}
          {!!data.errors?.length && ` · ${t('ls.notConsulted', { list: data.errors.map(e => e.source).join(', ') })}`}
        </p>
      )}
    </Box>
  )
}

function Box({ children }: { children: React.ReactNode }) {
  const { t } = useI18n()
  return (
    <div className="rounded-lg border border-border bg-muted/10 p-5 flex flex-col gap-3">
      <p className="text-xs text-muted-foreground uppercase tracking-wide font-medium inline-flex items-center gap-2">
        <Crosshair className="h-4 w-4" />{t('ls.title')}
      </p>
      <p className="text-xs text-muted-foreground -mt-1">{t('ls.hint')}</p>
      {children}
    </div>
  )
}
