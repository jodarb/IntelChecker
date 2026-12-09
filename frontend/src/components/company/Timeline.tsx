import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { CalendarClock, ChevronDown, Copy, DatabaseZap, Download, ExternalLink, KeyRound, Newspaper, Skull } from 'lucide-react'
import type { QueryResult } from '@/registry'
import { useI18n } from '@/i18n/useI18n'
import type { MessageKey } from '@/i18n/types'
import { useAuth } from '@/auth/context'
import { fmtDate } from '@/lib/format'
import { countryName } from '@/lib/countries'
import { downloadCsv, downloadJson } from '@/lib/export'

// The company's incident timeline: one row per event (leak-site claim, infostealer
// infections, breach, news headline), newest first. A row opens to everything its
// source returned about it, with a link to the source; filters by kind, all rows on
// demand and CSV / JSON export of what is shown.

// ── Raw source responses (the fields read here; see the backend services) ────

interface RlVictim {
  victim?: string; group?: string | null; domain?: string | null; country?: string | null; sector?: string | null
  attack_date?: string | null; discovered?: string | null; description?: string | null
  data_size?: unknown; ransom?: unknown; link?: string | null; claim_url?: string | null
}
interface RlCompany { listed?: boolean; matches?: RlVictim[] }
interface HrDomain { domain?: string; total?: number; employees?: number; users?: number; third_parties?: number }
interface HrCompany {
  employees?: number; users?: number; third_parties?: number
  last_employee_compromised?: string | null; last_user_compromised?: string | null
  stealer_families?: { name?: string; count?: number }[]; third_party_domains?: string[]
  per_domain?: HrDomain[]; link?: string
}
interface HibpBreach {
  name?: string; title?: string; breach_date?: string | null; added_date?: string | null; pwn_count?: number | null
  data_classes?: string[]; verified?: boolean; sensitive?: boolean; description?: string | null; link?: string | null
}
interface GdeltArticle { title?: string; url?: string; source?: string | null; language?: string | null; source_country?: string | null; seen?: string | null; in_title?: boolean }

type Kind = 'ransomware' | 'stealer' | 'breach' | 'news'
const KINDS: Kind[] = ['ransomware', 'stealer', 'breach', 'news']

interface Detail { label: string; value: React.ReactNode; text: string }

interface Event {
  date: string
  kind: Kind
  text: string
  source: string
  href?: string
  /** A ransomware group: its actor report is a click away */
  actor?: string
  details: Detail[]
  description?: string
  /** .onion page: text to copy, never a link */
  onion?: string
}

const KIND: Record<Kind, { icon: React.ReactNode; cls: string }> = {
  ransomware: { icon: <Skull className="h-3.5 w-3.5" />, cls: 'text-red-400' },
  stealer: { icon: <KeyRound className="h-3.5 w-3.5" />, cls: 'text-amber-400' },
  breach: { icon: <DatabaseZap className="h-3.5 w-3.5" />, cls: 'text-amber-400' },
  news: { icon: <Newspaper className="h-3.5 w-3.5" />, cls: 'text-sky-400' },
}

const SHOWN = 20

function payload<T>(results: Record<string, QueryResult>, id: string): T | null {
  const r = results[id]
  if (!r || r.loading || r.error || !r.data || (r.data as { error?: unknown }).error) return null
  return r.data as T
}

const arr = <T,>(v: T[] | null | undefined): T[] => (Array.isArray(v) ? v : [])
const scalar = (v: unknown): string => (typeof v === 'string' || typeof v === 'number' ? String(v) : '')

function useEvents(results: Record<string, QueryResult>): Event[] {
  const { t, locale } = useI18n()
  return useMemo(() => {
    const events: Event[] = []
    const n = (v: unknown) => Number(v ?? 0).toLocaleString(locale)
    // Only details with a value; `text` is what the export writes.
    const d = (label: MessageKey, value: React.ReactNode, text?: string): Detail[] =>
      value == null || value === '' || (Array.isArray(value) && value.length === 0) ? [] : [{ label: t(label), value, text: text ?? String(value) }]

    const rl = payload<RlCompany>(results, 'ransomwarelive')
    for (const v of rl?.listed ? arr(rl.matches) : []) {
      const date = v.discovered ?? v.attack_date
      if (!date) continue
      events.push({
        date, kind: 'ransomware', source: 'ransomware.live', href: v.link ?? undefined, actor: v.group ?? undefined,
        text: t('report.ev.claim', { group: v.group ?? '?', victim: v.victim ?? '' }),
        details: [
          ...d('tl.f.victim', v.victim),
          ...d('tl.f.group', v.group),
          ...d('tl.f.sector', v.sector),
          ...d('tl.f.country', v.country ? countryName(v.country, locale) : null),
          ...d('tl.f.attackDate', fmtDate(v.attack_date, locale)),
          ...d('tl.f.published', fmtDate(v.discovered, locale)),
          ...d('tl.f.dataSize', scalar(v.data_size)),
          ...d('tl.f.ransom', scalar(v.ransom)),
        ],
        description: v.description ?? undefined,
        onion: v.claim_url ?? undefined,
      })
    }

    const hr = payload<HrCompany>(results, 'hudsonrock')
    if (hr) {
      const families = arr(hr.stealer_families).filter(f => f.name).map(f => `${f.name} (${f.count ?? 0})`)
      const byDomain = arr(hr.per_domain).filter(p => p.domain)
        .map(p => `${p.domain}: ${n(p.employees)} / ${n(p.users)} / ${n(p.third_parties)}`)
      const common = [
        ...d('tl.f.families', families.join(', ')),
        ...d('tl.f.domains', byDomain.length > 1 ? byDomain.join(' · ') : null),
        ...d('tl.f.thirdParties', hr.third_parties ? n(hr.third_parties) : null),
        ...d('tl.f.thirdPartyDomains', arr(hr.third_party_domains).join(', ')),
      ]
      if (hr.last_employee_compromised) events.push({
        date: hr.last_employee_compromised, kind: 'stealer', source: 'Hudson Rock', href: hr.link,
        text: t('tl.ev.employeeN', { n: n(hr.employees) }),
        details: [...d('tl.f.employees', n(hr.employees)), ...d('tl.f.users', n(hr.users)), ...common],
      })
      if (hr.last_user_compromised) events.push({
        date: hr.last_user_compromised, kind: 'stealer', source: 'Hudson Rock', href: hr.link,
        text: t('tl.ev.userN', { n: n(hr.users) }),
        details: [...d('tl.f.users', n(hr.users)), ...d('tl.f.employees', n(hr.employees)), ...common],
      })
    }

    const hb = payload<{ breaches?: HibpBreach[] }>(results, 'hibp')
    for (const b of arr(hb?.breaches)) {
      if (!b.breach_date) continue
      const flags = [b.verified ? t('tl.flag.verified') : t('tl.flag.unverified'), b.sensitive ? t('tl.flag.sensitive') : ''].filter(Boolean)
      events.push({
        date: b.breach_date, kind: 'breach', source: 'Have I Been Pwned', href: b.link ?? undefined,
        text: t('report.ev.breach', { title: b.title ?? b.name ?? '', n: n(b.pwn_count) }),
        details: [
          ...d('tl.f.breachDate', fmtDate(b.breach_date, locale)),
          ...d('tl.f.addedDate', fmtDate(b.added_date, locale)),
          ...d('tl.f.accounts', b.pwn_count != null ? n(b.pwn_count) : null),
          ...d('tl.f.dataClasses', arr(b.data_classes).join(', ')),
          ...d('tl.f.flags', flags.join(' · ')),
        ],
        description: b.description ?? undefined,
      })
    }

    const gd = payload<{ articles?: GdeltArticle[] }>(results, 'gdelt')
    for (const a of arr(gd?.articles).filter(x => x.in_title)) {
      if (!a.seen) continue
      events.push({
        date: a.seen, kind: 'news', source: 'GDELT', href: a.url,
        text: a.title || a.url || '',
        details: [
          ...d('tl.f.media', a.source),
          ...d('tl.f.language', a.language),
          ...d('tl.f.mediaCountry', a.source_country),
        ],
      })
    }
    return events.sort((a, b) => String(b.date).localeCompare(String(a.date)))
  }, [results, t, locale])
}

function Row({ e }: { e: Event }) {
  const { t, locale } = useI18n()
  const canAnalyze = useAuth().can('analyze')
  const [open, setOpen] = useState(false)
  return (
    <li className="border-t border-border first:border-t-0">
      <button type="button" onClick={() => setOpen(o => !o)} aria-expanded={open} title={t('tl.expand')}
        className="w-full grid grid-cols-[110px_20px_minmax(0,1fr)_auto] items-baseline gap-2 py-2 text-sm text-left hover:bg-muted/30 rounded">
        <span className="text-xs text-muted-foreground tabular-nums">{fmtDate(e.date, locale)}</span>
        <span className={KIND[e.kind].cls}>{KIND[e.kind].icon}</span>
        <span className="text-foreground">{e.text}</span>
        <span className="inline-flex items-center gap-2 text-xs text-muted-foreground">
          {e.source}
          <ChevronDown className={`h-3.5 w-3.5 transition-transform ${open ? 'rotate-180' : ''}`} />
        </span>
      </button>
      {open && (
        <div className="ml-[132px] mb-3 flex flex-col gap-2 rounded-md border border-border bg-background/60 p-3 text-sm">
          {e.details.length > 0 && (
            <dl className="grid grid-cols-[minmax(8rem,auto)_minmax(0,1fr)] gap-x-4 gap-y-1">
              {e.details.map(x => (
                <div key={x.label} className="contents">
                  <dt className="text-xs uppercase tracking-wide text-muted-foreground pt-0.5">{x.label}</dt>
                  <dd className="text-foreground break-words">{x.value}</dd>
                </div>
              ))}
            </dl>
          )}
          {e.description && <p className="text-muted-foreground leading-relaxed">{e.description}</p>}
          {e.onion && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="uppercase tracking-wide text-muted-foreground">{t('tl.f.leakPage')}</span>
              <code className="font-mono break-all text-foreground">{e.onion}</code>
              <button type="button" onClick={() => navigator.clipboard?.writeText(e.onion!)} title={t('tl.copy')} className="text-muted-foreground hover:text-foreground">
                <Copy className="h-3.5 w-3.5" />
              </button>
              <span className="text-muted-foreground">{t('tl.leakNote')}</span>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-4 text-xs">
            {e.href && (
              <a href={e.href} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-primary hover:underline">
                {t('tl.viewOn', { source: e.source })}<ExternalLink className="h-3 w-3" />
              </a>
            )}
            {e.actor && canAnalyze && (
              <Link to={`/results?indicator=${encodeURIComponent(e.actor)}&type=threat-actor`} className="text-primary hover:underline">{t('tl.openActor')}</Link>
            )}
          </div>
        </div>
      )}
    </li>
  )
}

export default function Timeline({ results, name }: { results: Record<string, QueryResult>; name: string }) {
  const { t } = useI18n()
  const events = useEvents(results)
  const [kind, setKind] = useState<Kind | null>(null)
  const [all, setAll] = useState(false)
  if (events.length === 0) return null
  const filtered = kind ? events.filter(e => e.kind === kind) : events
  const shown = all ? filtered : filtered.slice(0, SHOWN)
  const counts = Object.fromEntries(KINDS.map(k => [k, events.filter(e => e.kind === k).length])) as Record<Kind, number>
  const exportRows = () => filtered.map(e => ({
    [t('tl.col.date')]: e.date.slice(0, 10), [t('tl.col.kind')]: t(`tl.kind.${e.kind}`), [t('tl.col.event')]: e.text,
    [t('tl.col.source')]: e.source, [t('tl.col.link')]: e.href ?? '',
    [t('tl.col.details')]: [...e.details.map(x => `${x.label}: ${x.text}`), e.description ?? ''].filter(Boolean).join(' | '),
  }))
  const file = `${name}_timeline`
  const chip = (active: boolean) => `px-2.5 py-1 rounded-full border text-xs font-medium transition-colors ${active ? 'border-primary bg-primary/10 text-primary' : 'border-border text-muted-foreground hover:text-foreground'}`
  const btn = 'flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-medium border border-border hover:bg-muted/60 transition-colors text-muted-foreground hover:text-foreground'
  return (
    <div className="rounded-lg border border-border bg-muted/10 p-5 flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-muted-foreground uppercase tracking-wide font-medium inline-flex items-center gap-2">
          <CalendarClock className="h-4 w-4" />{t('report.timeline')}
        </p>
        <div className="flex items-center gap-2">
          <button type="button" className={btn} onClick={() => { const r = exportRows(); downloadCsv(file, Object.keys(r[0] ?? {}), r.map(x => Object.values(x))) }}>
            <Download className="h-3.5 w-3.5" />CSV
          </button>
          <button type="button" className={btn} onClick={() => downloadJson(file, exportRows())}><Download className="h-3.5 w-3.5" />JSON</button>
        </div>
      </div>
      <div className="flex flex-wrap gap-2">
        <button type="button" className={chip(kind == null)} onClick={() => setKind(null)}>{t('tl.all')} ({events.length})</button>
        {KINDS.filter(k => counts[k] > 0).map(k => (
          <button key={k} type="button" className={chip(kind === k)} onClick={() => setKind(k)}>{t(`tl.kind.${k}`)} ({counts[k]})</button>
        ))}
      </div>
      <ol className="flex flex-col">
        {shown.map((e, i) => <Row key={`${e.kind}-${e.date}-${i}`} e={e} />)}
      </ol>
      {filtered.length > SHOWN && (
        <button type="button" onClick={() => setAll(a => !a)} className="w-fit text-xs text-primary hover:underline">
          {all ? t('tl.showLess') : t('tl.showAll', { n: filtered.length })}
        </button>
      )}
    </div>
  )
}
