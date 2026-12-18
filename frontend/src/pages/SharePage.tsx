import { useEffect, useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { AlertTriangle, Check, CheckCircle2, ExternalLink, Loader2, Lock, Plus, Trash2, Upload } from 'lucide-react'
import Layout from '@/components/Layout'
import BackButton from '@/components/BackButton'
import type { MispExport } from '@/components/MispUpload'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useFetchJson } from '@/hooks/useFetchJson'
import { useQuota } from '@/hooks/useQuota'
import { useVerdictWeights } from '@/hooks/useVerdictWeights'
import { useI18n } from '@/i18n/useI18n'
import { rich } from '@/i18n/rich'
import { authErrorText } from '@/i18n/errors'
import { ApiError, apiJson } from '@/lib/api'
import { parseBulk } from '@/lib/detect'
import {
  addArtifacts, canFlagIds, CATEGORIES, fromHistory, MAX_ATTRIBUTES, mispTypesFor, newUuid, toArtifact, today,
  type EventArtifact, type HistoryArtifact,
} from '@/lib/mispEvent'
import { quadrantLabel } from '@/quadrants'
import type { IndicatorType } from '@/registry'

// The Share tab: composer of a MISP event with artifacts from lookups (picked here, or
// sent by the "Upload to MISP" buttons as ?history=1,2,3), typed by hand, or both. The backend (services/misp_push.py) validates and uploads it.

interface Target {
  id: string
  name: string
  /** Set by the admin, shown so that the user knows how far the event can go */
  distribution: number
  threat_level: number
  fixed_tags: string[]
  tags: string[]
  /** At most one tag of each (exactly one if required) */
  tag_groups: TagGroup[]
  /** Set by the admin: every artifact that can carry the IDS flag does */
  ids_required: boolean
  allow_publish: boolean
}

interface TagGroup {
  name: string
  required: boolean
  tags: string[]
}

interface Created extends MispExport {
  rejected: { type: string; value: string; reason: string | null }[]
  missing_tags: string[]
  /** Lookup tokens, for who has a limit */
  tokens_earned: number
}

/** An event created from IntelChecker that already holds an artifact */
interface PastEvent {
  /** The upload's: a reinstalled MISP numbers its events again */
  id: number
  event_id: string
  info: string
  url: string
  timestamp: string
  username: string | null
}
type Uploaded = Record<string, PastEvent[]>

/** Any event of the destination that holds an artifact, whoever created it */
type MispEvent = Pick<PastEvent, 'event_id' | 'url'> & { info: string | null }

const selectClass = 'h-9 w-full rounded-md border border-input bg-background px-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50'
const cellSelect = 'h-8 rounded-md border border-input bg-background px-1.5 text-xs text-foreground focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50'
const fieldLabel = 'flex flex-col gap-1 text-xs text-muted-foreground'

export default function SharePage() {
  const [params] = useSearchParams()
  const ids = params.get('history') ?? ''
  const [round, setRound] = useState(0)   // a new one after each upload: fresh form and list
  return <Composer key={`${ids}#${round}`} ids={ids} onAnother={() => setRound(n => n + 1)} />
}

function Composer({ ids, onAnother }: { ids: string; onAnother: () => void }) {
  const { t, locale } = useI18n()
  const navigate = useNavigate()
  const config = useVerdictWeights()
  const targets = useFetchJson<Target[]>('/misp/targets')
  const history = useFetchJson<HistoryArtifact[]>(ids ? `/history?ids=${encodeURIComponent(ids)}` : null)
  const recent = useFetchJson<MispExport[]>('/misp/events')

  const another = () => { if (ids) navigate('/share'); else onAnother() }
  const ready = targets.data && config && (!ids || history.data)

  return (
    <Layout tab="share">
      <main className="flex-1 px-6 py-6 w-full max-w-6xl mx-auto flex flex-col gap-6">
        <div className="flex items-start gap-4">
          {ids && <BackButton fallback="/share" />}
          <div>
            <h2 className="text-xl font-semibold text-foreground">{t('mispEvent.title')}</h2>
            <p className="text-sm text-muted-foreground">{rich(t('mispEvent.subtitle'))}</p>
          </div>
        </div>
        {targets.failed || history.failed ? <p role="alert" className="text-sm text-red-400">{t('mispEvent.loadError')}</p>
          : !ready ? <p className="text-sm text-muted-foreground">{t('common.loading')}</p>
          : targets.data!.length === 0 ? <p className="text-sm text-muted-foreground">{rich(t('mispEvent.noTargets'))}</p>
          : <EventForm targets={targets.data!} entries={history.data ?? []} riskThreshold={config.thresholds.risk} onAnother={another} />}

        {!!recent.data?.length && (
          <section className="flex flex-col gap-2">
            <h3 className="text-xs uppercase tracking-wide text-muted-foreground font-medium">{t('mispEvent.recent')}</h3>
            <ul className="rounded-lg border border-border divide-y divide-border/60 text-sm">
              {recent.data.slice(0, 10).map(e => <RecentRow key={e.id} event={e} locale={locale} />)}
            </ul>
          </section>
        )}
      </main>
    </Layout>
  )
}

function RecentRow({ event: e, locale }: { event: MispExport; locale: string }) {
  const { t, tn } = useI18n()
  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2">
      <span className="text-xs text-muted-foreground tabular-nums">{new Date(e.timestamp.replace(' ', 'T') + 'Z').toLocaleString(locale)}</span>
      <a href={e.event_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-primary hover:underline break-all">
        {e.info}<ExternalLink className="h-3 w-3 shrink-0" />
      </a>
      <span className="ml-auto text-xs text-muted-foreground">
        {e.instance_name} · {tn('mispEvent.recentCount', e.attributes)} · {t(e.published ? 'mispEvent.published' : 'mispEvent.unpublished')}
        {e.username && <> · {e.username}</>}
      </span>
    </li>
  )
}

function EventForm({ targets, entries, riskThreshold, onAnother }: {
  targets: Target[]
  entries: HistoryArtifact[]
  riskThreshold: number
  onAnother: () => void
}) {
  const i18n = useI18n()
  const { t, tn } = i18n
  const { refresh: refreshQuota } = useQuota()
  const [targetId, setTargetId] = useState(targets[0].id)
  const commentOf = (e: HistoryArtifact) => {
    const text = t('mispEvent.comment', {
      date: e.timestamp.slice(0, 10), risk: e.score == null ? '—' : `${e.score}/10`,
      knowledge: e.knowledge_score == null ? '—' : `${e.knowledge_score}/10`,
    })
    return e.quadrant ? `${text} (${quadrantLabel(e.quadrant, t, e.type as IndicatorType)})` : text
  }
  const [rows, setRows] = useState<EventArtifact[]>(() => fromHistory(entries, riskThreshold, commentOf))
  const [info, setInfo] = useState(rows.length === 1 ? rows[0].value : '')
  const [date, setDate] = useState(() => today())
  const [analysis, setAnalysis] = useState(0)
  // null = the destination's default
  const [threatLevel, setThreatLevel] = useState<number | null>(null)
  const [pickedTags, setPickedTags] = useState<string[]>([])
  const [text, setText] = useState('')
  const [uuid, setUuid] = useState(newUuid)
  const [sending, setSending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [uncertain, setUncertain] = useState(false)   // no answer: it may exist, so nothing changes until a retry
  const [created, setCreated] = useState<Created | null>(null)

  const target = targets.find(x => x.id === targetId) ?? targets[0]
  // each destination has its own
  const tags = pickedTags.filter(tag => target.tags.includes(tag) || target.tag_groups.some(g => g.tags.includes(tag)))
  const missingGroups = target.tag_groups.filter(g => g.required && !g.tags.some(tag => tags.includes(tag)))
  const unsupported = entries.filter(e => !toArtifact(e.type, e.indicator)).length
  const uploaded = useCheck<PastEvent>('/misp/uploaded', target, rows)
  const existing = useCheck<MispEvent>('/misp/check', target, rows, 500)

  const lines = useMemo(() => parseBulk(text), [text])
  const typed = useMemo(() => {
    const present = new Set(rows.map(r => r.key))
    return addArtifacts([], lines.flatMap(l => {
      const row = l.detected && toArtifact(l.detected.type, l.detected.indicator)
      return row && !present.has(row.key) ? [row] : []
    }))
  }, [lines, rows])
  const unknown = lines.filter(l => !l.detected)

  const update = (key: string, change: Partial<EventArtifact>) =>
    setRows(prev => prev.map(r => (r.key === key ? { ...r, ...change } : r)))
  const flagAll = (on: boolean) => setRows(prev => prev.map(r => ({ ...r, toIds: on && canFlagIds(r.mispType) })))
  const addTyped = () => {
    setRows(prev => addArtifacts(prev, typed))
    setText(unknown.map(l => l.raw).join('\n'))   // what wasn't recognised stays, to be fixed
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setSending(true)
    setError(null)
    try {
      setCreated(await apiJson<Created>('/misp/events', 'POST', {
        instance: target.id, uuid, info: info.trim(), date, analysis,
        threat_level: threatLevel ?? target.threat_level,
        tags,
        attributes: rows.map(r => ({
          type: r.mispType, value: r.value, category: r.category, to_ids: flagged(r, target), comment: r.comment, history_id: r.historyId,
        })),
      }))
      refreshQuota()
    } catch (err) {
      const code = err instanceof ApiError ? err.code : undefined
      // A TypeError or a proxy error: the request may have reached MISP all the same.
      setUncertain(!(err instanceof ApiError) || ['MispTimeout', 'MispUnreachable', 'MispBadAnswer', 'MispUploadInProgress'].includes(code ?? '')
        || (err.status >= 500 && code !== 'MispRejected' && code !== 'MispUnauthorized' && code !== 'MissingCertificate'))
      setError(code === 'MispRejected' ? t('mispEvent.rejectedBy', { detail: (err as ApiError).message }) : authErrorText(i18n, err))
    } finally {
      setSending(false)
    }
  }

  if (created) return <Result created={created} target={target} onAnother={onAnother} />

  const tooMany = rows.length > MAX_ATTRIBUTES
  const locked = sending || uncertain
  return (
    <form onSubmit={submit} className="flex flex-col gap-5">
      <fieldset disabled={locked} className="flex flex-col gap-5 min-w-0">
        <section className="grid grid-cols-1 md:grid-cols-3 gap-3 rounded-lg border border-border bg-muted/10 p-4">
          <label className={`${fieldLabel} md:col-span-2`}>
            {t('mispEvent.info')}
            <Input value={info} onChange={e => setInfo(e.target.value)} required maxLength={1000} placeholder={t('mispEvent.infoPlaceholder')} className="h-9" />
          </label>
          <label className={fieldLabel}>
            {t('mispEvent.target')}
            <select value={target.id} onChange={e => setTargetId(e.target.value)} className={selectClass}>
              {targets.map(x => <option key={x.id} value={x.id}>{x.name}</option>)}
            </select>
            <span>{t('mispEvent.distributionOf', { value: t(`mispEvent.distribution.${target.distribution as 0 | 1 | 2 | 3}`) })}</span>
          </label>
          <label className={fieldLabel}>
            {t('mispEvent.date')}
            <Input type="date" value={date} onChange={e => setDate(e.target.value)} required className="h-9 dark:[color-scheme:dark]" />
          </label>
          <label className={fieldLabel}>
            {t('mispEvent.threatLevel')}
            <select value={threatLevel ?? target.threat_level} onChange={e => setThreatLevel(Number(e.target.value))} className={selectClass}>
              {([1, 2, 3, 4] as const).map(l => <option key={l} value={l}>{t(`misp.level.${l}`)}</option>)}
            </select>
          </label>
          <label className={fieldLabel}>
            {t('mispEvent.analysis')}
            <select value={analysis} onChange={e => setAnalysis(Number(e.target.value))} className={selectClass}>
              {([0, 1, 2] as const).map(a => <option key={a} value={a}>{t(`misp.analysis.${a}`)}</option>)}
            </select>
          </label>
          <div className={`${fieldLabel} md:col-span-3`}>
            <span aria-hidden="true">{t('mispEvent.tags')}</span>
            <TagPicker fixed={target.fixed_tags} options={target.tags} groups={target.tag_groups} value={tags} onChange={setPickedTags} />
          </div>
        </section>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <HistoryPicker present={new Set(rows.map(r => r.key))} ticked={rows.filter(r => r.historyId != null).length}
          onToggle={(key, entry, on) => setRows(prev => on
            ? addArtifacts(prev, fromHistory([entry], riskThreshold, commentOf)) : prev.filter(r => r.key !== key))} />
        <section className="flex flex-col gap-2 rounded-lg border border-border bg-muted/10 p-4">
          <label htmlFor="event-add" className="text-sm font-medium text-foreground">{t('mispEvent.add')}</label>
          <p className="text-xs text-muted-foreground">{rich(t('mispEvent.addHelp'))}</p>
          <textarea id="event-add" value={text} onChange={e => setText(e.target.value)} spellCheck={false} rows={7}
            className="block w-full grow resize-y rounded-md border border-input bg-background px-3 py-2 font-mono text-xs leading-5 text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring" />
          <div className="flex flex-wrap items-center gap-3">
            <Button type="button" variant="outline" size="sm" disabled={typed.length === 0} onClick={addTyped}>
              <Plus className="h-3.5 w-3.5" />{tn('mispEvent.addButton', typed.length)}
            </Button>
            {unknown.length > 0 && <span className="text-xs text-red-400">{tn('bulk.unknown', unknown.length)}</span>}
          </div>
        </section>
        </div>

        <section className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium text-foreground">{tn('mispEvent.artifacts', rows.length)}</span>
            {!target.ids_required && rows.some(r => canFlagIds(r.mispType)) && (
              <span className="ml-auto flex gap-1">
                <Button type="button" variant="ghost" size="sm" onClick={() => flagAll(true)}>{t('mispEvent.idsAll')}</Button>
                <Button type="button" variant="ghost" size="sm" onClick={() => flagAll(false)}>{t('mispEvent.idsNone')}</Button>
              </span>
            )}
          </div>
          {target.ids_required && rows.some(r => canFlagIds(r.mispType)) && (
            <p className="flex items-center gap-1.5 text-xs text-muted-foreground"><Lock className="h-3 w-3 shrink-0" aria-hidden="true" />{t('mispEvent.idsRequired')}</p>
          )}
          {unsupported > 0 && <p className="text-xs text-amber-600 dark:text-amber-400">{tn('mispEvent.unsupported', unsupported)}</p>}
          {tooMany && <p role="alert" className="text-xs text-red-400">{t('mispEvent.tooMany', { max: MAX_ATTRIBUTES })}</p>}
          <UploadedWarning target={target} rows={rows} found={uploaded.found} />
          {uploaded.error && <p className="text-xs text-amber-600 dark:text-amber-400">{t('mispEvent.checkFailed', { name: target.name, reason: uploaded.error })}</p>}
          {existing.checking && <p className="text-xs text-muted-foreground">{t('mispEvent.searching', { name: target.name })}</p>}
          {existing.error && <p className="text-xs text-amber-600 dark:text-amber-400">{t('mispEvent.searchFailed', { name: target.name, reason: existing.error })}</p>}
          {rows.length === 0 ? <p className="text-sm text-muted-foreground">{rich(t('mispEvent.noArtifacts'))}</p> : (
            <div className="overflow-x-auto rounded-lg border border-border">
              <table className="w-full min-w-[56rem] text-xs">
                <thead className="bg-muted/40 text-left text-muted-foreground">
                  <tr>
                    <th className="px-3 py-2 font-medium">{t('mispEvent.colValue')}</th>
                    <th className="px-2 py-2 font-medium">{t('mispEvent.colType')}</th>
                    <th className="px-2 py-2 font-medium">{t('mispEvent.colCategory')}</th>
                    <th className="px-2 py-2 font-medium text-center" title={t('mispEvent.colIdsTitle')}>{t('mispEvent.colIds')}</th>
                    <th className="px-2 py-2 font-medium">{t('mispEvent.colComment')}</th>
                    <th className="w-10" />
                  </tr>
                </thead>
                <tbody>
                  {rows.map(r => (
                    <ArtifactRow key={r.key} row={r} target={target} events={existing.found[r.value] ?? (existing.error ? uploaded.found[r.value] : undefined) ?? []}
                      onChange={change => update(r.key, change)} onRemove={() => setRows(prev => prev.filter(x => x.key !== r.key))} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </fieldset>

      {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
      {missingGroups.length > 0 && rows.length > 0 && (
        <p className="text-sm text-amber-600 dark:text-amber-400">{t('mispEvent.tagGroupMissing', { groups: missingGroups.map(g => g.name).join(', ') })}</p>
      )}
      {uncertain && <p className="text-sm text-amber-600 dark:text-amber-400">{rich(t('mispEvent.uncertain'))}</p>}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={sending || rows.length === 0 || tooMany || !info.trim() || missingGroups.length > 0} className="gap-2">
          {sending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Upload className="h-4 w-4" />}
          {sending ? t('mispEvent.submitting') : uncertain ? t('mispEvent.retry') : t('mispEvent.submit', { name: target.name })}
        </Button>
        {uncertain && !sending && (
          <Button type="button" variant="ghost" onClick={() => { setUuid(newUuid()); setUncertain(false); setError(null) }}>
            {t('mispEvent.editAnyway')}
          </Button>
        )}
      </div>
    </form>
  )
}

/** The tags an admin set up for the destination, the only ones an event can carry: the
 *  fixed ones, shown but not removable, the ones to choose from, and the groups of which
 *  only one can be chosen (picking another replaces it). */
function TagPicker({ fixed, options, groups, value, onChange }: {
  fixed: string[]
  options: string[]
  groups: TagGroup[]
  value: string[]
  onChange: (tags: string[]) => void
}) {
  const { t } = useI18n()
  if (fixed.length + options.length + groups.length === 0) return <p className="text-xs text-muted-foreground">{rich(t('mispEvent.noTags'))}</p>
  const chip = (on: boolean) => `inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-xs break-all transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
    on ? 'border-primary bg-primary/15 text-foreground font-medium' : 'border-border text-muted-foreground hover:bg-muted/60 hover:text-foreground'}`
  return (
    <div className="flex flex-col gap-2">
      {fixed.length + options.length > 0 && (
        <div role="group" aria-label={t('mispEvent.tags')} className="flex flex-wrap gap-1.5">
          {fixed.map(tag => (
            <span key={tag} title={t('mispEvent.tagFixed')}
              className="inline-flex items-center gap-1 rounded-full border border-dashed border-primary bg-primary/15 px-2.5 py-1 text-xs font-medium text-foreground break-all">
              <Lock className="h-3 w-3 shrink-0 text-primary" aria-hidden="true" />{tag}
              <span className="sr-only">({t('mispEvent.tagFixed')})</span>
            </span>
          ))}
          {options.map(tag => {
            const on = value.includes(tag)
            return (
              <button key={tag} type="button" aria-pressed={on} onClick={() => onChange(on ? value.filter(v => v !== tag) : [...value, tag])}
                className={chip(on)}>
                {on && <Check className="h-3 w-3 shrink-0 text-primary" />}{tag}
              </button>
            )
          })}
        </div>
      )}
      {groups.map(g => {
        const missing = g.required && !g.tags.some(tag => value.includes(tag))
        return (
          <div key={g.name} role="radiogroup" aria-label={g.name} aria-required={g.required} className="flex flex-wrap items-center gap-1.5">
            <span className={`mr-1 text-xs ${missing ? 'text-amber-600 dark:text-amber-400' : 'text-muted-foreground'}`}>
              <span className="font-medium text-foreground">{g.name}</span> · {t(g.required ? 'mispEvent.tagGroupRequired' : 'mispEvent.tagGroupOne')}
            </span>
            {g.tags.map(tag => {
              const on = value.includes(tag)
              const others = value.filter(v => !g.tags.includes(v))
              return (
                <button key={tag} type="button" role="radio" aria-checked={on}
                  // a required group can't be left empty once chosen; an optional one can
                  onClick={() => onChange(on ? (g.required ? value : others) : [...others, tag])}
                  className={chip(on)}>
                  <span aria-hidden="true" className={`h-2.5 w-2.5 shrink-0 rounded-full border ${on ? 'border-primary bg-primary' : 'border-muted-foreground'}`} />
                  {tag}
                </button>
              )
            })}
          </div>
        )
      })}
    </div>
  )
}

/** Lookups to tick for the event, one per artifact: the latest ones, or the matches of a
 *  search over the whole History. */
function HistoryPicker({ present, ticked, onToggle }: {
  present: Set<string>
  /** How many rows come from the History, listed here right now or not */
  ticked: number
  onToggle: (key: string, entry: HistoryArtifact, on: boolean) => void
}) {
  const { t, tn, locale } = useI18n()
  const [filter, setFilter] = useState('')
  const [search, setSearch] = useState('')   // the filter once typing stops
  useEffect(() => {
    const timer = setTimeout(() => setSearch(filter.trim()), 300)
    return () => clearTimeout(timer)
  }, [filter])
  const latest = useFetchJson<HistoryArtifact[]>('/history')
  const matches = useFetchJson<HistoryArtifact[]>(search ? `/history?q=${encodeURIComponent(search)}` : null)
  const options = useMemo(() => {
    const seen = new Set<string>()
    return [...(matches.data ?? []), ...(latest.data ?? [])].sort((a, b) => b.id - a.id).flatMap(entry => {
      const row = toArtifact(entry.type, entry.indicator)
      if (!row || seen.has(row.key)) return []
      seen.add(row.key)
      return [{ key: row.key, entry }]
    })
  }, [latest.data, matches.data])
  const shown = options.filter(o => o.entry.indicator.toLowerCase().includes(filter.trim().toLowerCase()))
  const busy = latest.loading || matches.loading || search !== filter.trim()
  return (
    <section className="flex flex-col gap-2 rounded-lg border border-border bg-muted/10 p-4 min-w-0">
      <div className="flex items-baseline justify-between gap-2">
        <label htmlFor="event-history" className="text-sm font-medium text-foreground">{t('mispEvent.fromHistory')}</label>
        {ticked > 0 && <span className="text-xs text-muted-foreground">{tn('mispEvent.ticked', ticked)}</span>}
      </div>
      <p className="text-xs text-muted-foreground">{rich(t('mispEvent.fromHistoryHelp'))}</p>
      <Input id="event-history" value={filter} onChange={e => setFilter(e.target.value)} placeholder={t('mispEvent.filter')}
        onKeyDown={e => { if (e.key === 'Enter') e.preventDefault() }} className="h-9" autoComplete="off" spellCheck={false} />
      <ul className="h-56 overflow-y-auto rounded-md border border-border divide-y divide-border/60 text-xs">
        {shown.map(({ key, entry }) => (
          <li key={key}>
            <label className={`flex items-center gap-2.5 px-2.5 py-1.5 cursor-pointer hover:bg-muted/60 ${present.has(key) ? 'bg-primary/10' : ''}`}>
              <input type="checkbox" checked={present.has(key)} onChange={e => onToggle(key, entry, e.target.checked)}
                aria-label={t('mispEvent.select', { indicator: entry.indicator })} className="h-4 w-4 shrink-0" />
              <span className="min-w-0 truncate font-mono text-foreground" title={entry.indicator}>{entry.indicator}</span>
              <span className="shrink-0 text-muted-foreground">{t(`typeShort.${entry.type as IndicatorType}`)}</span>
              <span className="ml-auto shrink-0 tabular-nums text-muted-foreground">
                {new Date(entry.timestamp.replace(' ', 'T') + 'Z').toLocaleDateString(locale)} · R {entry.score ?? '—'}
              </span>
            </label>
          </li>
        ))}
        {shown.length === 0 && (
          <li className="px-2.5 py-2 text-muted-foreground">
            {latest.failed || matches.failed ? t('common.backendDown') : busy ? t('common.loading') : t('mispEvent.filterNone')}
          </li>
        )}
      </ul>
    </section>
  )
}

const MAX_LINKS = 10

/** The ids of the MISP events an artifact is in, the newest ones first and the rest on demand. */
function EventLinks({ events }: { events: MispEvent[] }) {
  const { t, tn } = useI18n()
  const [all, setAll] = useState(false)
  if (events.length === 0) return null
  return (
    <span className="mt-1 flex flex-wrap gap-x-2 text-muted-foreground">
      {tn('mispEvent.existing', events.length)}
      {(all ? events : events.slice(0, MAX_LINKS)).map((e, i) => (
        <a key={i} href={e.url} target="_blank" rel="noreferrer" title={e.info ?? undefined} className="text-primary hover:underline">#{e.event_id}</a>
      ))}
      {!all && events.length > MAX_LINKS && (
        <button type="button" onClick={() => setAll(true)} className="underline hover:text-foreground">
          {t('mispEvent.repeatedMore', { n: events.length - MAX_LINKS })}
        </button>
      )}
    </span>
  )
}

/** Whether the artifact goes with the IDS flag: the user's choice, unless the admin requires it. */
const flagged = (r: EventArtifact, target: Target) => canFlagIds(r.mispType) && (target.ids_required || r.toIds)

function ArtifactRow({ row: r, target, events, onChange, onRemove }: {
  row: EventArtifact
  target: Target
  /** Where it already is: every event of the MISP, or only ours if it couldn't be asked */
  events: MispEvent[]
  onChange: (change: Partial<EventArtifact>) => void
  onRemove: () => void
}) {
  const { t } = useI18n()
  const types = mispTypesFor(r.artifactType, r.value)
  const label = (column: string) => `${column} — ${r.value}`
  return (
    <tr className="border-t border-border/60 align-top">
      <td className="px-3 py-2 min-w-64 max-w-sm">
        <span className="font-mono text-foreground break-all">{r.value}</span>
        <EventLinks events={events} />
      </td>
      <td className="px-2 py-1.5">
        {types.length > 1 ? (
          <select value={r.mispType} aria-label={label(t('mispEvent.colType'))} className={cellSelect}
            onChange={e => onChange({ mispType: e.target.value })}>
            {types.map(x => <option key={x} value={x}>{x}</option>)}
          </select>
        ) : <span className="inline-block py-1.5 font-mono">{r.mispType}</span>}
      </td>
      <td className="px-2 py-1.5">
        <select value={r.category} aria-label={label(t('mispEvent.colCategory'))} className={cellSelect}
          onChange={e => onChange({ category: e.target.value })}>
          {CATEGORIES[r.mispType].map(c => <option key={c} value={c}>{c}</option>)}
        </select>
      </td>
      <td className="px-2 py-2.5 text-center">
        {canFlagIds(r.mispType)
          ? <input type="checkbox" checked={flagged(r, target)} disabled={target.ids_required} onChange={e => onChange({ toIds: e.target.checked })}
              aria-label={label(t('mispEvent.colIds'))} title={t(target.ids_required ? 'mispEvent.idsRequired' : 'mispEvent.colIdsTitle')} className="h-4 w-4" />
          : <span className="text-muted-foreground">—</span>}
      </td>
      <td className="px-2 py-1.5 w-full">
        <Input value={r.comment} onChange={e => onChange({ comment: e.target.value })} maxLength={2000}
          aria-label={label(t('mispEvent.colComment'))} className="h-8 min-w-48 px-2 text-xs" />
      </td>
      <td className="px-1 py-1.5">
        <Button type="button" variant="ghost" size="sm" onClick={onRemove} className="h-8 w-8 p-0"
          aria-label={t('mispEvent.remove', { indicator: r.value })} title={t('mispEvent.remove', { indicator: r.value })}>
          <Trash2 className="h-3.5 w-3.5" />
        </Button>
      </td>
    </tr>
  )
}

/** Asks the backend about the artifacts of the event ({value: events}), each value once.
 *  `delay` waits for the rows to stop changing, for the questions that reach MISP. */
function useCheck<T>(path: string, target: Target, rows: EventArtifact[], delay = 0) {
  const i18n = useI18n()
  const [state, setState] = useState<{ target: string; asked: Set<string>; found: Record<string, T[]>; error: string | null }>(
    { target: target.id, asked: new Set(), found: {}, error: null })
  const current = state.target === target.id
  const pending = useMemo(
    () => rows.slice(0, MAX_ATTRIBUTES).map(r => r.value).filter(v => !current || !state.asked.has(v)),
    [rows, current, state.asked])

  useEffect(() => {
    if (pending.length === 0) return
    let live = true
    const done = (found: Record<string, T[]>, error: string | null) => {
      if (!live) return
      setState(prev => {
        const same = prev.target === target.id
        return {
          target: target.id, asked: new Set([...(same ? prev.asked : []), ...pending]),
          found: { ...(same ? prev.found : {}), ...found }, error,
        }
      })
    }
    const timer = setTimeout(() => {
      apiJson<Record<string, T[]>>(path, 'POST', { instance: target.id, values: pending })
        .then(found => done(found, null))
        .catch(err => done({}, err instanceof ApiError && err.code === 'MispRejected' ? err.message : authErrorText(i18n, err)))
    }, delay)
    return () => { live = false; clearTimeout(timer) }
  }, [path, delay, pending, target.id, i18n])

  return { found: current ? state.found : {}, error: current ? state.error : null, checking: pending.length > 0 }
}

const MAX_LISTED = 5

/** Warns about the artifacts of this event that were already uploaded from IntelChecker, by past event. */
function UploadedWarning({ target, rows, found }: { target: Target; rows: EventArtifact[]; found: Uploaded }) {
  const { t, tn, locale } = useI18n()
  const repeated = rows.filter(r => found[r.value]?.length)
  if (repeated.length === 0) return null
  const events = new Map<number, { event: PastEvent; values: string[] }>()
  for (const r of repeated) for (const event of found[r.value]) {
    const entry = events.get(event.id) ?? { event, values: [] }
    entry.values.push(r.value)
    events.set(event.id, entry)
  }
  const list = [...events.values()].sort((a, b) => b.event.id - a.event.id)
  return (
    <div role="alert" className="flex gap-2.5 rounded-lg border border-amber-500/50 bg-amber-500/10 px-3 py-2.5 text-sm text-foreground">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
      <div className="flex min-w-0 flex-col gap-1">
        <p className="font-medium">{tn('mispEvent.repeated', repeated.length, { name: target.name })}</p>
        <ul className="flex flex-col gap-1 text-xs">
          {list.slice(0, MAX_LISTED).map(({ event, values }) => (
            <li key={event.id} className="break-words">
              <a href={event.url} target="_blank" rel="noreferrer" className="font-medium text-primary hover:underline">
                {event.info} (#{event.event_id})
              </a>
              <span className="text-muted-foreground">
                {' · '}{new Date(event.timestamp.replace(' ', 'T') + 'Z').toLocaleDateString(locale)}{event.username && ` · ${event.username}`}{': '}
              </span>
              <span className="font-mono break-all">{values.slice(0, MAX_LISTED).join(', ')}</span>
              {values.length > MAX_LISTED && <span className="text-muted-foreground"> {t('mispEvent.repeatedMore', { n: values.length - MAX_LISTED })}</span>}
            </li>
          ))}
          {list.length > MAX_LISTED && <li className="text-muted-foreground">{tn('mispEvent.repeatedEvents', list.length - MAX_LISTED)}</li>}
        </ul>
        <p className="text-xs text-muted-foreground">{t('mispEvent.repeatedHint')}</p>
      </div>
    </div>
  )
}

function Result({ created, target, onAnother }: { created: Created; target: Target; onAnother: () => void }) {
  const i18n = useI18n()
  const { t, tn } = i18n
  const [published, setPublished] = useState(created.published)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const publish = async () => {
    if (!window.confirm(t('mispEvent.publishConfirm', { id: created.event_id, name: created.instance_name }))) return
    setBusy(true)
    setError(null)
    try {
      await apiJson(`/misp/events/${created.id}/publish`, 'POST')
      setPublished(true)
    } catch (err) {
      setError(err instanceof ApiError && err.code === 'MispRejected'
        ? t('mispEvent.rejectedBy', { detail: err.message }) : authErrorText(i18n, err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section role="status" className="flex flex-col gap-3 rounded-lg border border-green-500/40 bg-green-500/5 p-4 text-sm">
      <span className="flex items-center gap-2 font-medium text-foreground">
        <CheckCircle2 className="h-5 w-5 text-green-500" />
        {t('mispEvent.created', { id: created.event_id, name: created.instance_name })}
      </span>
      <span className="text-muted-foreground">
        {tn('mispEvent.createdCount', created.attributes)} {t(published ? 'mispEvent.published' : 'mispEvent.unpublished')}.
        {created.tokens_earned > 0 && <> {tn('quota.earned', created.tokens_earned)}</>}
      </span>
      {created.rejected.length > 0 && (
        <div className="text-amber-600 dark:text-amber-400">
          {t('mispEvent.rejected')}
          <ul className="list-disc pl-5">
            {created.rejected.map(r => <li key={`${r.type}|${r.value}`}><span className="font-mono break-all">{r.value}</span>{r.reason && <> — {r.reason}</>}</li>)}
          </ul>
        </div>
      )}
      {created.missing_tags.length > 0 && (
        <p className="text-amber-600 dark:text-amber-400">{t('mispEvent.missingTags', { tags: created.missing_tags.join(', ') })}</p>
      )}
      {error && <p role="alert" className="text-red-400">{error}</p>}
      <div className="flex flex-wrap gap-2">
        <Button size="sm" asChild>
          <a href={created.event_url} target="_blank" rel="noreferrer"><ExternalLink className="h-3.5 w-3.5" />{t('mispEvent.view')}</a>
        </Button>
        {target.allow_publish && !published && (
          <Button size="sm" variant="outline" disabled={busy} onClick={publish}>
            {t(busy ? 'mispEvent.publishing' : 'mispEvent.publish')}
          </Button>
        )}
        <Button size="sm" variant="ghost" onClick={onAnother}>{t('mispEvent.another')}</Button>
      </div>
    </section>
  )
}
