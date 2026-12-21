import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Loader2, ScanSearch } from 'lucide-react'
import Layout from '@/components/Layout'
import CheckSettings from '@/components/check/CheckSettings'
import { GroupedResults, OutcomeBadges, Summary, type ToolEntry } from '@/components/check/CheckResults'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useAuth } from '@/auth/context'
import { useFetchJson } from '@/hooks/useFetchJson'
import { useI18n } from '@/i18n/useI18n'
import { rich } from '@/i18n/rich'
import { authErrorText } from '@/i18n/errors'
import type { MessageKey } from '@/i18n/types'
import { ApiError, apiJson } from '@/lib/api'
import {
  CHECK_TYPES, detectCheckType, type CheckGroup, type CheckRun, type CheckToolResult, type CheckType,
} from '@/lib/check'

// The Check tab: looks for an artifact in the security tools (CrowdStrike, Defender, Akamai,
// Imperva…) of the groups the user can use. POST /check/runs opens the check, then each tool
// is asked on its own and in parallel, so its card shows up as soon as it answers. ?run=<id>
// shows a check already made; admins set up the groups in ?section=settings.

const selectClass = 'h-10 rounded-md border border-input bg-background px-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring'

function utc(ts: string): Date {
  return new Date(ts.replace(' ', 'T') + 'Z')
}

export default function CheckPage() {
  const { t } = useI18n()
  const { can } = useAuth()
  const [params, setParams] = useSearchParams()
  const settings = can('admin') && params.get('section') === 'settings'
  const tabClass = (on: boolean) => `px-3 py-1.5 rounded-md text-sm ${on ? 'bg-primary text-primary-foreground' : 'text-muted-foreground hover:text-foreground hover:bg-muted/50'}`
  return (
    <Layout tab="check">
      <main className="flex-1 px-6 py-6 w-full max-w-6xl mx-auto flex flex-col gap-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-xl font-semibold text-foreground">{t('check.title')}</h2>
            <p className="text-sm text-muted-foreground max-w-3xl">{rich(t('check.subtitle'))}</p>
          </div>
          {can('admin') && (
            <div role="tablist" className="inline-flex gap-1 rounded-lg border border-border p-1">
              <button role="tab" aria-selected={!settings} className={tabClass(!settings)} onClick={() => setParams({})}>{t('check.section.run')}</button>
              <button role="tab" aria-selected={settings} className={tabClass(settings)} onClick={() => setParams({ section: 'settings' })}>{t('check.section.settings')}</button>
            </div>
          )}
        </div>
        {settings ? <CheckSettings /> : <Runner />}
      </main>
    </Layout>
  )
}

interface Live {
  run: Omit<CheckRun, 'results'>
  entries: ToolEntry[]
}

function Runner() {
  const { t, locale } = useI18n()
  const { can } = useAuth()
  const [params, setParams] = useSearchParams()
  const runParam = params.get('run')
  const groups = useFetchJson<CheckGroup[]>('/check/groups')
  const [value, setValue] = useState('')
  const [type, setType] = useState<'auto' | CheckType>('auto')
  const [chosen, setChosen] = useState<Set<string> | null>(null)   // null = every group
  const [live, setLive] = useState<Live | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [starting, setStarting] = useState(false)

  const showLive = live && String(live.run.id) === runParam
  const stored = useFetchJson<CheckRun>(runParam && !showLive ? `/check/runs/${encodeURIComponent(runParam)}` : null)
  const running = !!live?.entries.some(e => !e.answer)
  // Fetched again once every tool of the live check has answered, so that it is listed.
  const recent = useFetchJson<CheckRun[]>(`/check/runs${live && !running ? `?after=${live.run.id}` : ''}`)
  const usable = useMemo(() => (groups.data ?? []).filter(g => g.tools.some(x => x.enabled)), [groups.data])
  const selected = usable.filter(g => !chosen || chosen.has(g.id))

  const detected = type === 'auto' ? detectCheckType(value) : (value.trim() ? { indicator: value.trim(), type } : null)

  const start = async () => {
    setError(null)
    if (!detected) { setError(t('check.notDetected')); return }
    const tools = selected.flatMap(g => g.tools.filter(x => x.enabled).map(x => ({ g, x })))
    if (!tools.some(({ x }) => x.supports.includes(detected.type))) {
      setError(t('check.noTools', { type: t(`type.${detected.type}` as MessageKey) }))
      return
    }
    setStarting(true)
    let run: CheckRun
    try {
      run = await apiJson<CheckRun>('/check/runs', 'POST', { indicator: detected.indicator, type: detected.type })
    } catch (e) {
      setError(e instanceof ApiError ? authErrorText({ t }, e) : t('check.backendDown'))
      setStarting(false)
      return
    }
    setStarting(false)
    const entries: ToolEntry[] = tools.map(({ g, x }) => ({
      group_id: g.id, group_name: g.name, tool_id: x.id, tool_name: x.name, tool_type: x.type, label: x.label,
      answer: x.supports.includes(detected.type) ? null : {
        group_id: g.id, group_name: g.name, tool_id: x.id, tool_name: x.name, tool_type: x.type, outcome: 'na',
        result: { error: { code: 'NotApplicable', message: `${x.label} can’t check this kind of artifact.` } },
      },
    }))
    setLive({ run, entries })
    setParams({ run: String(run.id) })
    for (const entry of entries.filter(e => !e.answer)) {
      apiJson<CheckToolResult>(`/check/runs/${run.id}/tools/${encodeURIComponent(entry.tool_id)}`, 'POST')
        .catch((e: unknown): CheckToolResult => ({
          group_id: entry.group_id, group_name: entry.group_name, tool_id: entry.tool_id, tool_name: entry.tool_name,
          tool_type: entry.tool_type, outcome: 'error',
          result: { error: e instanceof ApiError ? { code: e.code ?? 'InternalError', message: e.message }
            : { code: 'CheckUnreachable', message: t('check.backendDown') } },
        }))
        .then(answer => setLive(l => l && l.run.id === run.id
          ? { ...l, entries: l.entries.map(x => (x.tool_id === entry.tool_id ? { ...x, answer } : x)) }
          : l))
    }
  }

  const toggle = (id: string) => {
    const next = new Set(chosen ?? usable.map(g => g.id))
    if (next.has(id)) next.delete(id); else next.add(id)
    setChosen(next.size === usable.length ? null : next)
  }

  const view: { run: Omit<CheckRun, 'results'>; entries: ToolEntry[] } | null = showLive ? live
    : stored.data ? { run: stored.data, entries: stored.data.results.map(r => ({ ...r, answer: r })) } : null

  if (groups.failed) return <p role="alert" className="text-sm text-red-400">{t('check.loadError')}</p>
  if (!groups.data) return <p className="text-sm text-muted-foreground">{t('common.loading')}</p>

  return (
    <div className="flex flex-col gap-6">
      {usable.length === 0 ? (
        <p className="text-sm text-muted-foreground">{rich(t(can('admin') ? 'check.noGroupsAdmin' : 'check.noGroups'))}</p>
      ) : (
        <form className="flex flex-col gap-3 rounded-lg border border-border p-4" onSubmit={e => { e.preventDefault(); void start() }}>
          <div className="flex flex-wrap gap-2">
            <label className="sr-only" htmlFor="check-value">{t('check.artifact')}</label>
            <Input id="check-value" value={value} onChange={e => setValue(e.target.value)} placeholder={t('check.placeholder')}
              className="flex-1 min-w-64 font-mono" autoFocus />
            <label className="sr-only" htmlFor="check-type">{t('check.type')}</label>
            <select id="check-type" value={type} onChange={e => setType(e.target.value as 'auto' | CheckType)} className={selectClass}>
              <option value="auto">{t('check.type.auto')}{type === 'auto' && detected ? ` (${t(`type.${detected.type}` as MessageKey)})` : ''}</option>
              {CHECK_TYPES.map(x => <option key={x} value={x}>{t(`type.${x}` as MessageKey)}</option>)}
            </select>
            <Button type="submit" disabled={!value.trim() || starting || running || selected.length === 0}>
              {starting || running ? <Loader2 className="h-4 w-4 animate-spin" /> : <ScanSearch className="h-4 w-4" />}
              <span className="ml-2">{t(starting || running ? 'check.running' : 'check.run')}</span>
            </Button>
          </div>
          {usable.length > 1 && (
            <fieldset className="flex flex-wrap items-center gap-2 text-sm">
              <legend className="sr-only">{t('check.groups')}</legend>
              <span aria-hidden="true" className="text-xs text-muted-foreground mr-1">{t('check.groups')}:</span>
              <button type="button" onClick={() => setChosen(null)}
                className={`rounded-full border px-3 py-1 ${!chosen ? 'border-primary bg-primary/15 text-foreground' : 'border-border text-muted-foreground'}`}>
                {t('check.allGroups')}
              </button>
              {usable.map(g => {
                const on = !chosen || chosen.has(g.id)
                return (
                  <label key={g.id} className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 cursor-pointer ${on ? 'border-primary bg-primary/10 text-foreground' : 'border-border text-muted-foreground'}`}>
                    <input type="checkbox" checked={on} onChange={() => toggle(g.id)} className="accent-current" />
                    {g.name}
                    <span className="text-xs text-muted-foreground">· {t(`check.kind.${g.kind}` as MessageKey)}</span>
                  </label>
                )
              })}
            </fieldset>
          )}
          {error && <p role="alert" className="text-sm text-red-500">{error}</p>}
        </form>
      )}

      {runParam && !view && (stored.failed
        ? <p role="alert" className="text-sm text-red-400">{t('check.runNotFound')}</p>
        : <p className="text-sm text-muted-foreground">{t('common.loading')}</p>)}
      {view && (
        <section className="flex flex-col gap-4">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-lg font-semibold text-foreground break-all">
              <span className="font-mono">{view.run.indicator}</span>
              <span className="ml-2 text-sm font-normal text-muted-foreground">{t(`type.${view.run.type}` as MessageKey)}</span>
            </h3>
            <span className="text-xs text-muted-foreground">
              {t('check.checked', { user: view.run.username ?? '—', time: utc(view.run.timestamp).toLocaleString(locale) })}
            </span>
          </div>
          <Summary entries={view.entries} />
          <GroupedResults entries={view.entries} groups={groups.data} />
        </section>
      )}

      <section className="flex flex-col gap-2">
        <h3 className="text-xs uppercase tracking-wide text-muted-foreground font-medium">{t('check.recent')}</h3>
        {recent.data && recent.data.length === 0 && <p className="text-sm text-muted-foreground">{t('check.recentEmpty')}</p>}
        {!!recent.data?.length && (
          <ul className="rounded-lg border border-border divide-y divide-border/60 text-sm">
            {recent.data.slice(0, 20).map(r => <RecentRow key={r.id} run={r} active={String(r.id) === runParam} onOpen={() => setParams({ run: String(r.id) })} />)}
          </ul>
        )}
      </section>
    </div>
  )
}

function RecentRow({ run, active, onOpen }: { run: CheckRun; active: boolean; onOpen: () => void }) {
  const { t, locale } = useI18n()
  const found = run.results.filter(r => !['none', 'na'].includes(r.outcome))
  return (
    <li>
      <button type="button" onClick={onOpen} aria-current={active ? 'true' : undefined}
        className={`w-full text-left flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2 hover:bg-muted/40 ${active ? 'bg-muted/40' : ''}`}>
        <span className="text-xs text-muted-foreground tabular-nums">{utc(run.timestamp).toLocaleString(locale)}</span>
        <span className="font-mono text-foreground break-all">{run.indicator}</span>
        <span className="text-xs text-muted-foreground">{t(`type.${run.type}` as MessageKey)}</span>
        <span className="ml-auto inline-flex flex-wrap items-center gap-2">
          {found.length === 0
            ? <OutcomeBadges outcome="none" />
            : found.slice(0, 4).map(r => (
              <span key={r.tool_id} className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                {r.tool_name}: <OutcomeBadges outcome={r.outcome} />
              </span>
            ))}
          {run.username && <span className="text-xs text-muted-foreground">· {run.username}</span>}
        </span>
      </button>
    </li>
  )
}
