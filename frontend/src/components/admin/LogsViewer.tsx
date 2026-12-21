import { Fragment, useEffect, useMemo, useState } from 'react'
import { ChevronRight, Download, RefreshCw, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { apiJson } from '@/lib/api'
import { download } from '@/lib/export'
import { useI18n } from '@/i18n/useI18n'

// Admin → Logs: the four backend logs (backend/app/core/logs.py), read through
// GET /logs and GET /logs/{name} (app/core/logreader.py), newest entry first.
// Filtering happens on the backend, so it covers the whole file, not just the rows shown.

type LogName = 'app' | 'auth' | 'config' | 'access'
const LOGS: LogName[] = ['app', 'auth', 'config', 'access']
const LEVELS = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'] as const
const STATUSES = ['2xx', '3xx', '4xx', '5xx', 'error'] as const
const LIMITS = [200, 500, 1000, 5000]
const AUTO_REFRESH_MS = 10_000

/** Event filters (exact name, or a prefix ending in "."), as written by logs.audit / logs.config_change. */
const EVENTS: Partial<Record<LogName, string[]>> = {
  auth: ['login.', 'login.success', 'login.failure', 'login.throttled', 'logout', 'password.', 'token.',
    'token.rejected', 'access.denied', 'user.', 'secret.reveal', 'misp.event.', 'check.'],
  config: ['connector.key.', 'connector.instance.', 'weights.', 'quota.', 'settings.', 'check.'],
}

interface LogFile { file: string; date: string | null; size: number; modified: string }
interface LogInfo { name: LogName; files: LogFile[] }

interface LogEntry {
  raw: string
  ts?: string
  level?: string
  // app
  logger?: string
  message?: string
  // auth / config
  ip?: string
  event?: string
  fields?: Record<string, string>
  // access
  host?: string
  user?: string
  method?: string
  path?: string
  protocol?: string
  status?: number
  bytes?: number | null
  referer?: string
  agent?: string
  duration_us?: number | null
}

interface LogPage { name: LogName; file: string; entries: LogEntry[]; truncated: boolean }

const selectClass =
  'h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50'

const LEVEL_CLASS: Record<string, string> = {
  DEBUG: 'text-muted-foreground border-border',
  INFO: 'text-sky-600 dark:text-sky-400 border-sky-500/40',
  WARNING: 'text-amber-600 dark:text-amber-400 border-amber-500/40',
  ERROR: 'text-red-600 dark:text-red-400 border-red-500/40',
  CRITICAL: 'text-red-600 dark:text-red-400 border-red-500/60 font-semibold',
}

function statusClass(status?: number) {
  if (status == null) return 'text-muted-foreground'
  if (status >= 500) return 'text-red-600 dark:text-red-400'
  if (status >= 400) return 'text-amber-600 dark:text-amber-400'
  if (status >= 300) return 'text-sky-600 dark:text-sky-400'
  return 'text-green-600 dark:text-green-400'
}

function fmtBytes(n?: number | null) {
  if (n == null) return '—'
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 / 1024).toFixed(1)} MB`
}

function fmtDuration(us?: number | null) {
  if (us == null) return '—'
  if (us < 1000) return `${us} µs`
  if (us < 1_000_000) return `${(us / 1000).toFixed(us < 10_000 ? 1 : 0)} ms`
  return `${(us / 1_000_000).toFixed(2)} s`
}

function LevelBadge({ level }: { level?: string }) {
  if (!level) return null
  return (
    <span className={`inline-flex px-1.5 py-0.5 rounded border text-[0.65rem] font-medium uppercase tracking-wide ${LEVEL_CLASS[level] ?? 'border-border'}`}>
      {level}
    </span>
  )
}

/** auth / config fields as `key=value` chips; who acted / who was acted on first. */
function Fields({ fields }: { fields?: Record<string, string> }) {
  if (!fields) return null
  const keys = Object.keys(fields).sort((a, b) => rank(a) - rank(b))
  return (
    <span className="flex flex-wrap gap-1">
      {keys.map(k => (
        <span key={k} className="inline-flex max-w-full rounded bg-muted/50 px-1.5 py-0.5 font-mono text-xs">
          <span className="text-muted-foreground">{k}=</span>
          <span className={`truncate ${k === 'by' || k === 'user' ? 'text-foreground font-medium' : 'text-foreground'}`} title={fields[k]}>
            {fields[k]}
          </span>
        </span>
      ))}
    </span>
  )
}
const rank = (k: string) => (k === 'by' ? 0 : k === 'user' ? 1 : 2)

export default function LogsViewer() {
  const { t, tn } = useI18n()
  const [log, setLog] = useState<LogName>('auth')
  const [infos, setInfos] = useState<LogInfo[] | null>(null)
  const [file, setFile] = useState('')
  const [search, setSearch] = useState('')
  const [q, setQ] = useState('')
  const [level, setLevel] = useState('')
  const [status, setStatus] = useState('')
  const [event, setEvent] = useState('')
  const [limit, setLimit] = useState(500)
  const [auto, setAuto] = useState(false)
  const [tick, setTick] = useState(0)
  const [page, setPage] = useState<LogPage | null>(null)
  // Key of the last request answered: loading = the current one isn't yet.
  const [answered, setAnswered] = useState<{ key: string; error: string | null } | null>(null)
  // Expanded rows, for the URL they were opened under (a new query starts folded).
  const [open, setOpen] = useState<{ url: string; rows: Set<number> }>({ url: '', rows: new Set() })

  // Debounce the search box: one request once typing pauses.
  useEffect(() => {
    const id = setTimeout(() => setQ(search.trim()), 300)
    return () => clearTimeout(id)
  }, [search])

  // File list (current + rotated days), refreshed with the entries.
  useEffect(() => {
    apiJson<LogInfo[]>('/logs').then(setInfos).catch(() => setInfos([]))
  }, [tick])

  const url = useMemo(() => {
    const params = new URLSearchParams({ limit: String(limit) })
    if (file) params.set('file', file)
    if (q) params.set('q', q)
    if (level && log !== 'access') params.set('level', level)
    if (status && log === 'access') params.set('status', status)
    if (event && EVENTS[log]) params.set('event', event)
    return `/logs/${log}?${params}`
  }, [log, file, q, level, status, event, limit])

  // Entries. The previous page stays on screen while the next one loads (no flicker
  // on refresh); a response for an older request is dropped.
  const requestKey = `${url}#${tick}`
  useEffect(() => {
    let current = true
    apiJson<LogPage>(url)
      .then(p => { if (current) { setPage(p); setAnswered({ key: requestKey, error: null }) } })
      .catch(e => { if (current) setAnswered({ key: requestKey, error: e instanceof Error ? e.message : '' }) })
    return () => { current = false }
  }, [url, requestKey])
  const loading = answered?.key !== requestKey
  const error = loading ? null : answered?.error ?? null
  const expandedRows = open.url === url ? open.rows : new Set<number>()

  useEffect(() => {
    if (!auto) return
    const id = setInterval(() => setTick(n => n + 1), AUTO_REFRESH_MS)
    return () => clearInterval(id)
  }, [auto])

  const switchLog = (name: LogName) => {
    if (name === log) return
    setLog(name)
    setFile('')
    setEvent('')
    setPage(null)
  }
  const clearFilters = () => { setSearch(''); setQ(''); setLevel(''); setStatus(''); setEvent('') }
  // Only the filters that apply to this log (the others keep their value for when you come back).
  const filtered = !!(q || (level && log !== 'access') || (status && log === 'access') || (event && EVENTS[log]))

  const files = infos?.find(i => i.name === log)?.files ?? []
  const entries = page?.name === log ? page.entries : []

  const toggle = (i: number) => {
    const next = new Set(expandedRows)
    if (next.has(i)) next.delete(i)
    else next.add(i)
    setOpen({ url, rows: next })
  }

  const exportShown = () => {
    // Oldest first, like the file itself.
    const body = entries.map(e => e.raw).reverse().join('\n') + '\n'
    const day = files.find(f => f.file === (page?.file ?? ''))?.date ?? new Date().toISOString().slice(0, 10)
    download(`${log}-${day}${filtered ? '-filtered' : ''}.log`, 'text/plain;charset=utf-8', body)
  }

  const columns = log === 'app'
    ? [t('logs.col.time'), t('logs.col.level'), t('logs.col.logger'), t('logs.col.message')]
    : log === 'access'
    ? [t('logs.col.time'), t('logs.col.client'), t('logs.col.user'), t('logs.col.request'), t('logs.col.status'), t('logs.col.size'), t('logs.col.duration')]
    : [t('logs.col.time'), t('logs.col.level'), t('logs.col.ip'), t('logs.col.event'), t('logs.col.details')]

  return (
    <div className="flex flex-col gap-4">
      <div role="tablist" aria-label={t('logs.logsLabel')}
        className="flex flex-wrap gap-1 rounded-lg border border-border bg-muted/30 p-1 w-fit">
        {LOGS.map(name => (
          <button key={name} type="button" role="tab" aria-selected={log === name} onClick={() => switchLog(name)}
            className={`rounded-md px-3 py-1.5 text-sm transition-colors ${
              log === name ? 'bg-background text-foreground shadow-sm' : 'text-muted-foreground hover:text-foreground'}`}>
            {t(`logs.log.${name}`)} <span className="font-mono text-xs opacity-70">{name}.log</span>
          </button>
        ))}
      </div>
      <p className="text-sm text-muted-foreground -mt-1">{t(`logs.help.${log}`)}</p>

      {/* Filters */}
      <div className="flex flex-wrap items-end gap-3">
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          {t('logs.file')}
          <select value={file} onChange={e => setFile(e.target.value)} className={selectClass} disabled={files.length === 0}>
            {files.length === 0 && <option value="">{t('logs.noFiles')}</option>}
            {files.map(f => (
              <option key={f.file} value={f.date ? f.file : ''}>
                {f.date ? f.date : t('logs.today', { file: f.file })} · {fmtBytes(f.size)}
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted-foreground flex-1 min-w-56">
          {t('logs.search')}
          <Input value={search} onChange={e => setSearch(e.target.value)} placeholder={t('logs.searchPlaceholder')} className="h-9" />
        </label>
        {log !== 'access' && (
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            {t('logs.level')}
            <select value={level} onChange={e => setLevel(e.target.value)} className={selectClass}>
              <option value="">{t('logs.level.any')}</option>
              {LEVELS.map(l => <option key={l} value={l}>{t('logs.level.min', { level: l })}</option>)}
            </select>
          </label>
        )}
        {log === 'access' && (
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            {t('logs.status')}
            <select value={status} onChange={e => setStatus(e.target.value)} className={selectClass}>
              <option value="">{t('logs.status.any')}</option>
              {STATUSES.map(s => <option key={s} value={s}>{s === 'error' ? t('logs.status.error') : s}</option>)}
            </select>
          </label>
        )}
        {EVENTS[log] && (
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            {t('logs.event')}
            <select value={event} onChange={e => setEvent(e.target.value)} className={selectClass}>
              <option value="">{t('logs.event.any')}</option>
              {EVENTS[log]!.map(ev => <option key={ev} value={ev}>{ev.endsWith('.') ? `${ev}*` : ev}</option>)}
            </select>
          </label>
        )}
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          {t('logs.limit')}
          <select value={limit} onChange={e => setLimit(Number(e.target.value))} className={selectClass}>
            {LIMITS.map(n => <option key={n} value={n}>{t('logs.limitN', { n })}</option>)}
          </select>
        </label>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" size="sm" onClick={() => setTick(n => n + 1)} disabled={loading} className="gap-1.5">
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} /> {t('logs.refresh')}
        </Button>
        <label className="inline-flex items-center gap-1.5 text-sm text-muted-foreground cursor-pointer">
          <input type="checkbox" checked={auto} onChange={e => setAuto(e.target.checked)} className="accent-primary" />
          {t('logs.autoRefresh')}
        </label>
        {filtered && (
          <Button variant="ghost" size="sm" onClick={clearFilters} className="gap-1.5">
            <X className="h-4 w-4" /> {t('logs.clear')}
          </Button>
        )}
        <span className="ml-auto text-xs text-muted-foreground tabular-nums">{tn('logs.count', entries.length)}</span>
        <Button variant="outline" size="sm" onClick={exportShown} disabled={entries.length === 0}
          title={t('logs.exportTitle')} className="gap-1.5">
          <Download className="h-4 w-4" /> {t('logs.export')}
        </Button>
      </div>

      {error != null && <p className="text-sm text-red-400">{t('logs.loadError')} {error}</p>}
      {page?.truncated && page.name === log && <p className="text-xs text-amber-600 dark:text-amber-400">{t('logs.truncated')}</p>}

      {!error && page?.name === log && entries.length === 0 && (
        <p className="text-sm text-muted-foreground">{t('logs.empty')}</p>
      )}

      {entries.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-border">
          <table className="w-full text-sm">
            <thead className="bg-muted/40 text-xs text-muted-foreground uppercase tracking-wide">
              <tr>
                <th className="w-6" />
                {columns.map(c => <th key={c} className="px-2 py-2 text-left font-medium whitespace-nowrap">{c}</th>)}
              </tr>
            </thead>
            <tbody>
              {entries.map((e, i) => {
                const expanded = expandedRows.has(i)
                return (
                  <Fragment key={i}>
                    <tr onClick={() => toggle(i)} title={t('logs.expand')}
                      className="border-t border-border/60 align-top hover:bg-muted/30 cursor-pointer">
                      <td className="pl-2 py-1.5 text-muted-foreground">
                        <ChevronRight className={`h-3.5 w-3.5 transition-transform ${expanded ? 'rotate-90' : ''}`} />
                      </td>
                      <td className="px-2 py-1.5 font-mono text-xs text-muted-foreground whitespace-nowrap tabular-nums">{e.ts ?? '—'}</td>
                      {log === 'app' && (<>
                        <td className="px-2 py-1.5"><LevelBadge level={e.level} /></td>
                        <td className="px-2 py-1.5 font-mono text-xs text-muted-foreground whitespace-nowrap">{e.logger}</td>
                        <td className="px-2 py-1.5 font-mono text-xs text-foreground max-w-0 w-full">
                          <span className="block truncate">{(e.message ?? e.raw).split('\n')[0]}</span>
                        </td>
                      </>)}
                      {(log === 'auth' || log === 'config') && (<>
                        <td className="px-2 py-1.5"><LevelBadge level={e.level} /></td>
                        <td className="px-2 py-1.5 font-mono text-xs text-muted-foreground whitespace-nowrap">{e.ip}</td>
                        <td className="px-2 py-1.5 font-mono text-xs text-foreground whitespace-nowrap">{e.event ?? e.message}</td>
                        <td className="px-2 py-1.5 w-full"><Fields fields={e.fields} /></td>
                      </>)}
                      {log === 'access' && (<>
                        <td className="px-2 py-1.5 font-mono text-xs text-muted-foreground whitespace-nowrap">{e.host ?? '—'}</td>
                        <td className="px-2 py-1.5 font-mono text-xs text-foreground whitespace-nowrap">{e.user ?? '—'}</td>
                        <td className="px-2 py-1.5 font-mono text-xs text-foreground max-w-0 w-full">
                          <span className="block truncate" title={e.path}>
                            {e.method ? <><span className="text-muted-foreground">{e.method}</span> {e.path}</> : e.raw}
                          </span>
                        </td>
                        <td className={`px-2 py-1.5 font-mono text-xs font-medium tabular-nums ${statusClass(e.status)}`}>{e.status ?? '—'}</td>
                        <td className="px-2 py-1.5 font-mono text-xs text-muted-foreground whitespace-nowrap text-right tabular-nums">{fmtBytes(e.bytes)}</td>
                        <td className="px-2 py-1.5 font-mono text-xs text-muted-foreground whitespace-nowrap text-right tabular-nums">{fmtDuration(e.duration_us)}</td>
                      </>)}
                    </tr>
                    {expanded && (
                      <tr className="bg-muted/20">
                        <td />
                        <td colSpan={columns.length} className="px-2 pb-3 pt-1">
                          {log === 'access' && (
                            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs mb-2">
                              <dt className="text-muted-foreground">{t('logs.agent')}</dt><dd className="font-mono break-all">{e.agent}</dd>
                              <dt className="text-muted-foreground">{t('logs.referer')}</dt><dd className="font-mono break-all">{e.referer}</dd>
                            </dl>
                          )}
                          <p className="text-xs text-muted-foreground mb-1">{t('logs.raw')}</p>
                          <pre className="font-mono text-xs text-foreground whitespace-pre-wrap break-all rounded border border-border bg-background p-2 max-h-96 overflow-auto">{e.raw}</pre>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
