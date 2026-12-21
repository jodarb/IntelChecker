import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { CircleHelp, ExternalLink, Eye, EyeOff, FlaskConical, Loader2, Plus, ShieldOff, Trash2, KeyRound } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { ApiError, apiJson } from '@/lib/api'
import { useEngines } from '@/hooks/useEngines'
import { useVerdictWeights } from '@/hooks/useVerdictWeights'
import type { IndicatorType } from '@/registry'
import { useI18n } from '@/i18n/useI18n'
import { messages } from '@/i18n/messages'
import type { MessageKey } from '@/i18n/types'
import { rich } from '@/i18n/rich'
import { authErrorText } from '@/i18n/errors'
import RiskTagsEditor, { cleanRiskTags, type RiskTag } from './RiskTagsEditor'
import { ShareCheckResult, ShareSettingsFields, type ShareCheck, type SharePermissions, type ShareSettings } from './ShareDestination'
import ConnectorTestPanel, { type EngineTestResult, type RowTest } from './ConnectorTest'

interface KeyConnector {
  key: string
  label: string
  engines: string[]
  optional: boolean
  /** Free text, not a key (SEC EDGAR: organisation + contact email) */
  plain_text?: boolean
  signup: string
  configured: boolean
  source: 'ui' | 'env' | null
  env_available: boolean
  hint: string
  /** A setting of the same connector picked from a list (Picus region), saved under `key`. */
  choice?: KeyChoice
}

interface KeyChoice {
  key: string
  options: string[]
  /** Option in force; null when .env holds a value that isn't an option (`custom`). */
  selected: string | null
  custom: string | null
  source: 'ui' | 'env' | null
}

/** MISP and OpenCTI sources, and the MISP destinations of the Share tab (with ShareSettings). */
interface PlatformInstance extends Partial<ShareSettings> {
  id: string
  name: string
  url: string
  verify_ssl: boolean
  client_cert: string
  client_key: string
  has_key: boolean
  hint: string
  connected: boolean
  risk_tags?: RiskTag[]   // MISP only
}

type Kind = 'misp' | 'opencti' | 'share'

interface ConnectorsData {
  keys: KeyConnector[]
  misp: PlatformInstance[]
  misp_from_env: boolean
  opencti: PlatformInstance[]
  opencti_from_env: boolean
  share: PlatformInstance[]
  cert_files: string[]
  keyless: { id: string; label: string }[]
}

type Message = { kind: 'ok' | 'error'; text: string }

/** Per-platform wording, logo and URL hint of a multi-instance section. */
const KIND_UI = {
  misp: {
    label: 'MISP', add: 'connectors.mispAdd',
    logo: '/logos/misp.png', placeholder: 'https://misp.example.org',
    title: 'connectors.misp', subtitle: 'connectors.mispSubtitle', fromEnv: 'connectors.mispFromEnv',
    empty: 'connectors.mispEmpty', keyLabel: 'connectors.mispKey', deleteConfirm: 'connectors.mispDeleteConfirm',
    created: 'connectors.mispCreated', updated: 'connectors.mispUpdated', deleted: 'connectors.mispDeleted',
  },
  opencti: {
    label: 'OpenCTI', add: 'connectors.mispAdd',
    logo: '/logos/opencti.png', placeholder: 'https://opencti.example.org',
    title: 'connectors.opencti', subtitle: 'connectors.openctiSubtitle', fromEnv: 'connectors.openctiFromEnv',
    empty: 'connectors.openctiEmpty', keyLabel: 'connectors.openctiKey', deleteConfirm: 'connectors.openctiDeleteConfirm',
    created: 'connectors.openctiCreated', updated: 'connectors.openctiUpdated', deleted: 'connectors.openctiDeleted',
  },
  share: {
    label: 'Share', add: 'connectors.shareAdd',
    logo: '/logos/misp.png', placeholder: 'https://misp.example.org',
    title: 'connectors.share', subtitle: 'connectors.shareSubtitle', fromEnv: 'connectors.mispFromEnv',
    empty: 'connectors.shareEmpty', keyLabel: 'connectors.mispKey', deleteConfirm: 'connectors.shareDeleteConfirm',
    created: 'connectors.shareCreated', updated: 'connectors.shareUpdated', deleted: 'connectors.shareDeleted',
  },
} as const
const KINDS: Kind[] = ['misp', 'opencti', 'share']
type Filter = 'all' | 'configured' | 'pending' | 'keyless'
/** `optional`: no key, but the source works without one. */
type Status = 'ui' | 'env' | 'none' | 'incomplete' | 'optional'
type Need = 'required' | 'optional' | 'none'

/** Filter tab a row belongs to. */
const GROUP: Record<Status, Exclude<Filter, 'all'>> = {
  ui: 'configured', env: 'configured', none: 'pending', incomplete: 'pending', optional: 'keyless',
}

/** Columns shared by the header and every row of a table (stacked below md). */
/** Action slots: key (Set / Replace, or Complete / Edit for MISP) · Test — fixed so buttons line up across rows. */
const ACTION_GRID = 'grid grid-cols-[8rem_6.5rem] gap-1.5 items-center'
const ROW_GRID = 'grid grid-cols-1 md:grid-cols-[minmax(0,1fr)_9.5rem_7.5rem_15rem] gap-x-3 gap-y-2 md:items-center'

const selectClass =
  'h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50'

function Logo({ src }: { src?: string }) {
  return (
    <span className="h-7 w-7 shrink-0 rounded-md bg-white border border-border/50 flex items-center justify-center overflow-hidden">
      {src ? <img src={src} alt="" className="h-5 w-5 object-contain" /> : <KeyRound className="h-4 w-4 text-slate-500" />}
    </span>
  )
}

function StatusCell({ status }: { status: Status }) {
  const { t } = useI18n()
  const look = {
    ui: { dot: 'bg-green-500', text: 'text-green-600 dark:text-green-400', label: t('connectors.status.ui') },
    env: { dot: 'bg-sky-500', text: 'text-sky-600 dark:text-sky-400', label: t('connectors.status.env') },
    none: { dot: 'border-2 border-amber-500', text: 'text-amber-600 dark:text-amber-400', label: t('connectors.status.none') },
    incomplete: { dot: 'border-2 border-amber-500', text: 'text-amber-600 dark:text-amber-400', label: t('connectors.mispIncomplete') },
    optional: { dot: 'bg-green-500', text: 'text-green-600 dark:text-green-400', label: t('connectors.status.optional') },
  }[status]
  return (
    <span className={`flex items-center gap-2 text-sm ${look.text}`}>
      <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full box-border ${look.dot}`} />
      {look.label}
    </span>
  )
}

function KeyCell({ hint, has, need }: { hint: string; has: boolean; need?: Need }) {
  const { t } = useI18n()
  return (
    <span className="flex flex-col text-xs text-muted-foreground">
      <span className="font-mono">{has ? `•••• ${hint || '••••'}` : '—'}</span>
      {need && <span className={need === 'required' ? 'text-foreground' : ''}>{t(`connectors.need.${need}`)}</span>}
    </span>
  )
}

/** Opens the help of a connector (texts in i18n/messages/connectorHelp.ts). */
function HelpButton({ label, open, onClick }: { label: string; open: boolean; onClick: () => void }) {
  const { t } = useI18n()
  const text = t('connectors.help', { label })
  return (
    <button type="button" onClick={onClick} aria-expanded={open} aria-label={text} title={text}
      className={`h-6 w-6 shrink-0 rounded-full inline-flex items-center justify-center hover:text-foreground hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
        open ? 'text-foreground bg-muted' : 'text-muted-foreground'}`}>
      <CircleHelp className="h-4 w-4" />
    </button>
  )
}

function HelpPanel({ id, label, need, types, signup }: {
  id: string; label: string; need: Need; types?: string; signup?: string
}) {
  const { t } = useI18n()
  const about = `connectorHelp.${id}.about` as MessageKey
  const key = `connectorHelp.${id}.key` as MessageKey
  return (
    <div className="flex flex-col gap-1.5 rounded-lg border border-border bg-background/40 p-3 text-sm text-muted-foreground">
      <span className="font-medium text-foreground">{label}</span>
      {about in messages.en && <p>{rich(t(about))}</p>}
      {types && <p>{t('connectors.help.types', { types })}</p>}
      <p>
        <span className="font-medium text-foreground">{t(`connectors.need.${need}`)}.</span>
        {key in messages.en && <> {rich(t(key))}</>}
      </p>
      {signup && (
        <a href={signup} target="_blank" rel="noreferrer noopener" className="inline-flex w-fit items-center gap-1 text-xs text-primary hover:underline">
          <ExternalLink className="h-3 w-3" /> {t('connectors.getKey')}
        </a>
      )}
    </div>
  )
}

function TestButton({ testing, disabled, title, onClick, className = '' }: {
  testing: boolean; disabled: boolean; title: string; onClick: () => void; className?: string
}) {
  const { t } = useI18n()
  return (
    <Button variant="outline" size="sm" disabled={disabled} onClick={onClick} title={title} className={`h-8 w-full gap-1.5 px-2.5 text-xs ${className}`}>
      {testing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FlaskConical className="h-3.5 w-3.5" />}
      {testing ? t('connectors.testing') : t('connectors.test')}
    </Button>
  )
}

/** The stored key, masked; the eye fetches it from the backend (admin, browser
 *  session only, logged) and toggles it. Nothing is loaded until asked. */
function CurrentSecret({ hint, revealPath, label }: { hint: string; revealPath: string; label: string }) {
  const { t } = useI18n()
  const [value, setValue] = useState<string | null>(null)
  const [visible, setVisible] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(false)

  const toggle = async () => {
    if (visible) { setVisible(false); return }
    if (value === null) {
      setLoading(true)
      setError(false)
      try {
        const r = await apiJson<{ value: string }>(revealPath)
        setValue(r.value)
      } catch {
        setError(true)
        return
      } finally {
        setLoading(false)
      }
    }
    setVisible(true)
  }

  return (
    <div className="flex flex-col gap-1">
      <div className="relative">
        <Input readOnly value={visible && value !== null ? value : `•••• •••• ${hint || '••••'}`} aria-label={label}
          className="h-9 w-full pr-10 font-mono text-muted-foreground read-only:bg-muted/40" />
        <button type="button" onClick={toggle} disabled={loading} aria-pressed={visible}
          aria-label={visible ? t('connectors.hideKey') : t('connectors.showKey')} title={visible ? t('connectors.hideKey') : t('connectors.showKey')}
          className="absolute right-1 top-1/2 -translate-y-1/2 h-7 w-7 rounded-md flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-muted disabled:opacity-50">
          {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : visible ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
        </button>
      </div>
      {error && <span role="alert" className="text-xs text-red-400">{t('connectors.revealError')}</span>}
    </div>
  )
}

function TableHeader({ title, help, action }: { title: string; help?: ReactNode; action?: ReactNode }) {
  const { t } = useI18n()
  return (
    <div className={`${ROW_GRID} px-4 py-2.5 border-b border-border text-xs uppercase tracking-wide text-muted-foreground font-medium`}>
      <span className="flex items-center justify-between gap-3"><span className="flex items-center gap-1">{title}{help}</span><span className="md:hidden">{action}</span></span>
      <span className="hidden md:block">{t('connectors.col.status')}</span>
      <span className="hidden md:block">{t('connectors.col.key')}</span>
      <span className="hidden md:flex justify-end normal-case tracking-normal">{action}</span>
    </div>
  )
}

/** One table row plus whatever it expands into (key form, MISP form, test result). */
function Row({ logo, title, help, subtitle, status, keyCell, setup, testButton, children }: {
  logo?: string
  title: ReactNode
  help?: ReactNode
  subtitle: ReactNode
  status: Status
  keyCell: ReactNode
  /** Set / Replace key (Complete / Edit for MISP) */
  setup?: ReactNode
  testButton?: ReactNode
  children?: ReactNode
}) {
  return (
    <div className="border-b border-border/60 last:border-b-0">
      <div className={`${ROW_GRID} px-4 py-2.5 min-h-[3.25rem]`}>
        <div className="flex items-center gap-3 min-w-0">
          <Logo src={logo} />
          <div className="flex flex-col min-w-0">
            <span className="flex items-center gap-1 min-w-0">
              <span className="text-sm font-medium text-foreground truncate">{title}</span>
              {help}
            </span>
            <span className="text-xs text-muted-foreground truncate">{subtitle}</span>
          </div>
        </div>
        <div className="pl-10 md:pl-0"><StatusCell status={status} /></div>
        <div className="pl-10 md:pl-0">{keyCell}</div>
        <div className={`${ACTION_GRID} pl-10 md:pl-0 md:justify-end`}>
          <div>{setup}</div>
          <div>{testButton}</div>
        </div>
      </div>
      {children && <div className="flex flex-col gap-2 px-4 pb-3 md:pl-14">{children}</div>}
    </div>
  )
}

export default function ConnectorsPanel() {
  const i18n = useI18n()
  const { t, tn } = i18n
  const weights = useVerdictWeights()
  const { engines, reload: reloadEngines } = useEngines()
  const [data, setData] = useState<ConnectorsData | null>(null)
  const [loadFailed, setLoadFailed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [tests, setTests] = useState<Record<string, RowTest>>({})   // last test of each row
  const [message, setMessage] = useState<Message | null>(null)
  const [editingKey, setEditingKey] = useState<string | null>(null)
  const [keyValue, setKeyValue] = useState('')
  const [choiceValue, setChoiceValue] = useState('')
  const [editing, setEditing] = useState<string | null>(null)   // "<kind>:<id>", or "<kind>:new"
  const [filter, setFilter] = useState<Filter>('all')
  const [shareChecks, setShareChecks] = useState<Record<string, ShareCheck>>({})   // by destination
  const [openHelp, setOpenHelp] = useState<string | null>(null)   // connector key, engine id or kind

  const engineOf = (id: string) => engines.find(e => e.id === id)
  const labelOf = (id: string) => engineOf(id)?.label ?? id
  const typesOf = (id: string) =>
    (engineOf(id)?.supports ?? []).map(ty => t(`typeShort.${ty as IndicatorType}`)).join(' · ')

  const helpButton = (id: string, label: string) => (
    <HelpButton label={label} open={openHelp === id} onClick={() => setOpenHelp(h => (h === id ? null : id))} />
  )

  const load = useCallback(() => {
    apiJson<ConnectorsData>('/connectors')
      .then(d => { setData(d); setLoadFailed(false) })
      .catch(() => setLoadFailed(true))
  }, [])

  useEffect(() => { load() }, [load])

  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true)
    setMessage(null)
    try {
      await fn()
      setMessage({ kind: 'ok', text: ok })
      load()
      reloadEngines()
      return true
    } catch (err) {
      setMessage({ kind: 'error', text: authErrorText(i18n, err) })
      return false
    } finally {
      setBusy(false)
    }
  }

  const isTesting = (rowId: string) => tests[rowId] !== undefined && tests[rowId].finishedAt === null

  /** Tests every source a row powers in parallel (the abuse.ch key serves three
   *  different APIs); each result shows up as soon as its source answers. */
  const test = async (rowId: string, engineIds: string[]) => {
    setTests(ts => ({ ...ts, [rowId]: { startedAt: Date.now(), finishedAt: null, engineIds, results: {} } }))
    const setResult = (id: string, result: EngineTestResult) =>
      setTests(ts => ts[rowId] ? { ...ts, [rowId]: { ...ts[rowId], results: { ...ts[rowId].results, [id]: result } } } : ts)
    await Promise.all(engineIds.map(async id => {
      try {
        setResult(id, await apiJson<EngineTestResult>(`/connectors/test/${encodeURIComponent(id)}`, 'POST'))
      } catch (err) {
        setResult(id, {
          engine: id, label: labelOf(id), indicator: null, type: null, ok: false, outcome: 'error',
          duration_ms: null, error: { message: authErrorText(i18n, err) }, response: null, truncated: false,
        })
      }
    }))
    setTests(ts => ts[rowId] ? { ...ts, [rowId]: { ...ts[rowId], finishedAt: Date.now() } } : ts)
  }

  /** A destination is never queried: its test asks MISP what the key is allowed to do. */
  const checkShare = async (id: string) => {
    const put = (check: ShareCheck) => setShareChecks(cs => ({ ...cs, [id]: check }))
    put({ busy: true })
    try {
      put({ busy: false, result: await apiJson<SharePermissions>(`/connectors/share/${id}/check`, 'POST') })
    } catch (err) {
      put({ busy: false, error: err instanceof ApiError && err.code === 'MispRejected' ? err.message : authErrorText(i18n, err) })
    }
  }

  const closeTest = (rowId: string) => setTests(ts => { const rest = { ...ts }; delete rest[rowId]; return rest })

  const testPanel = (rowId: string) =>
    tests[rowId] && <ConnectorTestPanel test={tests[rowId]} labelOf={labelOf} onClose={() => closeTest(rowId)} />

  const toggleKeyEditor = (c: KeyConnector) => {
    setEditingKey(k => (k === c.key ? null : c.key))
    setKeyValue('')
    setChoiceValue(c.choice?.selected ?? '')
  }

  const choiceText = (ch: KeyChoice, option: string, short = false) =>
    t(`connectors.choice.${ch.key}.${short ? 'short.' : ''}${option}` as MessageKey)
  const choiceChanged = (c: KeyConnector) => !!c.choice && choiceValue !== '' && choiceValue !== c.choice.selected

  /** Saves the choice first (a token checked against the wrong region is refused), then the key. */
  const saveKey = async (c: KeyConnector) => {
    const key = keyValue.trim()
    const choice = choiceChanged(c) ? c.choice : undefined
    const ok = await run(
      async () => {
        if (choice) await apiJson(`/connectors/keys/${choice.key}`, 'PUT', { value: choiceValue })
        if (key) await apiJson(`/connectors/keys/${c.key}`, 'PUT', { value: key })
      },
      key ? t('connectors.saved', { label: c.label })
        : t('connectors.choice.saved', { label: c.label, choice: choiceText(choice!, choiceValue, true) }),
    )
    if (ok) { setEditingKey(null); setKeyValue('') }
  }

  const removeKey = (c: KeyConnector) => {
    const confirmText = c.env_available
      ? t('connectors.removeConfirmEnv', { label: c.label })
      : t('connectors.removeConfirm', { label: c.label })
    if (!window.confirm(confirmText)) return
    run(() => apiJson(`/connectors/keys/${c.key}`, 'DELETE'), t('connectors.removed', { label: c.label }))
  }

  const removeInstance = (kind: Kind, m: PlatformInstance) => {
    if (!window.confirm(t(KIND_UI[kind].deleteConfirm, { name: m.name }))) return
    run(() => apiJson(`/connectors/${kind}/${m.id}`, 'DELETE'), t(KIND_UI[kind].deleted, { name: m.name }))
  }

  if (loadFailed) {
    return (
      <div className="flex items-center gap-3">
        <p className="text-sm text-red-400">{t('connectors.loadError')}</p>
        <Button size="sm" variant="ghost" onClick={load}>{t('common.retry')}</Button>
      </div>
    )
  }
  if (!data) return <p className="text-sm text-muted-foreground">{t('common.loading')}</p>

  const keyStatus = (c: KeyConnector): Status => c.source ?? (c.optional ? 'optional' : 'none')
  const fromEnv = (kind: Kind) => (kind === 'misp' ? data.misp_from_env : kind === 'opencti' ? data.opencti_from_env : false)
  const instancesOf = (kind: Kind) => data[kind] ?? []
  const instanceStatus = (kind: Kind, m: PlatformInstance): Status => (!m.connected ? 'incomplete' : fromEnv(kind) ? 'env' : 'ui')

  const groups = [
    ...data.keys.map(c => GROUP[keyStatus(c)]),
    ...KINDS.flatMap(k => instancesOf(k).map(m => GROUP[instanceStatus(k, m)])),
    ...data.keyless.map(() => 'keyless' as const),
  ]
  const inGroup = (g: Filter) => groups.filter(x => x === g).length
  const counts = {
    all: groups.length, configured: inGroup('configured'), pending: inGroup('pending'), keyless: inGroup('keyless'),
  }
  const shows = (g: Filter) => filter === 'all' || filter === g

  const keys = data.keys.filter(c => shows(GROUP[keyStatus(c)]))
  const visible = (kind: Kind) => instancesOf(kind).filter(m => shows(GROUP[instanceStatus(kind, m)]))
  const showKeyless = shows('keyless')
  const showSection = (kind: Kind) => filter === 'all' || visible(kind).length > 0 || (filter === 'pending' && editing === `${kind}:new`)

  // Every testable row in view: configured keys (and optional ones), complete MISP instances, keyless sources.
  const testable: [string, string[]][] = [
    ...keys.filter(c => c.configured || c.optional).map(c => [c.key, c.engines] as [string, string[]]),
    ...KINDS.filter(k => k !== 'share').flatMap(k => visible(k)).filter(m => m.connected).map(m => [m.id, [m.id]] as [string, string[]]),
    ...(showKeyless ? data.keyless.map(k => [k.id, [k.id]] as [string, string[]]) : []),
  ]
  const testableRequests = testable.reduce((n, [, ids]) => n + ids.length, 0)
  const testAll = () => {
    if (!window.confirm(t('connectors.testAllConfirm', { n: testableRequests }))) return
    testable.forEach(([row, ids]) => { if (!isTesting(row)) test(row, ids) })
  }

  const missing = data.keys.filter(c => keyStatus(c) === 'none').map(c => c.label)
  const optional = data.keys.filter(c => c.optional).map(c => c.label)

  const tabs: Filter[] = ['all', 'configured', 'pending', 'keyless']

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div role="tablist" aria-label={t('connectors.filter.label')}
          className="flex flex-wrap gap-1 rounded-lg border border-border bg-muted/30 p-1">
          {tabs.map(f => (
            <button key={f} type="button" role="tab" aria-selected={filter === f} onClick={() => setFilter(f)}
              className={`rounded-md px-3 py-1.5 text-sm transition-colors ${
                filter === f ? 'bg-background text-foreground shadow-sm' : 'text-muted-foreground hover:text-foreground'
              } ${f === 'pending' && counts.pending > 0 && filter !== f ? 'text-amber-600 dark:text-amber-400' : ''}`}>
              {t(`connectors.filter.${f}`)} <span className="tabular-nums opacity-70">{counts[f]}</span>
            </button>
          ))}
        </div>
        <Button variant="outline" size="sm" disabled={busy || testable.length === 0} onClick={testAll}
          title={t('connectors.testTitle')} className="gap-1.5">
          <FlaskConical className="h-4 w-4" /> {t('connectors.testAll')}
        </Button>
      </div>

      {message && (
        <p role={message.kind === 'error' ? 'alert' : 'status'}
          className={`text-sm ${message.kind === 'ok' ? 'text-green-500' : 'text-red-400'}`}>
          {message.text}
        </p>
      )}

      <ul className="flex flex-col gap-1.5 rounded-xl border border-border bg-muted/10 px-4 py-3 text-sm text-muted-foreground">
        <li>
          {rich(t('connectors.needs.required'))}{' '}
          {missing.length > 0 ? t('connectors.needs.missing', { sources: missing.join(', ') }) : t('connectors.needs.noneMissing')}
        </li>
        {optional.length > 0 && <li>{rich(t('connectors.needs.optional', { sources: optional.join(', ') }))}</li>}
      </ul>

      {keys.length > 0 && (
        <section className="rounded-xl border border-border bg-muted/10 overflow-visible">
          <TableHeader title={t('connectors.keys')} />
          {keys.map(c => {
            const status = keyStatus(c)
            const canTest = c.configured || c.optional
            const base = c.engines.length > 1
              ? t('connectors.powers', { sources: c.engines.map(labelOf).join(', ') })
              : typesOf(c.engines[0])
            const ch = c.choice
            const subtitle = ch
              ? `${base} · ${ch.selected ? choiceText(ch, ch.selected, true) : ch.custom}`
              : base
            const need: Need = c.optional ? 'optional' : 'required'
            return (
              <Row key={c.key} logo={engineOf(c.engines[0])?.logo} title={c.label} help={helpButton(c.key, c.label)} subtitle={subtitle} status={status}
                keyCell={<KeyCell hint={c.hint} has={c.configured} need={need} />}
                setup={c.configured
                  ? <Button variant="outline" size="sm" disabled={busy} onClick={() => toggleKeyEditor(c)}
                      aria-expanded={editingKey === c.key} className="h-8 w-full px-2 text-xs">
                      {t('connectors.replace')}
                    </Button>
                  : <Button size="sm" disabled={busy} onClick={() => toggleKeyEditor(c)}
                      aria-expanded={editingKey === c.key} className="h-8 w-full px-2 text-xs">
                      {t('connectors.set')}
                    </Button>}
                testButton={canTest && (
                  <TestButton testing={isTesting(c.key)} disabled={busy || isTesting(c.key)}
                    title={t('connectors.testTitle')} onClick={() => test(c.key, c.engines)} />
                )}
                >
                {openHelp === c.key && (
                  <HelpPanel id={c.key} label={c.label} need={need} signup={c.signup}
                    types={c.engines.length === 1 ? typesOf(c.engines[0]) : undefined} />
                )}
                {editingKey === c.key && (
                  <form onSubmit={e => { e.preventDefault(); saveKey(c) }}
                    className="flex flex-col gap-2 rounded-lg border border-border bg-background/40 p-3">
                    {ch && (
                      <label className="flex flex-col gap-1 text-xs text-muted-foreground md:max-w-[calc(50%-0.375rem)]">
                        {t(`connectors.choice.${ch.key}` as MessageKey)}
                        <select value={choiceValue} onChange={e => setChoiceValue(e.target.value)} className={selectClass}>
                          {!ch.selected && <option value="" disabled>{t('connectors.choice.custom', { value: ch.custom ?? '' })}</option>}
                          {ch.options.map(o => <option key={o} value={o}>{choiceText(ch, o)}</option>)}
                        </select>
                      </label>
                    )}
                    <div className={`grid grid-cols-1 gap-3 ${c.configured ? 'md:grid-cols-2' : ''}`}>
                      {c.configured && (
                        <div className="flex flex-col gap-1 text-xs text-muted-foreground">
                          <span>{t('connectors.currentKey')}{c.source === 'env' && <> · {t('connectors.status.env')}</>}</span>
                          <CurrentSecret hint={c.hint} revealPath={`/connectors/keys/${c.key}/reveal`}
                            label={`${c.label} — ${t('connectors.currentKey')}`} />
                        </div>
                      )}
                      <label className="flex flex-col gap-1 text-xs text-muted-foreground">
                        {t('connectors.newKey')}
                        <Input type={c.plain_text ? 'text' : 'password'} value={keyValue} onChange={e => setKeyValue(e.target.value)}
                          placeholder={t(c.plain_text ? 'connectors.contactPlaceholder' : 'connectors.keyPlaceholder')} autoComplete="off" spellCheck={false} autoFocus
                          className="h-9 font-mono" />
                      </label>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button type="submit" size="sm" disabled={busy || (!keyValue.trim() && !choiceChanged(c))}>
                        {busy ? t('connectors.saving') : t('connectors.save')}
                      </Button>
                      <Button type="button" size="sm" variant="ghost" onClick={() => { setEditingKey(null); setKeyValue('') }}>
                        {t('connectors.cancel')}
                      </Button>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
                      <span>{t('connectors.envVar')} <code className="font-mono text-foreground">{c.key}</code></span>
                      <a href={c.signup} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-primary hover:underline">
                        <ExternalLink className="h-3 w-3" /> {t('connectors.getKey')}
                      </a>
                      {c.source === 'ui' && (
                        <button type="button" disabled={busy} onClick={() => removeKey(c)}
                          className="ml-auto inline-flex items-center gap-1 text-red-500 dark:text-red-400 hover:underline disabled:opacity-50">
                          <Trash2 className="h-3 w-3" /> {t('connectors.remove')}
                        </button>
                      )}
                    </div>
                  </form>
                )}
                {testPanel(c.key)}
              </Row>
            )
          })}
        </section>
      )}

      {KINDS.filter(showSection).map(kind => {
        const ui = KIND_UI[kind]
        const all = instancesOf(kind)
        return (
          <section key={kind} className="rounded-xl border border-border bg-muted/10 overflow-visible">
            <TableHeader title={t(ui.title)} help={helpButton(kind, ui.label)} action={editing !== `${kind}:new` && (
              <Button size="sm" disabled={busy} onClick={() => setEditing(`${kind}:new`)} className="h-7 gap-1 px-2.5 text-xs">
                <Plus className="h-3.5 w-3.5" /> {t(ui.add)}
              </Button>
            )} />
            {openHelp === kind && (
              <div className="p-4 border-b border-border/60">
                <HelpPanel id={kind} label={ui.label} need="required" />
              </div>
            )}
            {fromEnv(kind) && all.length > 0 && (
              <p className="mx-4 mt-3 text-xs rounded-md border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-sky-700 dark:text-sky-300">
                {rich(t(ui.fromEnv))}
              </p>
            )}
            {editing === `${kind}:new` && (
              <div className="p-4 border-b border-border/60 flex flex-col gap-2">
                <p className="text-xs text-muted-foreground">{t(ui.subtitle)}</p>
                <InstanceForm kind={kind} certFiles={data.cert_files} busy={busy} riskWeight={0}
                  onCancel={() => setEditing(null)}
                  onSubmit={async body => {
                    const ok = await run(() => apiJson(`/connectors/${kind}`, 'POST', body),
                      t(ui.created, { name: body.name ?? '' }))
                    if (ok) setEditing(null)
                  }} />
              </div>
            )}
            {all.length === 0 && editing !== `${kind}:new` && (
              <p className="px-4 py-4 text-sm text-muted-foreground">{t(ui.empty)}</p>
            )}
            {visible(kind).map(m => (
              <Row key={m.id} logo={ui.logo} title={m.name} status={instanceStatus(kind, m)}
                subtitle={<>
                  <span className="font-mono">{m.url || '—'}</span>
                  {!m.verify_ssl && <span className="text-amber-600 dark:text-amber-400"> · <ShieldOff className="inline h-3 w-3 -mt-0.5" /> {t('connectors.mispVerifySslOff')}</span>}
                  {m.client_cert && <> · mTLS</>}
                  {!!m.risk_tags?.length && <> · {tn('connectors.riskTagsCount', m.risk_tags.length)}</>}
                </>}
                keyCell={<KeyCell hint={m.hint} has={m.has_key} />}
                setup={
                  <Button variant={m.connected ? 'outline' : 'default'} size="sm" disabled={busy}
                    onClick={() => setEditing(e => (e === `${kind}:${m.id}` ? null : `${kind}:${m.id}`))} aria-expanded={editing === `${kind}:${m.id}`}
                    className="h-8 w-full px-2 text-xs">
                    {m.connected ? t('connectors.mispEdit') : t('connectors.complete')}
                  </Button>
                }
                testButton={m.connected && (kind === 'share' ? (
                  <TestButton testing={!!shareChecks[m.id]?.busy} disabled={busy || !!shareChecks[m.id]?.busy}
                    title={t('connectors.shareCheckTitle')} onClick={() => checkShare(m.id)} />
                ) : (
                  <TestButton testing={isTesting(m.id)} disabled={busy || isTesting(m.id)}
                    title={t('connectors.testTitle')} onClick={() => test(m.id, [m.id])} />
                ))}
                >
                {editing === `${kind}:${m.id}` && (
                  <InstanceForm kind={kind} instance={m} certFiles={data.cert_files} busy={busy}
                    riskWeight={weights?.engines[m.id]?.risk}
                    onCancel={() => setEditing(null)} onDelete={() => removeInstance(kind, m)}
                    onSubmit={async body => {
                      const ok = await run(() => apiJson(`/connectors/${kind}/${m.id}`, 'PATCH', body),
                        t(ui.updated, { name: body.name ?? m.name }))
                      if (ok) {
                        setEditing(null)
                        setShareChecks(cs => { const rest = { ...cs }; delete rest[m.id]; return rest })
                      }
                    }} />
                )}
                {testPanel(m.id)}
                {shareChecks[m.id] && <ShareCheckResult check={shareChecks[m.id]} />}
              </Row>
            ))}
          </section>
        )
      })}

      {showKeyless && data.keyless.length > 0 && (
        <section className="flex flex-col gap-2">
          <h3 className="text-xs uppercase tracking-wide text-muted-foreground font-medium">{t('connectors.keylessHeading')}</h3>
          <div className="flex flex-wrap gap-2">
            {data.keyless.map(k => (
              <span key={k.id} className="inline-flex items-center gap-2 rounded-full border border-border bg-muted/10 py-1 pl-1.5 pr-1 text-sm">
                <Logo src={engineOf(k.id)?.logo} />
                <span aria-hidden="true" className="h-2 w-2 rounded-full bg-green-500" />
                {k.label}
                {helpButton(k.id, k.label)}
                <TestButton testing={isTesting(k.id)} disabled={busy || isTesting(k.id)}
                  title={t('connectors.testTitle')} onClick={() => test(k.id, [k.id])} className="h-7 !w-auto rounded-full" />
              </span>
            ))}
          </div>
          {data.keyless.filter(k => k.id === openHelp).map(k => (
            <HelpPanel key={k.id} id={k.id} label={k.label} need="none" types={typesOf(k.id)} />
          ))}
          {data.keyless.map(k => tests[k.id] && <div key={k.id}>{testPanel(k.id)}</div>)}
        </section>
      )}

      {keys.length === 0 && !KINDS.some(showSection) && !showKeyless && (
        <p className="text-sm text-muted-foreground">{t('connectors.noMatches')}</p>
      )}

      <p className="text-xs text-muted-foreground">{rich(t('connectors.storageNote'))}</p>
    </div>
  )
}

interface InstanceBody extends Partial<ShareSettings> {
  name?: string
  url?: string
  key?: string
  verify_ssl?: boolean
  client_cert?: string
  client_key?: string
  risk_tags?: RiskTag[]
}

function InstanceForm({ kind, instance, certFiles, busy, riskWeight, onSubmit, onCancel, onDelete }: {
  kind: Kind
  instance?: PlatformInstance
  certFiles: string[]
  busy: boolean
  /** Risk weight in force (Admin): at 0 the risk tags can't move the overall Risk. */
  riskWeight?: number
  onSubmit: (body: InstanceBody) => void
  onCancel: () => void
  onDelete?: () => void
}) {
  const { t } = useI18n()
  const [name, setName] = useState(instance?.name ?? '')
  const [url, setUrl] = useState(instance?.url ?? '')
  const [key, setKey] = useState('')
  const [verifySsl, setVerifySsl] = useState(instance?.verify_ssl ?? true)
  const [clientCert, setClientCert] = useState(instance?.client_cert ?? '')
  const [clientKey, setClientKey] = useState(instance?.client_key ?? '')
  const [riskTags, setRiskTags] = useState<RiskTag[]>(instance?.risk_tags ?? [])
  const [share, setShare] = useState<ShareSettings>({
    distribution: instance?.distribution ?? 0, threat_level: instance?.threat_level ?? 4,
    fixed_tags: instance?.fixed_tags ?? [], tags: instance?.tags ?? [], tag_groups: instance?.tag_groups ?? [], ids_required: instance?.ids_required ?? false,
    allow_publish: instance?.allow_publish ?? false,
  })
  const isNew = !instance
  // Keep a previously selected file listed even if it was removed from backend/certs/.
  const options = (current: string) => (current && !certFiles.includes(current) ? [current, ...certFiles] : certFiles)

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const body: InstanceBody = {
      name: name.trim(), url: url.trim(), verify_ssl: verifySsl,
      client_cert: clientCert, client_key: clientCert ? clientKey : '',
    }
    if (key.trim()) body.key = key.trim()
    if (kind === 'misp') body.risk_tags = cleanRiskTags(riskTags)
    if (kind === 'share') Object.assign(body, share)
    onSubmit(body)
  }

  const fieldLabel = 'flex flex-col gap-1 text-xs text-muted-foreground'
  return (
    <form onSubmit={submit} className="rounded-lg border border-border bg-background/40 p-3 flex flex-col gap-3">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <label className={fieldLabel}>
          {t('connectors.mispName')}
          <Input value={name} onChange={e => setName(e.target.value)} maxLength={64} required className="h-9" autoFocus={isNew} />
        </label>
        <label className={fieldLabel}>
          {t('connectors.mispUrl')}
          <Input type="url" value={url} onChange={e => setUrl(e.target.value)} placeholder={KIND_UI[kind].placeholder}
            required className="h-9 font-mono" />
        </label>
        {instance?.has_key && (
          <div className={fieldLabel}>
            {t('connectors.currentKey')}
            <CurrentSecret hint={instance.hint} revealPath={`/connectors/${kind}/${instance.id}/reveal`}
              label={`${instance.name} — ${t('connectors.currentKey')}`} />
          </div>
        )}
        <label className={`${fieldLabel} ${instance?.has_key ? '' : 'md:col-span-2'}`}>
          {instance?.has_key ? t('connectors.newKey') : t(KIND_UI[kind].keyLabel)}
          <Input type="password" value={key} onChange={e => setKey(e.target.value)} autoComplete="off" spellCheck={false}
            required={isNew || !instance?.has_key} className="h-9 font-mono"
            placeholder={instance?.has_key ? t('connectors.mispKeyKeep') : ''} />
        </label>
        <label className={fieldLabel}>
          {t('connectors.mispClientCert')}
          <select value={clientCert} onChange={e => setClientCert(e.target.value)} className={selectClass}>
            <option value="">{t('connectors.mispCertNone')}</option>
            {options(clientCert).map(f => <option key={f} value={f}>{f}</option>)}
          </select>
        </label>
        <label className={fieldLabel}>
          {t('connectors.mispClientKey')}
          <select value={clientKey} onChange={e => setClientKey(e.target.value)} disabled={!clientCert} className={selectClass}>
            <option value="">{t('connectors.mispCertNone')}</option>
            {options(clientKey).map(f => <option key={f} value={f}>{f}</option>)}
          </select>
        </label>
      </div>
      <p className="text-xs text-muted-foreground">{rich(t('connectors.mispCertHelp'))}</p>
      <label className="flex items-center gap-2 text-sm text-foreground">
        <input type="checkbox" checked={verifySsl} onChange={e => setVerifySsl(e.target.checked)} className="h-4 w-4" />
        {t('connectors.mispVerifySsl')}
      </label>
      {kind === 'misp' && <RiskTagsEditor value={riskTags} onChange={setRiskTags} riskWeight={riskWeight} />}
      {kind === 'share' && <ShareSettingsFields value={share} onChange={setShare} />}
      <div className="flex items-center gap-2">
        <Button type="submit" size="sm" disabled={busy || !name.trim() || !url.trim() || ((isNew || !instance?.has_key) && !key.trim())}>
          {busy ? (isNew ? t('connectors.mispAdding') : t('connectors.saving')) : (isNew ? t(KIND_UI[kind].add) : t('connectors.save'))}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>{t('connectors.cancel')}</Button>
        {onDelete && (
          <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={onDelete}
            className="ml-auto gap-1.5 text-red-500 dark:text-red-400 hover:text-red-500">
            <Trash2 className="h-3.5 w-3.5" /> {t('connectors.mispDelete')}
          </Button>
        )}
      </div>
    </form>
  )
}
