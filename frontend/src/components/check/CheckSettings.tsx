import { useCallback, useEffect, useState } from 'react'
import { CheckCircle2, Eye, EyeOff, Loader2, Pencil, Plus, Trash2, XCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useI18n } from '@/i18n/useI18n'
import { rich } from '@/i18n/rich'
import { authErrorText } from '@/i18n/errors'
import type { MessageKey } from '@/i18n/types'
import { apiJson } from '@/lib/api'
import { errorText, GROUP_KINDS, type CheckField, type CheckGroup, type CheckTool, type CheckToolType, type GroupKind } from '@/lib/check'

// Check → Groups and tools (admins): the groups, who can use each one, and its tools with
// their credentials (backend/app/core/checks.py). Secrets are write-only: the list shows
// their last four characters, an empty field keeps the stored one.

interface User {
  id: number
  username: string
  role: string
  active: boolean
  /** Global checker: in every group, whatever its members */
  check_all: boolean
}

interface TestResult {
  ok: boolean
  probes: { name: string; ok: boolean; error: { code: string; message: string } | null }[]
  error: { code: string; message: string } | null
}

const selectClass = 'h-9 w-full rounded-md border border-input bg-background px-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring'
const fieldLabel = 'flex flex-col gap-1 text-xs text-muted-foreground'

export default function CheckSettings() {
  const { t } = useI18n()
  const [groups, setGroups] = useState<CheckGroup[] | null>(null)
  const [types, setTypes] = useState<CheckToolType[]>([])
  const [analysts, setAnalysts] = useState<User[]>([])
  const [failed, setFailed] = useState(false)

  const load = useCallback(() => {
    Promise.all([
      apiJson<CheckGroup[]>('/check/groups'),
      apiJson<CheckToolType[]>('/check/tool-types'),
      apiJson<User[]>('/users'),
    ]).then(([g, ty, u]) => {
      setGroups(g)
      setTypes(ty)
      setAnalysts(u.filter(x => x.role === 'analyst'))
    }).catch(() => setFailed(true))
  }, [])
  useEffect(load, [load])

  if (failed) return <p role="alert" className="text-sm text-red-400">{t('check.settings.loadError')}</p>
  if (!groups) return <p className="text-sm text-muted-foreground">{t('common.loading')}</p>
  return (
    <div className="flex flex-col gap-6">
      <p className="text-sm text-muted-foreground max-w-3xl">{rich(t('check.settings.intro'))}</p>
      {groups.map(g => <GroupCard key={g.id} group={g} types={types} analysts={analysts} onChange={load} />)}
      <NewGroup onCreated={load} />
    </div>
  )
}

function useAction() {
  const { t } = useI18n()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const run = async (fn: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true)
    setError(null)
    try {
      await fn()
      return true
    } catch (e) {
      setError(authErrorText({ t }, e))
      return false
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, run, setError }
}

function GroupFields({ name, kind, description, onChange }: {
  name: string; kind: GroupKind; description: string
  onChange: (v: { name?: string; kind?: GroupKind; description?: string }) => void
}) {
  const { t } = useI18n()
  return (
    <div className="grid grid-cols-1 md:grid-cols-[2fr_1fr_3fr] gap-3">
      <label className={fieldLabel}>{t('check.settings.name')}
        <Input value={name} onChange={e => onChange({ name: e.target.value })} maxLength={64} required />
      </label>
      <label className={fieldLabel}>{t('check.settings.kind')}
        <select value={kind} onChange={e => onChange({ kind: e.target.value as GroupKind })} className={selectClass}>
          {GROUP_KINDS.map(k => <option key={k} value={k}>{t(`check.kind.${k}` as MessageKey)}</option>)}
        </select>
      </label>
      <label className={fieldLabel}>{t('check.settings.description')}
        <Input value={description} onChange={e => onChange({ description: e.target.value })} maxLength={500} />
      </label>
    </div>
  )
}

function NewGroup({ onCreated }: { onCreated: () => void }) {
  const { t } = useI18n()
  const [form, setForm] = useState({ name: '', kind: 'client' as GroupKind, description: '' })
  const { busy, error, run } = useAction()
  const submit = async () => {
    if (await run(() => apiJson('/check/groups', 'POST', form))) {
      setForm({ name: '', kind: 'client', description: '' })
      onCreated()
    }
  }
  return (
    <form className="rounded-lg border border-dashed border-border p-4 flex flex-col gap-3"
      onSubmit={e => { e.preventDefault(); void submit() }}>
      <h3 className="text-sm font-semibold text-foreground">{t('check.settings.newGroup')}</h3>
      <GroupFields {...form} onChange={v => setForm(f => ({ ...f, ...v }))} />
      {error && <p role="alert" className="text-sm text-red-500">{error}</p>}
      <div><Button type="submit" size="sm" disabled={busy || !form.name.trim()}><Plus className="h-4 w-4 mr-1" />{t('check.settings.create')}</Button></div>
    </form>
  )
}

function GroupCard({ group, types, analysts, onChange }: {
  group: CheckGroup; types: CheckToolType[]; analysts: User[]; onChange: () => void
}) {
  const { t, tn } = useI18n()
  const [editing, setEditing] = useState(false)
  const [form, setForm] = useState({ name: group.name, kind: group.kind, description: group.description })
  const [adding, setAdding] = useState<string | null>(null)   // tool type being added
  const { busy, error, run } = useAction()
  const members = new Set(group.members ?? [])
  // Global checkers use every group without being members: listed apart, hidden until asked.
  const regular = analysts.filter(u => !u.check_all)
  const globals = analysts.filter(u => u.check_all)
  const [showGlobals, setShowGlobals] = useState(false)

  const patch = async (body: object) => { if (await run(() => apiJson(`/check/groups/${group.id}`, 'PATCH', body))) onChange() }
  const remove = async () => {
    if (!window.confirm(t('check.settings.deleteGroup', { name: group.name, n: group.tools.length }))) return
    if (await run(() => apiJson(`/check/groups/${group.id}`, 'DELETE'))) onChange()
  }
  const toggleMember = (id: number) => {
    const next = new Set(members)
    if (next.has(id)) next.delete(id); else next.add(id)
    void patch({ members: [...next] })
  }

  return (
    <section className="rounded-lg border border-border bg-card p-4 flex flex-col gap-4">
      {editing ? (
        <form className="flex flex-col gap-3" onSubmit={async e => {
          e.preventDefault()
          if (await run(() => apiJson(`/check/groups/${group.id}`, 'PATCH', form))) { setEditing(false); onChange() }
        }}>
          <GroupFields {...form} onChange={v => setForm(f => ({ ...f, ...v }))} />
          <div className="flex gap-2">
            <Button type="submit" size="sm" disabled={busy}>{t('check.settings.save')}</Button>
            <Button type="button" size="sm" variant="outline" onClick={() => setEditing(false)}>{t('check.settings.cancel')}</Button>
          </div>
        </form>
      ) : (
        <header className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold text-foreground">
              {group.name}
              <span className="ml-2 text-xs font-normal text-muted-foreground border border-border rounded px-1.5 py-0.5">{t(`check.kind.${group.kind}` as MessageKey)}</span>
            </h3>
            {group.description && <p className="text-sm text-muted-foreground">{group.description}</p>}
          </div>
          <div className="flex gap-2">
            <Button size="sm" variant="outline" onClick={() => { setForm({ name: group.name, kind: group.kind, description: group.description }); setEditing(true) }}>
              <Pencil className="h-4 w-4 mr-1" />{t('check.settings.edit')}
            </Button>
            <Button size="sm" variant="outline" onClick={() => void remove()} disabled={busy}>
              <Trash2 className="h-4 w-4 mr-1" />{t('check.settings.delete')}
            </Button>
          </div>
        </header>
      )}
      {error && <p role="alert" className="text-sm text-red-500">{error}</p>}

      <fieldset className="flex flex-col gap-2">
        <legend className="text-sm font-medium text-foreground mb-1">{t('check.settings.members')}</legend>
        {regular.length === 0
          ? <p className="text-xs text-muted-foreground">{t(globals.length ? 'check.settings.onlyGlobal' : 'check.settings.noAnalysts')}</p>
          : (
            <div className="flex flex-wrap gap-2">
              {regular.map(u => {
                const on = members.has(u.id)
                return (
                  <label key={u.id}
                    className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-sm cursor-pointer ${on ? 'border-primary bg-primary/10 text-foreground' : 'border-border text-muted-foreground'} ${u.active ? '' : 'opacity-60'}`}>
                    <input type="checkbox" checked={on} onChange={() => toggleMember(u.id)} disabled={busy} />
                    {u.username}
                  </label>
                )
              })}
            </div>
          )}
        {globals.length > 0 && (
          <div className="flex flex-col gap-2">
            <Button type="button" size="sm" variant="ghost" className="self-start h-7 px-2 text-xs text-muted-foreground"
              aria-expanded={showGlobals} onClick={() => setShowGlobals(v => !v)}>
              {showGlobals ? <EyeOff className="h-3.5 w-3.5 mr-1" /> : <Eye className="h-3.5 w-3.5 mr-1" />}
              {showGlobals ? t('check.settings.hideGlobal') : tn('check.settings.showGlobal', globals.length)}
            </Button>
            {showGlobals && (
              <>
                <p className="text-xs text-muted-foreground">{t('users.checkAllHelp')}</p>
                <ul className="flex flex-wrap gap-2">
                  {globals.map(u => (
                    <li key={u.id}
                      className={`inline-flex items-center rounded-full border border-primary/60 bg-primary/5 px-3 py-1 text-sm text-foreground ${u.active ? '' : 'opacity-60'}`}>
                      {u.username}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
        )}
      </fieldset>

      <div className="flex flex-col gap-2">
        <h4 className="text-sm font-medium text-foreground">{t('check.settings.tools')}</h4>
        {group.tools.length === 0 && <p className="text-xs text-muted-foreground">{t('check.settings.noTools')}</p>}
        <ul className="flex flex-col gap-2">
          {group.tools.map(x => <ToolRow key={x.id} tool={x} spec={types.find(ty => ty.type === x.type)} onChange={onChange} />)}
        </ul>
        {adding ? (
          <ToolForm spec={types.find(ty => ty.type === adding)!} groupId={group.id}
            onDone={saved => { setAdding(null); if (saved) onChange() }} />
        ) : (
          <div className="flex flex-wrap items-center gap-2">
            <label className="sr-only" htmlFor={`add-${group.id}`}>{t('check.settings.toolType')}</label>
            <select id={`add-${group.id}`} defaultValue="" onChange={e => { if (e.target.value) setAdding(e.target.value); e.target.value = '' }}
              className={`${selectClass} w-auto`}>
              <option value="" disabled>{t('check.settings.addTool')}…</option>
              {types.map(ty => <option key={ty.type} value={ty.type}>{ty.label}</option>)}
            </select>
          </div>
        )}
      </div>
    </section>
  )
}

function ToolRow({ tool, spec, onChange }: { tool: CheckTool; spec?: CheckToolType; onChange: () => void }) {
  const { t, lang } = useI18n()
  const [editing, setEditing] = useState(false)
  const [test, setTest] = useState<TestResult | 'busy' | null>(null)
  const { busy, error, run } = useAction()

  const toggle = async () => { if (await run(() => apiJson(`/check/tools/${tool.id}`, 'PATCH', { enabled: !tool.enabled }))) onChange() }
  const remove = async () => {
    if (!window.confirm(t('check.settings.deleteTool', { name: tool.name }))) return
    if (await run(() => apiJson(`/check/tools/${tool.id}`, 'DELETE'))) onChange()
  }
  const runTest = async () => {
    setTest('busy')
    try {
      setTest(await apiJson<TestResult>(`/check/tools/${tool.id}/test`, 'POST'))
    } catch (e) {
      setTest({ ok: false, probes: [], error: { code: 'InternalError', message: authErrorText({ t }, e) } })
    }
  }

  if (editing && spec) return <li><ToolForm spec={spec} tool={tool} onDone={saved => { setEditing(false); if (saved) onChange() }} /></li>
  return (
    <li className="rounded-md border border-border p-3 flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex-1 min-w-48">
          <p className="font-medium text-foreground">{tool.name}</p>
          <p className="text-xs text-muted-foreground">
            {tool.label} · {t('check.settings.supports', { types: tool.supports.map(x => t(`type.${x}` as MessageKey)).join(', ') })}
          </p>
        </div>
        <label className="inline-flex items-center gap-1.5 text-sm text-muted-foreground cursor-pointer">
          <input type="checkbox" checked={tool.enabled} onChange={() => void toggle()} disabled={busy} />
          {t(tool.enabled ? 'check.settings.enabled' : 'check.settings.disabled')}
        </label>
        <Button size="sm" variant="outline" onClick={() => void runTest()} disabled={test === 'busy'}>
          {test === 'busy' ? <><Loader2 className="h-4 w-4 mr-1 animate-spin" />{t('check.settings.testing')}</> : t('check.settings.test')}
        </Button>
        <Button size="sm" variant="outline" onClick={() => setEditing(true)} disabled={!spec}><Pencil className="h-4 w-4" /></Button>
        <Button size="sm" variant="outline" onClick={() => void remove()} disabled={busy} aria-label={t('check.settings.delete')}><Trash2 className="h-4 w-4" /></Button>
      </div>
      {error && <p role="alert" className="text-sm text-red-500">{error}</p>}
      {test && test !== 'busy' && (
        <div className="text-sm flex flex-col gap-1">
          {test.error
            ? <p role="alert" className="text-orange-600 dark:text-orange-300">{t('check.settings.testFail')} {errorText(t, lang, test.error, tool.name)}</p>
            : <p className="text-muted-foreground">{t('check.settings.testOk')}</p>}
          <ul className="flex flex-col gap-0.5">
            {test.probes.map(p => (
              <li key={p.name} className="flex items-start gap-1.5">
                {p.ok ? <CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0 mt-0.5" /> : <XCircle className="h-4 w-4 text-orange-500 shrink-0 mt-0.5" />}
                <span><span className="text-foreground">{p.name}</span>{p.error && <span className="text-muted-foreground"> — {p.error.message}</span>}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </li>
  )
}

function ToolForm({ spec, tool, groupId, onDone }: {
  spec: CheckToolType; tool?: CheckTool; groupId?: string; onDone: (saved: boolean) => void
}) {
  const { t } = useI18n()
  const [name, setName] = useState(tool?.name ?? spec.label)
  const [settings, setSettings] = useState<Record<string, string | number>>(() => Object.fromEntries(
    spec.fields.filter(f => f.kind !== 'secret').map(f => [f.name, tool?.settings?.[f.name] ?? f.default ?? ''])))
  const [secrets, setSecrets] = useState<Record<string, string>>({})
  const { busy, error, run } = useAction()

  const submit = async () => {
    const body = {
      name, settings,
      secrets: Object.fromEntries(Object.entries(secrets).filter(([, v]) => v.trim())),
    }
    const ok = await run(() => tool
      ? apiJson(`/check/tools/${tool.id}`, 'PATCH', body)
      : apiJson(`/check/groups/${groupId}/tools`, 'POST', { ...body, type: spec.type }))
    if (ok) onDone(true)
  }

  // A choice with its own label (check.choice.<value>), else the value itself (an API host).
  const choiceLabel = (c: string) => {
    const key = `check.choice.${c}` as MessageKey
    const label = t(key)
    return label === key ? c.replace(/^https:\/\//, '') : label
  }
  const shown = (f: CheckField) => !f.when || String(settings[f.when[0]] ?? '') === f.when[1]

  const input = (f: CheckField) => {
    const id = `${tool?.id ?? 'new'}-${f.name}`
    const label = t(`check.field.${f.name}` as MessageKey)
    if (f.kind === 'secret') {
      const stored = tool?.secrets && f.name in tool.secrets
      const hint = tool?.secrets?.[f.name]
      return (
        <label key={f.name} className={`${fieldLabel}${f.multiline ? ' md:col-span-2' : ''}`} htmlFor={id}>{label}
          {f.multiline
            ? <textarea id={id} value={secrets[f.name] ?? ''} rows={5} spellCheck={false} autoComplete="off"
                onChange={e => setSecrets(s => ({ ...s, [f.name]: e.target.value }))}
                required={f.required && !stored} placeholder={stored ? '••••••••' : '{ "type": "service_account", … }'}
                className="block w-full resize-y rounded-md border border-input bg-background px-3 py-2 font-mono text-xs leading-5 text-foreground placeholder:text-muted-foreground/60 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring" />
            : <Input id={id} type="password" autoComplete="new-password" value={secrets[f.name] ?? ''}
                onChange={e => setSecrets(s => ({ ...s, [f.name]: e.target.value }))}
                required={f.required && !stored} />}
          {stored && <span>{hint ? t('check.settings.secretKeep', { hint }) : t('check.settings.secretKeepNoHint')}</span>}
        </label>
      )
    }
    if (f.kind === 'select') {
      return (
        <label key={f.name} className={fieldLabel} htmlFor={id}>{label}
          <select id={id} value={String(settings[f.name] ?? '')} onChange={e => setSettings(s => ({ ...s, [f.name]: e.target.value }))} className={selectClass}>
            {f.choices!.map(c => <option key={c} value={c}>{choiceLabel(c)}</option>)}
          </select>
        </label>
      )
    }
    return (
      <label key={f.name} className={fieldLabel} htmlFor={id}>{label}
        <Input id={id} type={f.kind === 'number' ? 'number' : 'text'} min={f.min} max={f.max} required={f.required}
          value={settings[f.name] ?? ''} className={f.kind === 'text' ? 'font-mono' : undefined}
          onChange={e => setSettings(s => ({ ...s, [f.name]: f.kind === 'number' ? Number(e.target.value) : e.target.value }))} />
      </label>
    )
  }

  return (
    <form className="rounded-md border border-primary/40 bg-muted/20 p-3 flex flex-col gap-3" autoComplete="off"
      onSubmit={e => { e.preventDefault(); void submit() }}>
      <p className="text-sm font-medium text-foreground">{spec.label}</p>
      <p className="text-xs text-muted-foreground">{rich(t(`check.help.${spec.type}` as MessageKey))}</p>
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <label className={fieldLabel}>{t('check.settings.name')}
          <Input value={name} onChange={e => setName(e.target.value)} maxLength={64} required />
        </label>
        {spec.fields.filter(shown).map(input)}
      </div>
      {error && <p role="alert" className="text-sm text-red-500">{error}</p>}
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={busy}>{busy && <Loader2 className="h-4 w-4 mr-1 animate-spin" />}{t(tool ? 'check.settings.save' : 'check.settings.create')}</Button>
        <Button type="button" size="sm" variant="outline" onClick={() => onDone(false)}>{t('check.settings.cancel')}</Button>
      </div>
    </form>
  )
}
