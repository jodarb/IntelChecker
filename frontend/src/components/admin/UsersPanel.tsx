import { useCallback, useEffect, useState } from 'react'
import { Coins, KeyRound, KeySquare, Power, Search, Trash2, UserPlus } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { apiJson } from '@/lib/api'
import { ROLES, useAuth, type Role } from '@/auth/context'
import { useI18n } from '@/i18n/useI18n'
import { authErrorText } from '@/i18n/errors'
import type { Quota } from '@/hooks/useQuota'
import { QuotaPolicySection, UserQuotaSection } from './QuotaSettings'
import TokensSection from './TokensSection'

interface UserRow {
  id: number
  username: string
  role: Role
  active: boolean
  /** Analysts only: may upload events to a MISP */
  can_share: boolean
  /** Analysts: uses every Check group without being a member */
  check_all: boolean
  must_change_password: boolean
  created_at: string
  last_login: string | null
  /** active (non-expired) API tokens */
  api_tokens: number
  /** lookup tokens; null = no limit (admins) or no lookups (readers) */
  quota: Quota | null
}

const selectClass =
  'h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50'

function formatTimestamp(ts: string, locale: string): string {
  return new Date(ts.replace(' ', 'T') + 'Z').toLocaleString(locale)
}

/** Case- and accent-insensitive form used by the search box. */
const fold = (v: string) => v.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase()

export default function UsersPanel() {
  const i18n = useI18n()
  const { t, tn, locale } = i18n
  const { user: me } = useAuth()
  const [users, setUsers] = useState<UserRow[] | null>(null)
  const [loadFailed, setLoadFailed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null)

  const [newName, setNewName] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [newRole, setNewRole] = useState<Role>('analyst')
  const [newCanShare, setNewCanShare] = useState(true)
  const [newCheckAll, setNewCheckAll] = useState(false)
  const [search, setSearch] = useState('')
  const [tokensOpen, setTokensOpen] = useState<number | null>(null)
  const [quotaOpen, setQuotaOpen] = useState<number | null>(null)

  const load = useCallback(() => {
    apiJson<UserRow[]>('/users')
      .then(u => { setUsers(u); setLoadFailed(false) })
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
      return true
    } catch (err) {
      setMessage({ kind: 'error', text: authErrorText(i18n, err) })
      return false
    } finally {
      setBusy(false)
    }
  }

  const create = async (e: React.FormEvent) => {
    e.preventDefault()
    const username = newName.trim()
    const ok = await run(
      () => apiJson('/users', 'POST', { username, password: newPassword, role: newRole,
        ...(newRole === 'analyst' ? { can_share: newCanShare, check_all: newCheckAll } : {}) }),
      t('users.created', { username }),
    )
    if (ok) { setNewName(''); setNewPassword(''); setNewCanShare(true); setNewCheckAll(false); setSearch('') }
  }

  const patch = (u: UserRow, body: Partial<{ role: Role; active: boolean; password: string; can_share: boolean; check_all: boolean }>, ok: string) =>
    run(() => apiJson(`/users/${u.id}`, 'PATCH', body), ok)

  const resetPassword = (u: UserRow) => {
    const password = window.prompt(t('users.resetPrompt', { username: u.username }))
    if (!password) return
    patch(u, { password }, t('users.resetDone', { username: u.username }))
  }

  const remove = (u: UserRow) => {
    if (!window.confirm(t('users.deleteConfirm', { username: u.username }))) return
    run(() => apiJson(`/users/${u.id}`, 'DELETE'), t('users.deleted', { username: u.username }))
  }

  const query = fold(search.trim())
  const shown = (users ?? []).filter(u => fold(u.username).includes(query))

  return (
    <div className="flex flex-col gap-6">
      <section className="rounded-lg border border-border bg-muted/20 p-4 flex flex-col gap-3">
        <p className="text-xs text-muted-foreground uppercase tracking-wide font-medium">{t('users.create')}</p>
        <p className="text-sm text-muted-foreground">{t('users.subtitle')}</p>
        <form onSubmit={create} className="flex flex-wrap items-end gap-3">
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            {t('auth.username')}
            <Input value={newName} onChange={e => setNewName(e.target.value)} autoComplete="off"
              className="h-9 w-44" required />
          </label>
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            {t('users.tempPassword')}
            <Input type="password" value={newPassword} onChange={e => setNewPassword(e.target.value)}
              autoComplete="new-password" minLength={8} className="h-9 w-44" required />
          </label>
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            {t('users.role')}
            <select value={newRole} onChange={e => setNewRole(e.target.value as Role)} className={selectClass}>
              {ROLES.map(r => <option key={r} value={r}>{t(`role.${r}`)}</option>)}
            </select>
          </label>
          {newRole === 'analyst' && (
            <label className="flex h-9 items-center gap-2 text-sm text-foreground">
              <input type="checkbox" checked={newCanShare} onChange={e => setNewCanShare(e.target.checked)} className="h-4 w-4" />
              {t('users.canShare')}
            </label>
          )}
          {newRole === 'analyst' && (
            <label className="flex h-9 items-center gap-2 text-sm text-foreground" title={t('users.checkAllHelp')}>
              <input type="checkbox" checked={newCheckAll} onChange={e => setNewCheckAll(e.target.checked)} className="h-4 w-4" />
              {t('users.checkAll')}
            </label>
          )}
          <Button type="submit" size="sm" disabled={busy || !newName.trim() || newPassword.length < 8} className="gap-1.5">
            <UserPlus className="h-4 w-4" /> {busy ? t('users.creating') : t('users.create')}
          </Button>
        </form>
        <ul className="text-xs text-muted-foreground list-disc pl-5 flex flex-col gap-0.5">
          {ROLES.map(r => (
            <li key={r}><span className="text-foreground font-medium">{t(`role.${r}`)}</span> — {t(`role.${r}.desc`)}</li>
          ))}
        </ul>
      </section>

      <QuotaPolicySection onSaved={load} />

      {message && (
        <p role={message.kind === 'error' ? 'alert' : 'status'}
          className={`text-sm ${message.kind === 'ok' ? 'text-green-400' : 'text-red-400'}`}>
          {message.text}
        </p>
      )}

      {loadFailed && (
        <div className="flex items-center gap-3">
          <p className="text-sm text-red-400">{t('users.loadError')}</p>
          <Button size="sm" variant="ghost" onClick={load}>{t('common.retry')}</Button>
        </div>
      )}
      {!loadFailed && users === null && <p className="text-sm text-muted-foreground">{t('common.loading')}</p>}

      {users && (
        <section className="flex flex-col gap-2">
          <div className="flex items-center gap-3 mb-2">
            <div className="relative flex-1 max-w-sm">
              <Search aria-hidden className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input type="search" value={search} onChange={e => setSearch(e.target.value)} autoComplete="off"
                placeholder={t('users.search')} aria-label={t('users.search')} className="h-9 pl-9" />
            </div>
            <span role="status" className="ml-auto text-xs text-muted-foreground tabular-nums">
              {query ? t('users.countFiltered', { shown: shown.length, total: users.length }) : tn('users.count', users.length)}
            </span>
          </div>
          <div className="hidden md:grid grid-cols-[1fr_9rem_10rem_auto] gap-3 px-3 text-xs text-muted-foreground uppercase tracking-wide font-medium">
            <span>{t('users.colUser')}</span>
            <span>{t('users.colRole')}</span>
            <span>{t('users.colLastLogin')}</span>
            <span className="w-[14.75rem]" />
          </div>
          {shown.length === 0 && (
            <p className="px-3 py-2 text-sm text-muted-foreground">{t('users.noMatch', { query: search.trim() })}</p>
          )}
          {shown.map(u => {
            const isMe = u.id === me?.id
            return (
              <div key={u.id} className="rounded-lg border border-border bg-muted/20 px-3 py-2 flex flex-col">
              <div
                className={`grid grid-cols-1 md:grid-cols-[1fr_9rem_10rem_auto] items-center gap-3 ${u.active ? '' : 'opacity-60'}`}>
                <div className="flex flex-col min-w-0">
                  <span className="text-sm font-medium text-foreground truncate">
                    {u.username}{isMe && <span className="text-muted-foreground font-normal"> ({t('users.you')})</span>}
                  </span>
                  <span className="text-xs text-muted-foreground">
                    {u.active ? t('users.active') : t('users.disabled')}
                    {u.must_change_password && <> · {t('users.pendingChange')}</>}
                  </span>
                </div>
                <div className="flex flex-col gap-1.5">
                <select
                  value={u.role}
                  disabled={busy || isMe}
                  aria-label={t('users.role')}
                  onChange={e => patch(u, { role: e.target.value as Role }, t('users.updated', { username: u.username }))}
                  className={selectClass}
                >
                  {ROLES.map(r => <option key={r} value={r}>{t(`role.${r}`)}</option>)}
                </select>
                {u.role === 'analyst' && (
                  <label className="flex items-center gap-1.5 text-xs text-foreground">
                    <input type="checkbox" checked={u.can_share} disabled={busy} className="h-3.5 w-3.5 shrink-0"
                      aria-label={`${t('users.canShare')} — ${u.username}`}
                      onChange={e => patch(u, { can_share: e.target.checked }, t('users.updated', { username: u.username }))} />
                    {t('users.canShare')}
                  </label>
                )}
                {u.role === 'analyst' && (
                  <label className="flex items-center gap-1.5 text-xs text-foreground" title={t('users.checkAllHelp')}>
                    <input type="checkbox" checked={u.check_all} disabled={busy} className="h-3.5 w-3.5 shrink-0"
                      aria-label={`${t('users.checkAll')} — ${u.username}`}
                      onChange={e => patch(u, { check_all: e.target.checked }, t('users.updated', { username: u.username }))} />
                    {t('users.checkAll')}
                  </label>
                )}
                </div>
                <span className="text-xs text-muted-foreground">
                  {u.last_login ? formatTimestamp(u.last_login, locale) : t('users.never')}
                </span>
                <div className="flex items-center gap-1 justify-end">
                  {u.quota ? (
                    <Button variant="ghost" size="sm" onClick={() => setQuotaOpen(o => (o === u.id ? null : u.id))}
                      aria-expanded={quotaOpen === u.id} aria-label={`${t('quota.title')} — ${tn('quota.available', u.quota.available)}`}
                      title={`${t('quota.title')} — ${tn('quota.available', u.quota.available)}`}
                      className={`h-9 min-w-16 gap-1 px-2 ${quotaOpen === u.id ? 'bg-muted/60' : ''} ${u.quota.available ? '' : 'text-amber-600 dark:text-amber-400'}`}>
                      <Coins className="h-4 w-4" />
                      <span className="text-xs tabular-nums">{u.quota.available}</span>
                    </Button>
                  ) : (
                    <span className="inline-flex h-9 min-w-16 items-center justify-center gap-1 text-xs text-muted-foreground"
                      title={`${t('quota.title')} — ${t(u.role === 'admin' ? 'quota.unlimited' : 'quota.notApplicable')}`}>
                      <Coins className="h-4 w-4" aria-hidden />{u.role === 'admin' ? '∞' : '—'}
                    </span>
                  )}
                  <Button variant="ghost" size="sm" onClick={() => setTokensOpen(o => (o === u.id ? null : u.id))}
                    aria-expanded={tokensOpen === u.id}
                    title={t('tokens.title')} className={`h-9 gap-1 px-2 ${tokensOpen === u.id ? 'bg-muted/60' : ''}`}>
                    <KeySquare className="h-4 w-4" />
                    <span className="text-xs tabular-nums">{u.api_tokens}</span>
                  </Button>
                  <Button variant="ghost" size="icon" disabled={busy} onClick={() => resetPassword(u)}
                    title={t('users.resetPassword')} aria-label={t('users.resetPassword')} className="h-9 w-9">
                    <KeyRound className="h-4 w-4" />
                  </Button>
                  <Button variant="ghost" size="icon" disabled={busy || isMe}
                    onClick={() => patch(u, { active: !u.active }, t('users.updated', { username: u.username }))}
                    title={u.active ? t('users.disable') : t('users.enable')}
                    aria-label={u.active ? t('users.disable') : t('users.enable')} className="h-9 w-9">
                    <Power className="h-4 w-4" />
                  </Button>
                  <Button variant="ghost" size="icon" disabled={busy || isMe} onClick={() => remove(u)}
                    title={t('users.delete')} aria-label={t('users.delete')} className="h-9 w-9 hover:text-red-400">
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>
              </div>
              {quotaOpen === u.id && u.quota && (
                <UserQuotaSection userId={u.id} username={u.username} quota={u.quota} onChange={load} />
              )}
              {tokensOpen === u.id && <TokensSection userId={u.id} username={u.username} onChange={load} />}
              </div>
            )
          })}
        </section>
      )}
    </div>
  )
}
