import { useEffect, useState } from 'react'
import { Coins } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { QuotaDetails } from '@/components/QuotaInfo'
import type { Quota, QuotaPolicy } from '@/hooks/useQuota'
import { authErrorText } from '@/i18n/errors'
import { rich } from '@/i18n/rich'
import { useI18n } from '@/i18n/useI18n'
import { apiJson } from '@/lib/api'
import {
  fromForm, MAX_HOURS, MAX_TOKENS, settingsText, toForm, toInt,
  type Duration, type DurationUnit, type QuotaForm,
} from '@/lib/quota'

// Users page: the general lookup token settings, and those of one user.

const selectClass =
  'h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50'
const fieldLabel = 'flex flex-col gap-1 text-xs text-muted-foreground'

export function DurationInput({ label, value, onChange }: { label: string; value: Duration; onChange: (d: Duration) => void }) {
  const { t } = useI18n()
  return (
    <div className={fieldLabel}>
      <span aria-hidden>{label}</span>
      <div className="flex gap-1">
        <Input type="number" min={1} max={value.unit === 'days' ? MAX_HOURS / 24 : MAX_HOURS} step={1} required
          value={value.n} aria-label={label} onChange={e => onChange({ ...value, n: e.target.value })} className="h-9 w-20" />
        <select value={value.unit} aria-label={`${label} — ${t('quota.unit')}`}
          onChange={e => onChange({ ...value, unit: e.target.value as DurationUnit })} className={selectClass}>
          <option value="hours">{t('quota.unit.hours')}</option>
          <option value="days">{t('quota.unit.days')}</option>
        </select>
      </div>
    </div>
  )
}

function QuotaFields({ value, onChange }: { value: QuotaForm; onChange: (f: QuotaForm) => void }) {
  const { t } = useI18n()
  return (
    <>
      <label className={fieldLabel}>
        {t('quota.amount')}
        <Input type="number" min={0} max={MAX_TOKENS} step={1} required value={value.amount}
          onChange={e => onChange({ ...value, amount: e.target.value })} className="h-9 w-24" />
      </label>
      <DurationInput label={t('quota.period')} value={value.period} onChange={period => onChange({ ...value, period })} />
      <label className="flex h-9 items-center gap-2 text-sm text-foreground">
        <input type="checkbox" checked={value.carries} className="h-4 w-4"
          onChange={e => onChange({ ...value, carries: e.target.checked })} />
        {t('quota.carries')}
      </label>
      {value.carries && <DurationInput label={t('quota.carryFor')} value={value.carry} onChange={carry => onChange({ ...value, carry })} />}
    </>
  )
}

/** Runs a request and keeps its outcome as a message under the form. */
function useSave() {
  const i18n = useI18n()
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)
  const save = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true)
    setMessage(null)
    try {
      await fn()
      setMessage({ ok: true, text: ok })
      return true
    } catch (err) {
      setMessage({ ok: false, text: authErrorText(i18n, err) })
      return false
    } finally {
      setBusy(false)
    }
  }
  const status = message && (
    <p role={message.ok ? 'status' : 'alert'} className={`text-xs ${message.ok ? 'text-green-400' : 'text-red-400'}`}>{message.text}</p>
  )
  return { busy, save, status }
}

/** The settings every analyst has unless given their own. */
export function QuotaPolicySection({ onSaved }: { onSaved: (p: QuotaPolicy) => void }) {
  const { t } = useI18n()
  const [form, setForm] = useState<QuotaForm | null>(null)
  const [reward, setReward] = useState('')
  const [failed, setFailed] = useState(false)
  const { busy, save, status } = useSave()

  useEffect(() => {
    apiJson<QuotaPolicy>('/quota/policy')
      .then(p => { setForm(toForm(p)); setReward(String(p.share_reward)) })
      .catch(() => setFailed(true))
  }, [])

  const settings = form && fromForm(form)
  const share_reward = toInt(reward, 0, MAX_TOKENS)
  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!settings || share_reward == null) return
    void save(async () => onSaved(await apiJson<QuotaPolicy>('/quota/policy', 'PUT', { ...settings, share_reward })), t('quota.saved'))
  }

  return (
    <section className="rounded-lg border border-border bg-muted/20 p-4 flex flex-col gap-3">
      <p className="text-xs text-muted-foreground uppercase tracking-wide font-medium">{t('quota.title')}</p>
      <p className="text-sm text-muted-foreground">{rich(t('quota.help'))}</p>
      {failed && <p role="alert" className="text-sm text-red-400">{t('quota.loadError')}</p>}
      {form && (
        <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
          <QuotaFields value={form} onChange={setForm} />
          <label className={fieldLabel}>
            {t('quota.rewardField')}
            <Input type="number" min={0} max={MAX_TOKENS} step={1} required value={reward}
              onChange={e => setReward(e.target.value)} className="h-9 w-24" />
          </label>
          <Button type="submit" size="sm" disabled={busy || !settings || share_reward == null}>{t('quota.save')}</Button>
        </form>
      )}
      {status}
    </section>
  )
}

/** One analyst: balance, settings of their own, and extra tokens. */
export function UserQuotaSection({ userId, username, quota, onChange }: {
  userId: number
  username: string
  quota: Quota
  onChange: () => void
}) {
  const { t, tn } = useI18n()
  const [form, setForm] = useState<QuotaForm>(() => toForm(quota))
  const [extra, setExtra] = useState('')
  const { busy, save, status } = useSave()
  const path = `/users/${userId}/quota`

  const settings = fromForm(form)
  const amount = toInt(extra, 1, MAX_TOKENS)

  const saveOwn = async (e: React.FormEvent) => {
    e.preventDefault()
    if (settings && await save(() => apiJson(path, 'PUT', settings), t('users.updated', { username }))) onChange()
  }
  const reset = async () => {
    if (await save(async () => setForm(toForm(await apiJson<Quota>(path, 'DELETE'))), t('users.updated', { username }))) onChange()
  }
  const grant = async (e: React.FormEvent) => {
    e.preventDefault()
    if (amount == null) return
    if (await save(() => apiJson(`${path}/grant`, 'POST', { amount }), tn('quota.granted', amount, { username }))) {
      setExtra('')
      onChange()
    }
  }

  return (
    <div className="flex flex-col gap-4 border-t border-border/60 pt-3 mt-2">
      <QuotaDetails quota={quota} />
      <form onSubmit={saveOwn} className="flex flex-col gap-2">
        <p className="text-xs text-muted-foreground">
          {t(quota.custom ? 'quota.ownInUse' : 'quota.generalInUse', { settings: settingsText(quota, t, tn) })}
        </p>
        <div className="flex flex-wrap items-end gap-3">
          <QuotaFields value={form} onChange={setForm} />
          <Button type="submit" size="sm" variant="outline" disabled={busy || !settings}>{t('quota.saveOwn')}</Button>
          {quota.custom && (
            <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={reset}>{t('quota.useGeneral')}</Button>
          )}
        </div>
      </form>
      <form onSubmit={grant} className="flex flex-wrap items-end gap-3">
        <label className={fieldLabel}>
          {t('quota.grantField')}
          <Input type="number" min={1} max={MAX_TOKENS} step={1} required value={extra}
            onChange={e => setExtra(e.target.value)} className="h-9 w-24" />
        </label>
        <Button type="submit" size="sm" variant="outline" disabled={busy || amount == null} className="gap-1.5">
          <Coins className="h-4 w-4" /> {t('quota.grant')}
        </Button>
      </form>
      {status}
    </div>
  )
}
