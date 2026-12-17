import { useEffect, useState } from 'react'
import { DurationInput } from '@/components/admin/QuotaSettings'
import { Button } from '@/components/ui/button'
import { authErrorText } from '@/i18n/errors'
import { useI18n } from '@/i18n/useI18n'
import { apiJson } from '@/lib/api'
import { toDuration, toHours, type Duration } from '@/lib/quota'

// Admin → Lookups: when the saved result of an earlier lookup is offered before running
// another one (components/PreviousLookupGate.tsx). Stored by backend/app/core/settings.py.

interface Settings {
  /** 0 = never offered */
  notice_hours: number
  fresh_hours: number
}

interface Form { offer: boolean; notice: Duration; fresh: Duration }

const toForm = (s: Settings): Form => ({
  offer: s.notice_hours > 0,
  notice: toDuration(s.notice_hours || 720),
  fresh: toDuration(s.fresh_hours || 1),
})

export default function LookupSettings() {
  const i18n = useI18n()
  const { t } = i18n
  const [form, setForm] = useState<Form | null>(null)
  const [failed, setFailed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)

  useEffect(() => {
    apiJson<Settings>('/settings').then(s => setForm(toForm(s))).catch(() => setFailed(true))
  }, [])

  const notice_hours = form && (form.offer ? toHours(form.notice) : 0)
  const fresh_hours = form && toHours(form.fresh)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (notice_hours == null || fresh_hours == null) return
    setBusy(true)
    setMessage(null)
    try {
      setForm(toForm(await apiJson<Settings>('/settings', 'PUT', { notice_hours, fresh_hours })))
      setMessage({ ok: true, text: t('previous.saved') })
    } catch (err) {
      setMessage({ ok: false, text: authErrorText(i18n, err) })
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="rounded-lg border border-border bg-muted/20 p-4 flex flex-col gap-3">
      <p className="text-xs text-muted-foreground uppercase tracking-wide font-medium">{t('previous.settings')}</p>
      <p className="text-sm text-muted-foreground">{t('previous.settingsHelp')}</p>
      {failed && <p role="alert" className="text-sm text-red-400">{t('previous.loadError')}</p>}
      {form && (
        <form onSubmit={submit} className="flex flex-col items-start gap-3">
          <label className="flex items-center gap-2 text-sm text-foreground">
            <input type="checkbox" checked={form.offer} className="h-4 w-4"
              onChange={e => setForm({ ...form, offer: e.target.checked })} />
            {t('previous.offer')}
          </label>
          {form.offer && (<>
            <div className="flex flex-wrap items-end gap-3">
              <DurationInput label={t('previous.window')} value={form.notice} onChange={notice => setForm({ ...form, notice })} />
              <DurationInput label={t('previous.fresh')} value={form.fresh} onChange={fresh => setForm({ ...form, fresh })} />
            </div>
            <p className="text-xs text-muted-foreground">{t('previous.freshHelp')}</p>
          </>)}
          <Button type="submit" size="sm" disabled={busy || notice_hours == null || fresh_hours == null}>{t('quota.save')}</Button>
        </form>
      )}
      {message && (
        <p role={message.ok ? 'status' : 'alert'} className={`text-xs ${message.ok ? 'text-green-400' : 'text-red-400'}`}>{message.text}</p>
      )}
    </section>
  )
}
