import { useState } from 'react'
import { Check, Loader2, ShieldCheck, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import TagsInput from '@/components/TagsInput'
import { useI18n } from '@/i18n/useI18n'
import { rich } from '@/i18n/rich'
import { authErrorText } from '@/i18n/errors'
import { ApiError, apiJson } from '@/lib/api'

/** Upload settings of a MISP instance, as the backend lists them (never the key). */
export interface MispPush {
  enabled: boolean
  distribution: number
  threat_level: number
  tags: string[]
  allow_publish: boolean
  has_key: boolean
  hint: string
}

/** What the form sends: `key` omitted = keep it, "" = remove it. */
export type MispPushBody = Omit<MispPush, 'has_key' | 'hint'> & { key?: string }

// eslint-disable-next-line react-refresh/only-export-components
export const DEFAULT_PUSH: MispPushBody = { enabled: false, distribution: 0, threat_level: 4, tags: [], allow_publish: false }

// eslint-disable-next-line react-refresh/only-export-components
export const pushBody = (p?: MispPush): MispPushBody => (p ? {
  enabled: p.enabled, distribution: p.distribution, threat_level: p.threat_level, tags: p.tags, allow_publish: p.allow_publish,
} : DEFAULT_PUSH)

interface Permissions {
  user: string | null
  org: string | null
  role: string | null
  can_add: boolean
  can_tag: boolean
  can_publish: boolean
}

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring'
const fieldLabel = 'flex flex-col gap-1 text-xs text-muted-foreground'

export default function MispPushEditor({ instanceId, saved, value, onChange }: {
  instanceId?: string
  saved?: MispPush
  value: MispPushBody
  onChange: (value: MispPushBody) => void
}) {
  const { t } = useI18n()
  const set = (change: Partial<MispPushBody>) => onChange({ ...value, ...change })
  const removing = value.key === ''
  return (
    <fieldset className="flex flex-col gap-3 border-t border-border pt-3">
      <legend className="sr-only">{t('connectors.push')}</legend>
      <span aria-hidden="true" className="text-sm font-medium text-foreground">{t('connectors.push')}</span>
      <label className="flex items-center gap-2 text-sm text-foreground">
        <input type="checkbox" checked={value.enabled} onChange={e => set({ enabled: e.target.checked })} className="h-4 w-4" />
        {t('connectors.pushEnabled')}
      </label>
      <p className="text-xs text-muted-foreground -mt-1">{t('connectors.pushHelp')}</p>
      {value.enabled && (<>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className={`${fieldLabel} md:col-span-2`}>
            <label className={fieldLabel}>
              {t('connectors.pushKey')}
              <Input type="password" value={value.key ?? ''} disabled={removing}
                onChange={e => set({ key: e.target.value || undefined })}
                autoComplete="off" spellCheck={false} className="h-9 font-mono" />
            </label>
            <span>{saved?.has_key && !removing
              ? t('connectors.pushKeyCurrent', { hint: saved.hint || '••••' }) : t('connectors.pushKeyHelp')}</span>
            {saved?.has_key && (
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={removing} onChange={e => set({ key: e.target.checked ? '' : undefined })} />
                {t('connectors.pushKeyRemove')}
              </label>
            )}
          </div>
          <label className={fieldLabel}>
            {t('connectors.pushDistribution')}
            <select value={value.distribution} onChange={e => set({ distribution: Number(e.target.value) })} className={selectClass}>
              {([0, 1, 2, 3] as const).map(d => <option key={d} value={d}>{t(`mispEvent.distribution.${d}`)}</option>)}
            </select>
          </label>
          <label className={fieldLabel}>
            {t('connectors.pushThreatLevel')}
            <select value={value.threat_level} onChange={e => set({ threat_level: Number(e.target.value) })} className={selectClass}>
              {([1, 2, 3, 4] as const).map(l => <option key={l} value={l}>{t(`misp.level.${l}`)}</option>)}
            </select>
          </label>
          <div className={`${fieldLabel} md:col-span-2`}>
            <label htmlFor="push-tags">{t('connectors.pushTags')}</label>
            <TagsInput id="push-tags" value={value.tags} onChange={tags => set({ tags })} />
          </div>
        </div>
        <label className="flex items-center gap-2 text-sm text-foreground">
          <input type="checkbox" checked={value.allow_publish} onChange={e => set({ allow_publish: e.target.checked })} className="h-4 w-4" />
          {t('connectors.pushPublish')}
        </label>
        <p className="text-xs text-muted-foreground -mt-1">{rich(t('connectors.pushPublishHelp'))}</p>
        {instanceId && value.key === undefined
          ? <PermissionCheck instanceId={instanceId} />
          : <p className="text-xs text-muted-foreground">{t('connectors.pushCheckSave')}</p>}
      </>)}
    </fieldset>
  )
}

function PermissionCheck({ instanceId }: { instanceId: string }) {
  const i18n = useI18n()
  const { t } = i18n
  const [state, setState] = useState<{ busy: boolean; result?: Permissions; error?: string }>({ busy: false })
  const check = async () => {
    setState({ busy: true })
    try {
      setState({ busy: false, result: await apiJson<Permissions>(`/connectors/misp/${instanceId}/push/check`, 'POST') })
    } catch (err) {
      setState({ busy: false, error: err instanceof ApiError && err.code === 'MispRejected' ? err.message : authErrorText(i18n, err) })
    }
  }
  const { result } = state
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs">
      <Button type="button" variant="outline" size="sm" disabled={state.busy} onClick={check}
        title={t('connectors.pushCheckTitle')} className="h-8 gap-1.5 px-2.5 text-xs">
        {state.busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
        {t('connectors.pushCheck')}
      </Button>
      {state.error && <span role="alert" className="text-red-400">{state.error}</span>}
      {result && (<>
        {(['add', 'tag', 'publish'] as const).map(p => {
          const ok = result[`can_${p}`]
          return (
            <span key={p} className={`inline-flex items-center gap-1 ${ok ? 'text-green-600 dark:text-green-400' : 'text-amber-600 dark:text-amber-400'}`}>
              {ok ? <Check className="h-3.5 w-3.5" aria-label={t('common.yes')} /> : <X className="h-3.5 w-3.5" aria-label={t('common.no')} />}
              {t(`connectors.pushCan.${p}`)}
            </span>
          )
        })}
        <span className="text-muted-foreground">
          {t('connectors.pushCheckUser', { user: result.user ?? '—', org: result.org ?? '—', role: result.role ?? '—' })}
        </span>
      </>)}
    </div>
  )
}
