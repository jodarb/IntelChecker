import { Check, Plus, Trash2, X } from 'lucide-react'
import TagsInput, { type ShareTag } from '@/components/TagsInput'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useI18n } from '@/i18n/useI18n'
import { rich } from '@/i18n/rich'

// Connectors → Share: the settings only a share destination (a MISP that receives
// events) has, and the result of checking what its API key can do.

/** Tags of which the analyst can choose at most one (exactly one if required) */
export interface ShareTagGroup {
  name: string
  required: boolean
  tags: ShareTag[]
}

export interface ShareSettings {
  distribution: number
  threat_level: number
  /** On every event */
  fixed_tags: ShareTag[]
  /** The analyst chooses among these */
  tags: ShareTag[]
  /** One tag of each, at most */
  tag_groups: ShareTagGroup[]
  /** Every attribute is flagged for detection; otherwise the user decides */
  ids_required: boolean
  allow_publish: boolean
}

export interface SharePermissions {
  user: string | null
  org: string | null
  role: string | null
  can_add: boolean
  can_tag: boolean
  can_publish: boolean
}

export interface ShareCheck {
  busy: boolean
  result?: SharePermissions
  error?: string
}

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring'
const fieldLabel = 'flex flex-col gap-1 text-xs text-muted-foreground'

export function ShareSettingsFields({ value, onChange }: { value: ShareSettings; onChange: (value: ShareSettings) => void }) {
  const { t } = useI18n()
  const set = (change: Partial<ShareSettings>) => onChange({ ...value, ...change })
  // A tag is in one place only (as in the backend): fixed, then the first group that has
  // it, then the optional ones.
  const setTags = (fixed_tags: ShareTag[], tag_groups: ShareTagGroup[], tags: ShareTag[]) => {
    const taken = new Set(fixed_tags.map(x => x.tag.toLowerCase()))
    const free = (list: ShareTag[]) => list.filter(x => !taken.has(x.tag.toLowerCase()))
    const groups = tag_groups.map(g => {
      const own = free(g.tags)
      own.forEach(x => taken.add(x.tag.toLowerCase()))
      return { ...g, tags: own }
    })
    set({ fixed_tags, tag_groups: groups, tags: free(tags) })
  }
  const setGroup = (i: number, change: Partial<ShareTagGroup>) =>
    setTags(value.fixed_tags, value.tag_groups.map((g, j) => (j === i ? { ...g, ...change } : g)), value.tags)
  return (
    <fieldset className="flex flex-col gap-3 border-t border-border pt-3">
      <legend className="sr-only">{t('connectors.shareDefaults')}</legend>
      <span aria-hidden="true" className="text-sm font-medium text-foreground">{t('connectors.shareDefaults')}</span>
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <label className={fieldLabel}>
          {t('mispEvent.distribution')}
          <select value={value.distribution} onChange={e => set({ distribution: Number(e.target.value) })} className={selectClass}>
            {([0, 1, 2, 3] as const).map(d => <option key={d} value={d}>{t(`mispEvent.distribution.${d}`)}</option>)}
          </select>
          <span>{t('connectors.shareDistributionHelp')}</span>
        </label>
        <label className={fieldLabel}>
          {t('mispEvent.threatLevel')}
          <select value={value.threat_level} onChange={e => set({ threat_level: Number(e.target.value) })} className={selectClass}>
            {([1, 2, 3, 4] as const).map(l => <option key={l} value={l}>{t(`misp.level.${l}`)}</option>)}
          </select>
        </label>
        <label className={`${fieldLabel} md:col-span-2`}>
          {t('connectors.shareIds')}
          <select value={value.ids_required ? 'required' : 'optional'} onChange={e => set({ ids_required: e.target.value === 'required' })} className={selectClass}>
            <option value="optional">{t('connectors.shareIds.optional')}</option>
            <option value="required">{t('connectors.shareIds.required')}</option>
          </select>
          <span>{t(value.ids_required ? 'connectors.shareIdsHelp.required' : 'connectors.shareIdsHelp.optional')}</span>
        </label>
      </div>
      <p className="text-xs text-muted-foreground">{rich(t('connectors.shareTagScopeHelp'))}</p>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="share-fixed-tags" className="text-sm font-medium text-foreground">{t('connectors.shareFixedTags')}</label>
        <p className="text-xs text-muted-foreground">{t('connectors.shareFixedTagsHelp')}</p>
        <TagsInput id="share-fixed-tags" value={value.fixed_tags} onChange={fixed => setTags(fixed, value.tag_groups, value.tags)} />
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="share-tags" className="text-sm font-medium text-foreground">{t('connectors.shareTags')}</label>
        <p className="text-xs text-muted-foreground">{t('connectors.shareTagsHelp')}</p>
        <TagsInput id="share-tags" value={value.tags} onChange={tags => setTags(value.fixed_tags, value.tag_groups, tags)} />
      </div>
      <div className="flex flex-col gap-1.5">
        <span className="text-sm font-medium text-foreground">{t('connectors.shareTagGroups')}</span>
        <p className="text-xs text-muted-foreground">{t('connectors.shareTagGroupsHelp')}</p>
        {value.tag_groups.map((g, i) => (
          <div key={i} role="group" aria-label={g.name || t('connectors.shareTagGroupUnnamed', { n: i + 1 })}
            className="flex flex-col gap-2 rounded-md border border-border bg-muted/10 p-2.5">
            <div className="flex flex-wrap items-center gap-3">
              <Input value={g.name} onChange={e => setGroup(i, { name: e.target.value })} maxLength={64} required
                placeholder={t('connectors.shareTagGroupName')} aria-label={t('connectors.shareTagGroupName')} className="h-8 max-w-xs" />
              <label className="flex items-center gap-2 text-xs text-foreground">
                <input type="checkbox" checked={g.required} onChange={e => setGroup(i, { required: e.target.checked })} className="h-4 w-4" />
                {t('connectors.shareTagGroupRequired')}
              </label>
              <Button type="button" variant="ghost" size="sm" className="ml-auto h-8 gap-1 text-xs"
                onClick={() => set({ tag_groups: value.tag_groups.filter((_, j) => j !== i) })}>
                <Trash2 className="h-3.5 w-3.5" />{t('connectors.shareTagGroupRemove')}
              </Button>
            </div>
            <TagsInput id={`share-group-${i}`} value={g.tags} onChange={tags => setGroup(i, { tags })} />
            {g.tags.length < 2 && <p className="text-xs text-amber-600 dark:text-amber-400">{t('connectors.shareTagGroupTooFew')}</p>}
          </div>
        ))}
        <Button type="button" variant="outline" size="sm" className="h-8 gap-1 self-start text-xs"
          onClick={() => set({ tag_groups: [...value.tag_groups, { name: '', required: false, tags: [] }] })}>
          <Plus className="h-3.5 w-3.5" />{t('connectors.shareTagGroupAdd')}
        </Button>
      </div>
      <label className="flex items-center gap-2 text-sm text-foreground">
        <input type="checkbox" checked={value.allow_publish} onChange={e => set({ allow_publish: e.target.checked })} className="h-4 w-4" />
        {t('connectors.sharePublish')}
      </label>
      <p className="text-xs text-muted-foreground -mt-1">{rich(t('connectors.sharePublishHelp'))}</p>
    </fieldset>
  )
}

export function ShareCheckResult({ check }: { check: ShareCheck }) {
  const { t } = useI18n()
  if (check.error) return <p role="alert" className="text-xs text-red-400">{check.error}</p>
  const { result } = check
  if (!result) return null
  return (
    <div role="status" className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
      {(['add', 'tag', 'publish'] as const).map(p => {
        const ok = result[`can_${p}`]
        return (
          <span key={p} className={`inline-flex items-center gap-1 ${ok ? 'text-green-600 dark:text-green-400' : 'text-amber-600 dark:text-amber-400'}`}>
            {ok ? <Check className="h-3.5 w-3.5" aria-label={t('common.yes')} /> : <X className="h-3.5 w-3.5" aria-label={t('common.no')} />}
            {t(`connectors.shareCan.${p}`)}
          </span>
        )
      })}
      <span className="text-muted-foreground">
        {t('connectors.shareCheckUser', { user: result.user ?? '—', org: result.org ?? '—', role: result.role ?? '—' })}
      </span>
    </div>
  )
}
