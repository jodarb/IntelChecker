import { useMemo, useState } from 'react'
import { Search } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { useI18n } from '@/i18n/useI18n'
import type { MessageKey } from '@/i18n/types'
import { GROUP_KINDS, type CheckGroup, type GroupChoice } from '@/lib/check'

// Past this many groups a search box helps (an MSSP may have dozens of customers).
const SEARCH_FROM = 8

const pill = (on: boolean) =>
  `rounded-full border px-3 py-1 text-sm ${on ? 'border-primary bg-primary/15 text-foreground' : 'border-border text-muted-foreground hover:text-foreground'}`

export function GroupPicker({ groups, choice, onChange }: {
  groups: CheckGroup[]; choice: GroupChoice; onChange: (c: GroupChoice) => void
}) {
  const { t, tn } = useI18n()
  const [query, setQuery] = useState('')
  const ids = choice.mode === 'pick' ? choice.ids : null
  const q = query.trim().toLowerCase()
  const visible = useMemo(() => groups.filter(g => !q || g.name.toLowerCase().includes(q)
    || (g.description ?? '').toLowerCase().includes(q)), [groups, q])
  const byKind = GROUP_KINDS.map(k => ({ kind: k, groups: visible.filter(g => g.kind === k) })).filter(x => x.groups.length)

  const set = (next: Set<string>) => onChange({ mode: 'pick', ids: next })
  const toggle = (id: string) => {
    const next = new Set(ids ?? [])
    if (next.has(id)) next.delete(id); else next.add(id)
    set(next)
  }
  const setMany = (list: CheckGroup[], on: boolean) => {
    const next = new Set(ids ?? [])
    for (const g of list) { if (on) next.add(g.id); else next.delete(g.id) }
    set(next)
  }

  return (
    <fieldset className="flex flex-col gap-2 text-sm">
      <legend className="sr-only">{t('check.groups')}</legend>
      <div className="flex flex-wrap items-center gap-2">
        <span aria-hidden="true" className="text-xs text-muted-foreground mr-1">{t('check.groups')}:</span>
        <button type="button" aria-pressed={choice.mode === 'all'} onClick={() => onChange({ mode: 'all' })}
          className={pill(choice.mode === 'all')}>
          {tn('check.allGroupsN', groups.length)}
        </button>
        <button type="button" aria-pressed={choice.mode === 'pick'}
          onClick={() => { if (choice.mode !== 'pick') onChange({ mode: 'pick', ids: new Set() }) }}
          className={pill(choice.mode === 'pick')}>
          {t('check.pickGroups')}
        </button>
        {ids && <span className="text-xs text-muted-foreground">{tn('check.pickedN', ids.size, { total: groups.length })}</span>}
      </div>

      {ids && (
        <div className="flex flex-col gap-3 rounded-md border border-border bg-muted/10 p-3">
          <div className="flex flex-wrap items-center gap-2">
            {groups.length >= SEARCH_FROM && (
              <div className="relative flex-1 min-w-48">
                <Search aria-hidden="true" className="absolute left-2 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <label className="sr-only" htmlFor="check-group-search">{t('check.searchGroups')}</label>
                <Input id="check-group-search" value={query} onChange={e => setQuery(e.target.value)}
                  placeholder={t('check.searchGroups')} className="h-8 pl-8" />
              </div>
            )}
            <button type="button" className="text-xs text-primary hover:underline disabled:opacity-50 disabled:no-underline"
              disabled={visible.every(g => ids.has(g.id))} onClick={() => setMany(visible, true)}>
              {t(q ? 'check.selectShown' : 'check.selectAll')}
            </button>
            <button type="button" className="text-xs text-primary hover:underline disabled:opacity-50 disabled:no-underline"
              disabled={!visible.some(g => ids.has(g.id))} onClick={() => setMany(visible, false)}>
              {t(q ? 'check.clearShown' : 'check.clearAll')}
            </button>
          </div>
          {byKind.length === 0 && <p className="text-xs text-muted-foreground">{t('check.noGroupMatch')}</p>}
          {byKind.map(({ kind, groups: list }) => (
            <div key={kind} className="flex flex-col gap-1.5">
              {byKind.length > 1 && (
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <span className="font-medium">{t(`check.kind.${kind}` as MessageKey)}</span>
                  <button type="button" className="text-primary hover:underline"
                    onClick={() => setMany(list, !list.every(g => ids.has(g.id)))}>
                    {t(list.every(g => ids.has(g.id)) ? 'check.clearKind' : 'check.selectKind')}
                  </button>
                </div>
              )}
              <div className="flex flex-wrap gap-2">
                {list.map(g => {
                  const on = ids.has(g.id)
                  return (
                    <label key={g.id} title={g.description || undefined}
                      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 cursor-pointer ${on ? 'border-primary bg-primary/10 text-foreground' : 'border-border text-muted-foreground'}`}>
                      <input type="checkbox" checked={on} onChange={() => toggle(g.id)} className="accent-current" />
                      {g.name}
                    </label>
                  )
                })}
              </div>
            </div>
          ))}
        </div>
      )}
    </fieldset>
  )
}
