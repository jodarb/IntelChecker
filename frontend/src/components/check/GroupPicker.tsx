import { useMemo, useState } from 'react'
import { Check, Circle, Search } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { useI18n } from '@/i18n/useI18n'
import type { MessageKey } from '@/i18n/types'
import { GROUP_KINDS, type CheckGroup, type GroupChoice } from '@/lib/check'

// Past this many groups a search box helps (an MSSP may have dozens of customers).
const SEARCH_FROM = 8

const linkBtn = 'text-xs text-primary hover:underline disabled:opacity-50 disabled:no-underline disabled:cursor-default'

/** Every group listed and checked from the start: a click on a name unchecks it (or checks
 *  it again). "All" is kept as its own mode so groups added later are checked too. */
export function GroupPicker({ groups, choice, onChange }: {
  groups: CheckGroup[]; choice: GroupChoice; onChange: (c: GroupChoice) => void
}) {
  const { t, tn } = useI18n()
  const [query, setQuery] = useState('')
  const on = (id: string) => choice.mode === 'all' || choice.ids.has(id)
  const picked = choice.mode === 'all' ? groups.length : groups.filter(g => choice.ids.has(g.id)).length
  const q = query.trim().toLowerCase()
  const visible = useMemo(() => groups.filter(g => !q || g.name.toLowerCase().includes(q)
    || (g.description ?? '').toLowerCase().includes(q)), [groups, q])
  const byKind = GROUP_KINDS.map(k => ({ kind: k, groups: visible.filter(g => g.kind === k) })).filter(x => x.groups.length)

  const set = (next: Set<string>) =>
    onChange(groups.every(g => next.has(g.id)) ? { mode: 'all' } : { mode: 'pick', ids: next })
  const current = () => new Set(groups.filter(g => on(g.id)).map(g => g.id))
  const toggle = (id: string) => {
    const next = current()
    if (next.has(id)) next.delete(id); else next.add(id)
    set(next)
  }
  const setMany = (list: CheckGroup[], value: boolean) => {
    const next = current()
    for (const g of list) { if (value) next.add(g.id); else next.delete(g.id) }
    set(next)
  }

  return (
    <fieldset className="flex flex-col gap-3 rounded-md border border-border bg-muted/10 p-3 text-sm">
      <legend className="sr-only">{t('check.groups')}</legend>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <span className="text-xs font-medium text-muted-foreground">
          {t('check.groups')} · {tn('check.pickedN', picked, { total: groups.length })}
        </span>
        <button type="button" className={linkBtn} disabled={visible.every(g => on(g.id))} onClick={() => setMany(visible, true)}>
          {t(q ? 'check.selectShown' : 'check.selectAll')}
        </button>
        <button type="button" className={linkBtn} disabled={!visible.some(g => on(g.id))} onClick={() => setMany(visible, false)}>
          {t(q ? 'check.clearShown' : 'check.clearAll')}
        </button>
        {groups.length >= SEARCH_FROM && (
          <div className="relative flex-1 min-w-48">
            <Search aria-hidden="true" className="absolute left-2 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <label className="sr-only" htmlFor="check-group-search">{t('check.searchGroups')}</label>
            <Input id="check-group-search" value={query} onChange={e => setQuery(e.target.value)}
              placeholder={t('check.searchGroups')} className="h-8 pl-8" />
          </div>
        )}
      </div>

      {byKind.length === 0 && <p className="text-xs text-muted-foreground">{t('check.noGroupMatch')}</p>}
      {byKind.map(({ kind, groups: list }) => (
        <div key={kind} className="flex flex-col gap-1.5">
          {byKind.length > 1 && (
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <span className="font-medium">{t(`check.kind.${kind}` as MessageKey)}</span>
              <button type="button" className="text-primary hover:underline"
                onClick={() => setMany(list, !list.every(g => on(g.id)))}>
                {t(list.every(g => on(g.id)) ? 'check.clearKind' : 'check.selectKind')}
              </button>
            </div>
          )}
          <div className="flex flex-wrap gap-2">
            {list.map(g => {
              const checked = on(g.id)
              return (
                <button key={g.id} type="button" role="checkbox" aria-checked={checked} title={g.description || undefined}
                  onClick={() => toggle(g.id)}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 transition-colors ${checked
                    ? 'border-green-500/60 bg-green-500/10 text-foreground hover:bg-green-500/15'
                    : 'border-border text-muted-foreground hover:text-foreground'}`}>
                  {checked
                    ? <Check aria-hidden="true" className="h-4 w-4 text-green-500" strokeWidth={3} />
                    : <Circle aria-hidden="true" className="h-4 w-4 opacity-40" />}
                  {g.name}
                </button>
              )
            })}
          </div>
        </div>
      ))}
      {picked === 0 && <p className="text-xs text-amber-400">{t('check.noneChecked')}</p>}
    </fieldset>
  )
}
