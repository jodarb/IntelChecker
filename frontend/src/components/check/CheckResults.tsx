import { useState } from 'react'
import { ChevronDown, ChevronRight, Loader2 } from 'lucide-react'
import { useI18n } from '@/i18n/useI18n'
import { rich } from '@/i18n/rich'
import type { MessageKey } from '@/i18n/types'
import {
  errorText, flagTone, summarize, type CheckGroup, type CheckItem, type CheckResult, type CheckSection, type CheckToolResult,
  type SummaryKey,
} from '@/lib/check'

// The answer of a check: a summary line (in how many tools it was seen, blocked…), then each
// group with one card per tool. Live checks and history entries use it the same way.

/** A tool's card: its answer, or null while it is being asked. */
export interface ToolEntry {
  group_id: string
  group_name: string
  tool_id: string
  tool_name: string
  tool_type: string
  label?: string
  answer: CheckToolResult | null
}

const SUMMARY: SummaryKey[] = ['seen', 'block', 'allow', 'listed', 'none', 'error']

function Badge({ flag }: { flag: string }) {
  const { t } = useI18n()
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium ${flagTone(flag)}`}>
      {t(`check.outcome.${flag}` as MessageKey)}
    </span>
  )
}

export function OutcomeBadges({ outcome }: { outcome: string }) {
  return <span className="inline-flex flex-wrap gap-1">{outcome.split(',').map(f => <Badge key={f} flag={f} />)}</span>
}

export function Summary({ entries }: { entries: ToolEntry[] }) {
  const { t, tn } = useI18n()
  const done = entries.filter(e => e.answer).map(e => e.answer!.outcome)
  const counts = summarize(done)
  const pending = entries.length - done.length
  return (
    <div className="flex flex-wrap items-center gap-2">
      {SUMMARY.filter(k => counts[k]).map(k => (
        <span key={k} className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm ${flagTone(k === 'listed' ? 'listed' : k === 'none' ? 'none' : k)}`}>
          {t(`check.summary.${k}` as MessageKey)} <strong>{tn('check.summary.tools', counts[k])}</strong>
        </span>
      ))}
      {pending > 0 && (
        <span className="inline-flex items-center gap-1.5 text-sm text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin" />{t('check.running')} ({pending})
        </span>
      )}
    </div>
  )
}

export function GroupedResults({ entries, groups }: { entries: ToolEntry[]; groups?: Pick<CheckGroup, 'id' | 'kind'>[] }) {
  const { t } = useI18n()
  const order: string[] = []
  const byGroup = new Map<string, ToolEntry[]>()
  for (const e of entries) {
    if (!byGroup.has(e.group_id)) { byGroup.set(e.group_id, []); order.push(e.group_id) }
    byGroup.get(e.group_id)!.push(e)
  }
  return (
    <div className="flex flex-col gap-6">
      {order.map(id => {
        const list = byGroup.get(id)!
        const kind = groups?.find(g => g.id === id)?.kind
        return (
          <section key={id} className="flex flex-col gap-3">
            <h3 className="flex items-center gap-2 text-base font-semibold text-foreground">
              {list[0].group_name}
              {kind && <span className="text-xs font-normal text-muted-foreground border border-border rounded px-1.5 py-0.5">{t(`check.kind.${kind}` as MessageKey)}</span>}
            </h3>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {list.map(e => <ToolCard key={e.tool_id} entry={e} />)}
            </div>
          </section>
        )
      })}
    </div>
  )
}

function ToolCard({ entry }: { entry: ToolEntry }) {
  const { t, lang } = useI18n()
  const answer = entry.answer
  const result: CheckResult | undefined = answer?.result
  const na = answer?.outcome === 'na'
  return (
    <article className={`rounded-lg border border-border bg-card p-4 flex flex-col gap-3 ${na ? 'opacity-60' : ''}`}>
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="font-semibold text-foreground">{entry.tool_name}</h4>
          {entry.label && entry.label !== entry.tool_name && <p className="text-xs text-muted-foreground">{entry.label}</p>}
        </div>
        {answer ? <OutcomeBadges outcome={answer.outcome} /> : <Badge flag="loading" />}
      </header>
      {!answer && <div className="h-1 rounded bg-muted overflow-hidden"><div className="h-full w-1/3 bg-primary/50 animate-pulse" /></div>}
      {result?.error && (
        <p role={na ? undefined : 'alert'} className={`text-sm ${na ? 'text-muted-foreground' : 'text-orange-600 dark:text-orange-300'}`}>
          {errorText(t, lang, result.error, entry.tool_name)}
        </p>
      )}
      {result?.sections?.map(s => <SectionView key={s.kind} section={s} source={entry.tool_name} />)}
      {result?.queried && <p className="text-xs text-muted-foreground break-all">{t('check.queried', { value: result.queried })}</p>}
    </article>
  )
}

function SectionView({ section: s, source }: { section: CheckSection; source: string }) {
  const { t, tn, lang } = useI18n()
  const [open, setOpen] = useState(s.items.length > 0 && s.items.length <= 5)
  const title = t(`check.sectionKind.${s.kind}` as MessageKey)
  const note = s.note ? t(`check.note.${s.note}` as MessageKey) : null
  return (
    <div className="flex flex-col gap-1.5 border-t border-border/60 pt-2">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        {s.items.length > 0 ? (
          <button type="button" onClick={() => setOpen(o => !o)} aria-expanded={open}
            className="inline-flex items-center gap-1 font-medium text-foreground hover:underline">
            {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}{title}
          </button>
        ) : <span className="font-medium text-foreground pl-5">{title}</span>}
        <span className={s.status === 'found' ? 'text-foreground' : s.status === 'error' ? 'text-orange-600 dark:text-orange-300' : 'text-muted-foreground'}>
          {s.status === 'error' ? errorText(t, lang, s.error, source)
            : s.status === 'found' ? tn('check.count', s.count ?? s.items.length)
            : t(`check.sectionNone.${s.kind}` as MessageKey)}
        </span>
      </div>
      {note && <p className="text-xs text-muted-foreground pl-5">{note}</p>}
      {open && <ItemsTable items={s.items} total={s.count} />}
    </div>
  )
}

function when(value: string | null, locale: string): string {
  if (!value) return ''
  const d = new Date(value)
  return Number.isNaN(d.getTime()) ? value : d.toLocaleString(locale)
}

function ItemsTable({ items, total }: { items: CheckItem[]; total: number | null }) {
  const { t, locale } = useI18n()
  const has = (k: keyof CheckItem) => items.some(i => i[k] != null && i[k] !== '')
  const cols = (['action', 'count', 'first', 'last', 'info'] as const).filter(has)
  return (
    <div className="pl-5 overflow-x-auto">
      <table className="w-full text-xs">
        <thead>
          <tr className="text-left text-muted-foreground">
            <th className="py-1 pr-3 font-medium">{t('check.col.name')}</th>
            {cols.map(c => <th key={c} className="py-1 pr-3 font-medium">{t(`check.col.${c}`)}</th>)}
          </tr>
        </thead>
        <tbody className="divide-y divide-border/50">
          {items.map((i, n) => (
            <tr key={n} className="align-top">
              <td className="py-1 pr-3 text-foreground break-all">{i.name}</td>
              {cols.map(c => (
                <td key={c} className="py-1 pr-3 text-muted-foreground break-words">
                  {c === 'action'
                    ? (i.effect ? <span className="inline-flex items-center gap-1"><Badge flag={i.effect} />{i.action && <span>{i.action}</span>}</span> : i.action)
                    : c === 'first' || c === 'last' ? when(i[c], locale)
                    : i[c]}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {total != null && total > items.length && <p className="text-xs text-muted-foreground mt-1">{rich(t('check.moreItems', { n: items.length }))}</p>}
    </div>
  )
}
