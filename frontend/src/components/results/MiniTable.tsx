import { useState } from 'react'
import { useI18n } from '@/i18n/useI18n'

/**
 * Compact table for a source card's list (exploits, modules, repositories, samples…):
 * shows the first `max` rows and a button for the rest.
 */
export default function MiniTable({ headers, rows, max = 8, total }: {
  headers: string[]
  rows: { key: string; cells: React.ReactNode[] }[]
  max?: number
  /** Rows the source has beyond those received (the backend caps long lists) */
  total?: number
}) {
  const { t } = useI18n()
  const [all, setAll] = useState(false)
  if (rows.length === 0) return null
  const shown = all ? rows : rows.slice(0, max)
  const hiddenHere = rows.length - shown.length
  const notReceived = Math.max(0, (total ?? rows.length) - rows.length)
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs">
        <thead className="text-muted-foreground">
          <tr className="text-left">
            {headers.map(h => <th key={h} className="py-1 pr-3 font-medium whitespace-nowrap">{h}</th>)}
          </tr>
        </thead>
        <tbody>
          {shown.map(r => (
            <tr key={r.key} className="border-t border-border align-top">
              {r.cells.map((c, i) => <td key={i} className="py-1 pr-3 break-words">{c ?? '—'}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
      {(hiddenHere > 0 || all) && rows.length > max && (
        <button type="button" onClick={() => setAll(a => !a)} className="mt-1 text-xs text-primary hover:underline">
          {all ? t('common.showLess') : t('common.more', { n: hiddenHere })}
        </button>
      )}
      {notReceived > 0 && <p className="text-xs text-muted-foreground mt-1">{t('common.notShown', { n: notReceived })}</p>}
    </div>
  )
}

/** External link in a table cell. */
export function CellLink({ href, children }: { href?: string | null; children: React.ReactNode }) {
  if (!href) return <>{children}</>
  return <a href={href} target="_blank" rel="noreferrer" className="text-primary hover:underline break-all">{children}</a>
}
