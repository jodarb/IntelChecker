import { Plus, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useI18n } from '@/i18n/useI18n'
import { rich } from '@/i18n/rich'

export interface RiskTag {
  tag: string
  score: number
}

const DEFAULT_SCORE = 8
const SCORES = [10, 9, 8, 7, 6, 5, 4, 3, 2, 1]

/** What gets saved: no blank rows, names trimmed. */
// eslint-disable-next-line react-refresh/only-export-components
export function cleanRiskTags(tags: RiskTag[]): RiskTag[] {
  return tags.map(r => ({ ...r, tag: r.tag.trim() })).filter(r => r.tag)
}

/** MISP tags that raise the risk when the matching attribute or its event carries them. */
export default function RiskTagsEditor({ value, onChange, riskWeight }: {
  value: RiskTag[]
  onChange: (tags: RiskTag[]) => void
  riskWeight?: number
}) {
  const { t } = useI18n()
  const update = (i: number, change: Partial<RiskTag>) =>
    onChange(value.map((r, j) => (j === i ? { ...r, ...change } : r)))

  /** A pasted list (one tag per line) fills one row per line. */
  const paste = (i: number, e: React.ClipboardEvent<HTMLInputElement>) => {
    const lines = e.clipboardData.getData('text').split(/\r?\n/).map(l => l.trim()).filter(Boolean)
    if (lines.length < 2) return
    e.preventDefault()
    const { tag, score } = value[i]
    const rows = lines.map(line => ({ tag: line, score }))
    onChange([...value.slice(0, i), ...(tag.trim() ? [value[i]] : []), ...rows, ...value.slice(i + 1)])
  }

  return (
    <fieldset className="flex flex-col gap-2 border-t border-border pt-3">
      <legend className="sr-only">{t('connectors.riskTags')}</legend>
      <span aria-hidden="true" className="text-sm font-medium text-foreground">{t('connectors.riskTags')}</span>
      <p className="text-xs text-muted-foreground">{rich(t('connectors.riskTagsHelp'))}</p>
      {value.map((r, i) => (
        <div key={i} className="flex items-center gap-2">
          <Input value={r.tag} onChange={e => update(i, { tag: e.target.value })} onPaste={e => paste(i, e)}
            maxLength={255} spellCheck={false} autoComplete="off" aria-label={t('connectors.riskTagName')}
            placeholder={'misp-galaxy:threat-actor=*'} className="h-9 min-w-0 flex-1 font-mono" />
          <select value={r.score} onChange={e => update(i, { score: Number(e.target.value) })}
            aria-label={t('connectors.riskTagScore')} title={t('connectors.riskTagScore')}
            className="h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring">
            {SCORES.map(s => <option key={s} value={s}>{t('connectors.riskTagOption', { score: s })}</option>)}
          </select>
          <Button type="button" variant="ghost" size="sm" onClick={() => onChange(value.filter((_, j) => j !== i))}
            aria-label={t('connectors.riskTagRemove')} title={t('connectors.riskTagRemove')} className="h-9 w-9 shrink-0 p-0">
            <X className="h-4 w-4" />
          </Button>
        </div>
      ))}
      <Button type="button" variant="outline" size="sm" className="h-8 w-fit gap-1.5 px-2.5 text-xs"
        onClick={() => onChange([...value, { tag: '', score: DEFAULT_SCORE }])}>
        <Plus className="h-3.5 w-3.5" /> {t('connectors.riskTagAdd')}
      </Button>
      {riskWeight === 0 && value.length > 0 && (
        <p className="text-xs text-amber-600 dark:text-amber-400">{rich(t('connectors.riskTagsNoWeight'))}</p>
      )}
    </fieldset>
  )
}
