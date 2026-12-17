import { useState } from 'react'
import { X } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { useI18n } from '@/i18n/useI18n'

const SUGGESTED = ['tlp:clear', 'tlp:green', 'tlp:amber', 'tlp:amber+strict', 'tlp:red']

export interface ShareTag {
  tag: string
  /** MISP keeps it to itself; a global one travels with the event */
  local: boolean
}

/** Editor of a list of MISP tags, as removable chips with their scope (new ones are
 *  global): Enter (or leaving the field) adds what was typed, and a pasted list adds one
 *  tag per line. */
export default function TagsInput({ id, value, onChange }: {
  id: string
  value: ShareTag[]
  onChange: (tags: ShareTag[]) => void
}) {
  const { t } = useI18n()
  const [text, setText] = useState('')
  const addAll = (tags: string[]) => {
    const seen = new Set(value.map(v => v.tag.toLowerCase()))
    const added = tags.map(tag => tag.trim()).filter(tag => {
      if (!tag || seen.has(tag.toLowerCase())) return false
      seen.add(tag.toLowerCase())
      return true
    })
    if (added.length > 0) onChange([...value, ...added.map(tag => ({ tag, local: false }))])
  }
  const add = () => { setText(''); addAll([text]) }
  return (
    <div className="flex flex-col gap-1.5">
      <Input id={id} value={text} onChange={e => setText(e.target.value)} onBlur={add}
        onPaste={e => {
          const lines = e.clipboardData.getData('text').split(/\r?\n/)
          if (lines.length > 1) { e.preventDefault(); addAll(lines) }
        }}
        list={`${id}-tlp`}
        onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); add() } }}
        maxLength={255} autoComplete="off" spellCheck={false} placeholder={t('mispEvent.tagsPlaceholder')} className="h-9 font-mono" />
      <datalist id={`${id}-tlp`}>{SUGGESTED.map(s => <option key={s} value={s} />)}</datalist>
      {value.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {value.map(({ tag, local }) => (
            <span key={tag} className="inline-flex items-center gap-1.5 rounded-full border border-border bg-muted py-0.5 pl-2.5 pr-2 text-xs text-foreground break-all">
              {tag}
              <select value={local ? 'local' : 'global'} aria-label={t('connectors.shareTagScope', { tag })}
                onChange={e => onChange(value.map(v => (v.tag === tag ? { tag, local: e.target.value === 'local' } : v)))}
                className={`h-6 shrink-0 rounded-md border bg-background px-1 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                  local ? 'border-primary text-foreground font-medium' : 'border-input text-muted-foreground'}`}>
                <option value="global">{t('connectors.shareTagGlobal')}</option>
                <option value="local">{t('connectors.shareTagLocal')}</option>
              </select>
              <button type="button" onClick={() => onChange(value.filter(v => v.tag !== tag))}
                aria-label={t('mispEvent.tagRemove', { tag })} title={t('mispEvent.tagRemove', { tag })}
                className="text-muted-foreground hover:text-foreground"><X className="h-3 w-3" /></button>
            </span>
          ))}
        </div>
      )}
    </div>
  )
}
