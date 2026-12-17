import { useState } from 'react'
import { X } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { useI18n } from '@/i18n/useI18n'

const SUGGESTED = ['tlp:clear', 'tlp:green', 'tlp:amber', 'tlp:amber+strict', 'tlp:red']

/** MISP tags as removable chips; Enter (or leaving the field) adds what was typed. */
export default function TagsInput({ id, value, onChange }: {
  id: string
  value: string[]
  onChange: (tags: string[]) => void
}) {
  const { t } = useI18n()
  const [text, setText] = useState('')
  const add = () => {
    const tag = text.trim()
    setText('')
    if (tag && !value.some(v => v.toLowerCase() === tag.toLowerCase())) onChange([...value, tag])
  }
  return (
    <div className="flex flex-col gap-1.5">
      <Input id={id} value={text} onChange={e => setText(e.target.value)} onBlur={add} list={`${id}-tlp`}
        onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); add() } }}
        maxLength={255} autoComplete="off" spellCheck={false} placeholder={t('mispEvent.tagsPlaceholder')} className="h-9 font-mono" />
      <datalist id={`${id}-tlp`}>{SUGGESTED.map(s => <option key={s} value={s} />)}</datalist>
      {value.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {value.map(tag => (
            <span key={tag} className="inline-flex items-center gap-1 rounded-full border border-border bg-muted px-2 py-0.5 text-xs text-foreground break-all">
              {tag}
              <button type="button" onClick={() => onChange(value.filter(v => v !== tag))}
                aria-label={t('mispEvent.tagRemove', { tag })} title={t('mispEvent.tagRemove', { tag })}
                className="text-muted-foreground hover:text-foreground"><X className="h-3 w-3" /></button>
            </span>
          ))}
        </div>
      )}
    </div>
  )
}
