import { useEffect, useMemo, useRef, useState } from 'react'
import { X, Paperclip, Upload, Play, Square, Download, RotateCcw, ExternalLink, Loader2, AlertCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n/useI18n'
import { rich } from '@/i18n/rich'
import { apiJson, ApiError } from '@/lib/api'
import { parseBulk, MAX_BULK, type ArtifactType } from '@/lib/detect'
import { downloadCsv } from '@/lib/export'
import { riskColor, knowledgeColor } from '@/lib/scoreColors'
import { QUADRANT_META, quadrantLabel } from '@/quadrants'
import type { Quadrant } from '@/verdictEngine'
import { useEngineToggles } from '@/hooks/useEngineToggles'
import type { StatusMap } from '@/hooks/useEngines'
import { useQuota } from '@/hooks/useQuota'
import { useMispUpload } from '@/hooks/useMispUpload'
import { mispEventUrl } from '@/lib/mispEvent'
import { cn } from '@/lib/utils'

// Bulk lookup from the home page: paste (or drop a .txt with) one artifact per line,
// the type of each is detected (lib/detect.ts) and every artifact goes through
// POST /lookup — the same sources and verdict as the results page, saved to History
// — a few at a time so the sources' rate limits aren't hit all at once.

const CONCURRENCY = 3
const MAX_FILE_BYTES = 1024 * 1024

interface LookupAnswer {
  history_id: number | null
  risk: number | null
  knowledge: number | null
  quadrant: Quadrant | null
  responded: number
  queried: number
}

interface Row {
  indicator: string
  type: ArtifactType
  status: 'pending' | 'running' | 'done' | 'error' | 'cancelled' | 'noTokens'
  answer?: LookupAnswer
  error?: string
}

export default function BulkLookupModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t, tn } = useI18n()
  const { disabled } = useEngineToggles()
  const canUpload = useMispUpload()
  const { quota, refresh: refreshQuota } = useQuota()
  const [text, setText] = useState('')
  const [fileError, setFileError] = useState<string | null>(null)
  const [dragging, setDragging] = useState(false)
  const [rows, setRows] = useState<Row[] | null>(null)
  const [running, setRunning] = useState(false)
  const ctrlRef = useRef<AbortController | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)

  const lines = useMemo(() => parseBulk(text), [text])
  const valid = useMemo(() => lines.filter(l => l.detected && !l.duplicate), [lines])
  const unknown = lines.filter(l => !l.detected).length
  const duplicates = lines.filter(l => l.duplicate).length
  const toRun = valid.slice(0, MAX_BULK)

  const close = () => {
    ctrlRef.current?.abort()
    onClose()
  }

  useEffect(() => {
    if (!open || running) return
    const handler = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [open, running, onClose])

  // Stop the queue if the page goes away mid-run.
  useEffect(() => () => ctrlRef.current?.abort(), [])

  if (!open) return null

  const addFiles = async (files: FileList | null) => {
    setFileError(null)
    for (const file of Array.from(files ?? [])) {
      const isText = file.type.startsWith('text/') || /\.(txt|csv|log|ioc)$/i.test(file.name)
      if (!isText) { setFileError(t('bulk.notText', { name: file.name })); continue }
      if (file.size > MAX_FILE_BYTES) { setFileError(t('bulk.tooLarge', { name: file.name })); continue }
      const content = (await file.text()).replace(/^\uFEFF/, '')
      setText(prev => (prev.trim() ? `${prev.replace(/\s+$/, '')}\n${content}` : content))
    }
  }

  const start = async () => {
    const queue: Row[] = toRun.map(l => ({ ...l.detected!, status: 'pending' }))
    setRows(queue)
    setRunning(true)
    const ctrl = new AbortController()
    ctrlRef.current = ctrl
    const update = (i: number, patch: Partial<Row>) =>
      setRows(prev => prev && prev.map((r, j) => (j === i ? { ...r, ...patch } : r)))
    // The browser remembers switched-off sources even after an admin deletes them, and
    // POST /lookup refuses unknown ids: send only those that exist right now.
    const status = await apiJson<StatusMap>('/engines/status').catch(() => null)
    const exclude = [...disabled].filter(id => !status || id in status)

    let next = 0
    let noTokens = false   // the first refusal stops the queue
    const worker = async () => {
      while (!ctrl.signal.aborted && !noTokens && next < queue.length) {
        const i = next++
        update(i, { status: 'running' })
        try {
          const answer = await apiJson<LookupAnswer>('/lookup', 'POST', {
            indicator: queue[i].indicator, type: queue[i].type, exclude,
          })
          if (!ctrl.signal.aborted) update(i, { status: 'done', answer })
        } catch (err) {
          if (ctrl.signal.aborted) break
          if (err instanceof ApiError && err.code === 'NoTokensLeft') {
            noTokens = true
            update(i, { status: 'noTokens' })
            break
          }
          update(i, { status: 'error', error: err instanceof ApiError ? err.message : t('common.backendDown') })
        } finally {
          refreshQuota()
        }
      }
    }
    await Promise.all(Array.from({ length: CONCURRENCY }, worker))
    if (ctrl.signal.aborted || noTokens) {
      const status = ctrl.signal.aborted ? 'cancelled' : 'noTokens'
      setRows(prev => prev && prev.map(r => (r.status === 'pending' || r.status === 'running' ? { ...r, status } : r)))
    }
    setRunning(false)
  }

  const stop = () => ctrlRef.current?.abort()

  const exportCsv = () => {
    if (!rows) return
    downloadCsv(`intelchecker_bulk_${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}`,
      ['indicator', 'type', 'risk', 'knowledge', 'quadrant', 'responded', 'queried', 'status', 'error', 'history_id'],
      rows.map(r => [
        r.indicator, r.type,
        r.answer?.risk == null ? '' : String(r.answer.risk),
        r.answer?.knowledge == null ? '' : String(r.answer.knowledge),
        r.answer?.quadrant ?? '',
        r.answer ? String(r.answer.responded) : '',
        r.answer ? String(r.answer.queried) : '',
        r.status, r.error ?? '',
        r.answer?.history_id == null ? '' : String(r.answer.history_id),
      ]))
  }

  const savedIds = rows?.flatMap(r => r.answer?.history_id ?? []) ?? []
  const done = rows?.filter(r => r.status === 'done' || r.status === 'error').length ?? 0

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm"
      onClick={() => { if (!rows) close() }}>
      <div role="dialog" aria-modal="true" aria-label={t('bulk.title')}
        className="relative w-full max-w-4xl mx-4 rounded-lg border border-border bg-background shadow-2xl overflow-hidden flex flex-col max-h-[90vh]"
        onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between px-4 py-3 border-b border-border bg-muted/40 shrink-0">
          <span className="text-sm font-semibold text-foreground">{t('bulk.title')}</span>
          <button onClick={close} aria-label={t('common.close')}
            className="p-1 rounded hover:bg-muted/60 text-muted-foreground hover:text-foreground transition-colors">
            <X className="h-4 w-4" />
          </button>
        </div>

        {!rows ? (
          <div className="flex flex-col gap-3 p-4 overflow-y-auto">
            <p className="text-xs text-muted-foreground">{rich(t('bulk.intro'))}</p>

            <div className={cn('relative rounded-md border transition-colors',
                dragging ? 'border-primary ring-2 ring-primary/40' : 'border-input')}
              onDragOver={e => { e.preventDefault(); setDragging(true) }}
              onDragLeave={() => setDragging(false)}
              onDrop={e => { e.preventDefault(); setDragging(false); void addFiles(e.dataTransfer.files) }}>
              <textarea value={text} onChange={e => setText(e.target.value)} autoFocus spellCheck={false}
                placeholder={t('bulk.placeholder')}
                className="block w-full h-64 resize-y bg-background px-3 py-2 font-mono text-xs leading-5 text-foreground placeholder:text-muted-foreground/60 rounded-md focus-visible:outline-none" />
              {dragging && (
                <div className="pointer-events-none absolute inset-0 flex items-center justify-center gap-2 rounded-md bg-background/85 text-sm font-medium text-primary">
                  <Upload className="h-4 w-4" />{t('bulk.drop')}
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input ref={fileInput} type="file" accept=".txt,.csv,.log,.ioc,text/plain" multiple hidden
                onChange={e => { void addFiles(e.target.files); e.target.value = '' }} />
              <Button type="button" variant="outline" size="sm" onClick={() => fileInput.current?.click()}>
                <Paperclip className="h-3.5 w-3.5" />{t('bulk.attach')}
              </Button>
              {text && (
                <Button type="button" variant="ghost" size="sm" onClick={() => { setText(''); setFileError(null) }}>
                  {t('bulk.clear')}
                </Button>
              )}
              <span className="ml-auto text-xs text-muted-foreground tabular-nums">
                {tn('bulk.detected', valid.length)}
                {unknown > 0 && <span className="text-red-400"> · {tn('bulk.unknown', unknown)}</span>}
                {duplicates > 0 && <> · {tn('bulk.duplicates', duplicates)}</>}
              </span>
            </div>
            {fileError && <p className="text-xs text-red-400">{fileError}</p>}
            {valid.length > MAX_BULK && <p className="text-xs text-amber-400">{t('bulk.tooMany', { max: MAX_BULK })}</p>}

            {lines.length > 0 && (
              <div className="max-h-56 overflow-y-auto rounded-md border border-border">
                <table className="w-full text-xs">
                  <tbody>
                    {lines.map(l => (
                      <tr key={l.line} className="border-b border-border/50 last:border-0">
                        <td className="w-12 px-2 py-1 text-right text-muted-foreground/70 tabular-nums" title={t('bulk.line')}>{l.line}</td>
                        <td className={cn('px-2 py-1 font-mono break-all', (!l.detected || l.duplicate) && 'text-muted-foreground line-through decoration-muted-foreground/40')}>
                          {l.detected?.indicator ?? l.raw}
                        </td>
                        <td className="w-48 px-2 py-1 text-right whitespace-nowrap">
                          {!l.detected
                            ? <span className="text-red-400">{t('bulk.notRecognised')}</span>
                            : l.duplicate
                              ? <span className="text-muted-foreground">{t('bulk.duplicate')}</span>
                              : <TypeChip type={l.detected.type} />}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <p className="text-[0.7rem] text-muted-foreground">{t('bulk.quota')}</p>
            {quota && toRun.length > 0 && (toRun.length > quota.available
              ? <p className="text-xs text-amber-600 dark:text-amber-400">{t('bulk.notEnough', { available: quota.available, n: toRun.length })}</p>
              : <p className="text-xs text-muted-foreground">{tn('bulk.cost', toRun.length, { available: quota.available })}</p>)}
            <Button onClick={start} disabled={toRun.length === 0} className="w-full gap-2">
              <Play className="h-4 w-4" />{tn('bulk.analyze', toRun.length)}
            </Button>
          </div>
        ) : (
          <div className="flex flex-col gap-3 p-4 min-h-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted-foreground tabular-nums">
                {t('bulk.progress', { done, total: rows.length })}
              </span>
              <div className="flex-1 min-w-24 h-1.5 rounded-full bg-muted overflow-hidden">
                <div className="h-full bg-primary transition-all" style={{ width: `${(done / rows.length) * 100}%` }} />
              </div>
              {running ? (
                <Button variant="outline" size="sm" onClick={stop}><Square className="h-3.5 w-3.5" />{t('bulk.cancel')}</Button>
              ) : (<>
                {canUpload && savedIds.length > 0 && (
                  <Button variant="outline" size="sm" asChild>
                    <a href={mispEventUrl(savedIds)} target="_blank" rel="noreferrer"><Upload className="h-3.5 w-3.5" />{tn('mispEvent.openSelected', savedIds.length)}</a>
                  </Button>
                )}
                <Button variant="outline" size="sm" onClick={exportCsv}><Download className="h-3.5 w-3.5" />{t('bulk.exportCsv')}</Button>
                <Button variant="outline" size="sm" onClick={() => setRows(null)}><RotateCcw className="h-3.5 w-3.5" />{t('bulk.newBatch')}</Button>
              </>)}
            </div>
            <div className="overflow-y-auto rounded-md border border-border min-h-0">
              <table className="w-full text-xs">
                <thead className="sticky top-0 bg-muted/90 backdrop-blur text-muted-foreground">
                  <tr className="text-left">
                    <th className="px-2 py-1.5 font-medium">{t('bulk.colIndicator')}</th>
                    <th className="px-2 py-1.5 font-medium">{t('bulk.colType')}</th>
                    <th className="px-2 py-1.5 font-medium text-center">{t('bulk.colRisk')}</th>
                    <th className="px-2 py-1.5 font-medium text-center">{t('bulk.colKnowledge')}</th>
                    <th className="px-2 py-1.5 font-medium">{t('bulk.colVerdict')}</th>
                    <th className="px-2 py-1.5 font-medium text-center">{t('bulk.colSources')}</th>
                    <th className="w-8" />
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r, i) => <ResultRow key={i} row={r} />)}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

function TypeChip({ type }: { type: ArtifactType }) {
  const { t } = useI18n()
  return (
    <span className="inline-flex px-1.5 py-0.5 rounded border border-border text-[0.65rem] font-semibold uppercase tracking-wide text-muted-foreground">
      {t(`typeShort.${type}`)}
    </span>
  )
}

function Score({ value, color }: { value: number | null | undefined; color: (n: number) => string }) {
  if (value == null) return <span className="text-muted-foreground">—</span>
  return <span className="font-semibold tabular-nums" style={{ color: color(value) }}>{value}</span>
}

function ResultRow({ row }: { row: Row }) {
  const { t } = useI18n()
  const a = row.answer
  let verdict
  if (row.status === 'pending') verdict = <span className="text-muted-foreground">{t('bulk.pending')}</span>
  else if (row.status === 'running') verdict = <span className="inline-flex items-center gap-1 text-muted-foreground"><Loader2 className="h-3 w-3 animate-spin" />{t('bulk.running')}</span>
  else if (row.status === 'cancelled') verdict = <span className="text-muted-foreground">{t('bulk.cancelled')}</span>
  else if (row.status === 'noTokens') verdict = <span className="text-amber-600 dark:text-amber-400">{t('bulk.noTokens')}</span>
  else if (row.status === 'error') verdict = <span className="inline-flex items-center gap-1 text-red-400" title={row.error}><AlertCircle className="h-3 w-3" />{t('bulk.failed')}</span>
  else if (a && a.queried === 0) verdict = <span className="text-muted-foreground">{t('bulk.noSources')}</span>
  else if (a?.quadrant) verdict = (
    <span className={cn('inline-flex px-1.5 py-0.5 rounded border text-[0.7rem] font-medium whitespace-nowrap', QUADRANT_META[a.quadrant].className)}>
      {quadrantLabel(a.quadrant, t, row.type)}
    </span>
  )
  else verdict = <span className="text-muted-foreground">—</span>

  return (
    <tr className="border-t border-border/50">
      <td className="px-2 py-1.5 font-mono break-all">{row.indicator}</td>
      <td className="px-2 py-1.5"><TypeChip type={row.type} /></td>
      <td className="px-2 py-1.5 text-center"><Score value={a?.risk} color={riskColor} /></td>
      <td className="px-2 py-1.5 text-center"><Score value={a?.knowledge} color={knowledgeColor} /></td>
      <td className="px-2 py-1.5">{verdict}</td>
      <td className="px-2 py-1.5 text-center tabular-nums text-muted-foreground">{a ? `${a.responded}/${a.queried}` : ''}</td>
      <td className="px-2 py-1.5">
        {a?.history_id != null && (
          <a href={`/history/${a.history_id}`} target="_blank" rel="noreferrer" title={t('bulk.open.detail')}
            className="text-muted-foreground hover:text-foreground">
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        )}
      </td>
    </tr>
  )
}
