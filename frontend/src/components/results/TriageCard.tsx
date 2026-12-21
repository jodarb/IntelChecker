import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, Chips, SourceLink } from './SourceCard'
import MiniTable, { CellLink } from './MiniTable'
import { useI18n } from '@/i18n/useI18n'
import { fmtDate } from '@/lib/format'

interface Sample {
  id?: string
  kind?: string | null
  filename?: string | null
  url?: string | null
  status?: string | null
  submitted?: string | null
  score?: number | null
  families?: string[]
  link?: string | null
}

interface TriageResponse {
  query?: string
  kind?: 'sample' | 'c2'
  found?: boolean
  total?: number
  more?: boolean
  max_score?: number | null
  families?: string[]
  tags?: string[]
  signatures?: { name: string; score?: number | null }[]
  configs?: { family?: string | null; version?: unknown; botnet?: unknown; c2?: string[] }[]
  c2?: string[]
  samples?: Sample[]
  link?: string | null
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: TriageResponse | null
  score?: number | null
  weight?: CardWeight | null
}

const scoreTone = (s?: number | null) => (typeof s !== 'number' ? '' : s >= 8 ? 'text-red-400' : s >= 6 ? 'text-amber-400' : 'text-green-400')

// Triage sandbox: existing analyses of a file, or the analyses whose extracted malware
// configuration names the IP / domain / URL as a C2.
export default function TriageCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const found = data?.found === true
  const c2 = data?.kind === 'c2'
  const signatures = (data?.signatures ?? []).filter(s => (s.score ?? 0) >= 6)
  return (
    <SourceCard title="Triage" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={found}>
      {!found && <Note>{c2 ? t('triage.noneC2') : t('triage.none')}</Note>}
      {found && (
        <>
          {c2 && <Note tone="warn">{t('triage.c2', { n: `${data?.total ?? 0}${data?.more ? '+' : ''}` })}</Note>}
          {!c2 && <Note>{t('triage.samples', { n: `${data?.total ?? 0}${data?.more ? '+' : ''}` })}</Note>}
          <FieldGrid>
            <Field label={t('triage.maxScore')} value={typeof data?.max_score === 'number'
              ? <span className={scoreTone(data.max_score)}>{data.max_score} / 10</span> : undefined} />
            <Field label={t('triage.families')} value={(data?.families?.length ?? 0) > 0 ? <Chips items={data?.families ?? []} /> : undefined} />
          </FieldGrid>
          {(data?.tags?.length ?? 0) > 0 && <Field label={t('f.tags')} value={<Chips items={data?.tags ?? []} max={15} />} />}
          {signatures.length > 0 && (
            <Field label={t('triage.signatures')} value={<Chips items={signatures.map(s => `${s.name} (${s.score})`)} max={10} />} />
          )}
          {(data?.configs?.length ?? 0) > 0 && (
            <MiniTable
              headers={[t('triage.configFamily'), t('triage.botnet'), t('triage.version'), 'C2']}
              rows={(data?.configs ?? []).map((c, i) => ({
                key: String(i),
                cells: [c.family, c.botnet != null ? String(c.botnet) : null, c.version != null ? String(c.version) : null,
                  <span className="font-mono">{(c.c2 ?? []).slice(0, 5).join(', ')}{(c.c2?.length ?? 0) > 5 ? ` ${t('common.more', { n: (c.c2?.length ?? 0) - 5 })}` : ''}</span>],
              }))}
            />
          )}
          <MiniTable
            headers={[t('triage.sample'), t('triage.score'), t('triage.families'), t('triage.submitted')]}
            rows={(data?.samples ?? []).map((s, i) => ({
              key: s.id ?? String(i),
              cells: [
                <CellLink href={s.link}><span className="font-mono">{s.id}</span></CellLink>,
                typeof s.score === 'number' ? <span className={scoreTone(s.score)}>{s.score}</span> : s.status,
                (s.families ?? []).join(', ') || null,
                fmtDate(s.submitted, locale),
              ],
            }))}
          />
          {(data?.samples?.length ?? 0) > 0 && <p className="text-xs text-muted-foreground">{t('triage.overviewNote')}</p>}
        </>
      )}
      {data?.link && <SourceLink href={data.link}>{t('card.viewOn', { source: 'Triage' })}</SourceLink>}
    </SourceCard>
  )
}
