import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, SourceLink } from './SourceCard'
import MiniTable, { CellLink } from './MiniTable'
import { useI18n } from '@/i18n/useI18n'
import { fmtDate } from '@/lib/format'

interface Repo {
  full_name?: string | null
  url?: string | null
  description?: string | null
  stars?: number
  forks?: number
  created_at?: string | null
  pushed_at?: string | null
}

interface PocResponse {
  cve?: string
  found?: boolean
  total?: number
  stars?: number
  max_stars?: number
  first_created?: string | null
  repos?: Repo[]
  link?: string | null
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: PocResponse | null
  score?: number | null
  weight?: CardWeight | null
}

// PoC-in-GitHub (CVE): repositories that claim a proof of concept, most starred first.
export default function PocGithubCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const found = data?.found === true
  return (
    <SourceCard title="PoC-in-GitHub" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={found}>
      {!found && <Note>{t('poc.none')}</Note>}
      {found && (
        <>
          <Note tone="warn">{t('poc.found', { n: data?.total ?? 0 })}</Note>
          <Note>{t('poc.caution')}</Note>
          <FieldGrid>
            <Field label={t('poc.firstCreated')} value={fmtDate(data?.first_created, locale)} />
            <Field label={t('poc.totalStars')} value={data?.stars?.toLocaleString(locale)} />
          </FieldGrid>
          <MiniTable
            headers={[t('poc.repo'), '★', t('poc.created'), t('poc.pushed')]}
            total={data?.total}
            rows={(data?.repos ?? []).map((r, i) => ({
              key: r.full_name ?? String(i),
              cells: [
                <span><CellLink href={r.url}><span className="font-mono">{r.full_name}</span></CellLink>
                  {r.description && <span className="block text-muted-foreground">{r.description}</span>}</span>,
                (r.stars ?? 0).toLocaleString(locale), fmtDate(r.created_at, locale), fmtDate(r.pushed_at, locale),
              ],
            }))}
          />
        </>
      )}
      {data?.link && <SourceLink href={data.link}>{t('card.viewOn', { source: 'GitHub' })}</SourceLink>}
    </SourceCard>
  )
}
