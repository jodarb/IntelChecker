import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, Chips, SourceLink } from './SourceCard'
import { useI18n } from '@/i18n/useI18n'
import type { MessageKey } from '@/i18n/types'
import { fmtDate } from '@/lib/format'
import { useSectorLabel } from '@/hooks/useSectorLabel'

interface Act { published: string; registered: string | null; kinds: string[]; new_name: string | null; link: string }

interface BormeResponse {
  found?: boolean
  exact?: boolean
  query?: string
  candidates?: string[]
  coverage?: { from: string; to: string; issues: number; pending: number }
  name?: string
  registry?: string | null
  sheet?: string | null
  status?: 'extinct' | 'dissolved' | null
  insolvency?: string | null
  incorporated?: string | null
  address?: string | null
  capital?: number | null
  purpose?: string | null
  cnae?: string | null
  cnae_label?: string | null
  sector?: string | null
  acts?: Act[]
  acts_unread?: number
  others?: { name: string; registry: string | null; sheet: string | null; acts: number }[]
  link?: string
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: BormeResponse | null
  score?: number | null
  weight?: CardWeight | null
}

// BORME (company): acts entered in the Spanish company register during the indexed
// period. Directors' names are not shown (private individuals): the issue has them.
export default function BormeCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const sectorLabel = useSectorLabel()
  const found = data?.found === true
  const acts = data?.acts ?? []
  const period = { from: fmtDate(data?.coverage?.from, locale) ?? '', to: fmtDate(data?.coverage?.to, locale) ?? '' }
  return (
    <SourceCard title="BORME (Spain)" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={found}>
      {!found && (
        <>
          <Note>{t('borme.notFound', { q: data?.query ?? '', ...period })}</Note>
          {(data?.candidates ?? []).length > 0 && <Field label={t('reg.candidates')} value={<Chips items={data?.candidates ?? []} />} />}
        </>
      )}
      {(data?.coverage?.pending ?? 0) > 0 && <Note tone="warn">{t('borme.pending', { n: data?.coverage?.pending ?? 0 })}</Note>}
      {found && (
        <>
          {data?.exact === false && <Note tone="warn">{t('reg.byLabel')}</Note>}
          {data?.status && <Note tone="warn">{t(data.status === 'extinct' ? 'borme.extinct' : 'borme.dissolved')}</Note>}
          {data?.insolvency && <Note tone="warn">{t('borme.insolvency', { date: fmtDate(data.insolvency, locale) ?? '' })}</Note>}
          <p className="text-sm font-medium text-foreground">{data?.name}</p>
          <FieldGrid>
            <Field label={t('borme.registry')} value={data?.registry ?? undefined} />
            <Field label={t('borme.sheet')} value={data?.sheet ?? undefined} />
            {data?.incorporated && <Field label={t('reg.created')} value={fmtDate(data.incorporated, locale)} />}
            {data?.capital != null && (
              <Field label={t('borme.capital')} value={new Intl.NumberFormat(locale, { style: 'currency', currency: 'EUR' }).format(data.capital)} />
            )}
            {data?.cnae && <Field label={t('reg.activity')} value={`CNAE ${data.cnae}${data.cnae_label ? ` · ${data.cnae_label}` : ''}`} />}
            {data?.sector && <Field label={t('reg.sector')} value={sectorLabel(data.sector)} />}
          </FieldGrid>
          {data?.address && <Field label={t('reg.office')} value={data.address} />}
          {data?.purpose && <Field label={t('borme.purpose')} value={<span className="font-normal">{data.purpose}</span>} />}
          <Field label={t('borme.acts', period)} value={
            <ul className="flex flex-col gap-1 text-xs font-normal">
              {acts.slice(0, 15).map((a, i) => (
                <li key={i}>
                  <a href={a.link} target="_blank" rel="noreferrer" className="text-primary hover:underline mr-2">{fmtDate(a.published, locale)}</a>
                  {a.kinds.map(k => t(`borme.act.${k}` as MessageKey)).join(' · ') || t('borme.act.other')}
                  {a.new_name ? ` → ${a.new_name}` : ''}
                </li>
              ))}
              {acts.length + (data?.acts_unread ?? 0) > 15 && (
                <li className="text-muted-foreground">{t('common.more', { n: acts.length + (data?.acts_unread ?? 0) - Math.min(acts.length, 15) })}</li>
              )}
            </ul>
          } />
          {(data?.others ?? []).length > 0 && (
            <Field label={t('borme.others')} value={<Chips items={(data?.others ?? []).map(o => [o.name, o.registry].filter(Boolean).join(' · '))} />} />
          )}
        </>
      )}
      {data?.link && <SourceLink href={data.link}>{t('card.viewOn', { source: 'BORME' })}</SourceLink>}
    </SourceCard>
  )
}
