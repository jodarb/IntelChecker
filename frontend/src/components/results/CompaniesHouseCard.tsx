import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, Chips, SourceLink } from './SourceCard'
import { useI18n } from '@/i18n/useI18n'
import { fmtDate } from '@/lib/format'
import { countryName } from '@/lib/countries'
import { useSectorLabel } from '@/hooks/useSectorLabel'

interface Activity { code: string; label: string | null; sector: string | null }

interface CompaniesHouseResponse {
  found?: boolean
  exact?: boolean
  query?: string
  candidates?: { number?: string; name?: string; status?: string }[]
  number?: string
  name?: string
  status?: string | null
  company_type?: string | null
  created?: string | null
  ceased?: string | null
  activities?: Activity[]
  sector?: string | null
  address?: { city?: string | null; postcode?: string | null; country?: string | null } | null
  previous_names?: string[]
  insolvency?: boolean
  link?: string
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: CompaniesHouseResponse | null
  score?: number | null
  weight?: CardWeight | null
}

// Companies House (company): the UK register — SIC 2007 activity codes, registered
// office, status. Only UK entities.
export default function CompaniesHouseCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const sectorLabel = useSectorLabel()
  const found = data?.found === true
  return (
    <SourceCard title="Companies House (UK)" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={found}>
      {!found && (
        <>
          <Note>{t('reg.notFound', { q: data?.query ?? '', country: countryName('GB', locale) })}</Note>
          {(data?.candidates ?? []).length > 0 && (
            <Field label={t('reg.candidates')} value={<Chips items={(data?.candidates ?? []).map(c => c.name ?? c.number ?? '')} />} />
          )}
        </>
      )}
      {found && (
        <>
          {data?.exact === false && <Note tone="warn">{t('reg.byLabel')}</Note>}
          <p className="text-sm font-medium text-foreground">{data?.name}</p>
          <FieldGrid>
            <Field label={t('f.registeredAs')} value={data?.number} />
            <Field label={t('reg.status')} value={[data?.status, data?.company_type].filter(Boolean).join(' · ') || undefined} />
            <Field label={t('reg.created')} value={fmtDate(data?.created, locale)} />
            <Field label={t('reg.ceased')} value={fmtDate(data?.ceased, locale)} />
            <Field label={t('reg.office')} value={[data?.address?.city, data?.address?.postcode, data?.address?.country].filter(Boolean).join(', ') || undefined} />
            <Field label={t('reg.sector')} value={data?.sector ? sectorLabel(data.sector) : undefined} />
            <Field label={t('reg.previousNames')} value={(data?.previous_names ?? []).join(' · ') || undefined} />
          </FieldGrid>
          {(data?.activities ?? []).length > 0 && (
            <Field label={t('reg.activity')} value={
              <ul className="flex flex-col gap-0.5 text-sm">
                {(data?.activities ?? []).map(a => <li key={a.code}>SIC {a.code}{a.label ? ` · ${a.label}` : ''}</li>)}
              </ul>
            } />
          )}
          {data?.insolvency && <Note tone="warn">{t('reg.insolvency')}</Note>}
        </>
      )}
      {data?.link && <SourceLink href={data.link}>{t('card.viewOn', { source: 'Companies House' })}</SourceLink>}
    </SourceCard>
  )
}
