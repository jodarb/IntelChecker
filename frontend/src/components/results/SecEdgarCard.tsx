import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, Chips, SourceLink } from './SourceCard'
import { useI18n } from '@/i18n/useI18n'
import { fmtDate } from '@/lib/format'
import { countryName } from '@/lib/countries'
import { useSectorLabel } from '@/hooks/useSectorLabel'

interface Candidate { cik: number; name: string; tickers?: string[] }

interface SecEdgarResponse {
  found?: boolean
  exact?: boolean
  query?: string
  candidates?: Candidate[]
  cik?: number
  name?: string
  tickers?: string[]
  exchanges?: string[]
  sic?: string | null
  sic_description?: string | null
  sector?: string | null
  category?: string | null
  incorporation?: string | null
  incorporation_country?: string | null
  address?: { city?: string | null; region?: string | null } | null
  hq_country?: string | null
  former_names?: string[]
  subsidiaries?: { form: string; filed: string | null; document: string | null; countries: Record<string, number> } | null
  link?: string
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: SecEdgarResponse | null
  score?: number | null
  weight?: CardWeight | null
}

// SEC EDGAR (company): the US register of listed companies — SIC industry code,
// incorporation, business address and the subsidiaries exhibit of the annual report.
export default function SecEdgarCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const sectorLabel = useSectorLabel()
  const found = data?.found === true
  const subs = data?.subsidiaries
  const subCountries = Object.entries(subs?.countries ?? {})
  return (
    <SourceCard title="SEC EDGAR" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={found}>
      {!found && (
        <>
          <Note>{t('reg.notFoundSec', { q: data?.query ?? '' })}</Note>
          {(data?.candidates ?? []).length > 0 && (
            <Field label={t('reg.candidates')} value={<Chips items={(data?.candidates ?? []).map(c => c.name)} />} />
          )}
        </>
      )}
      {found && (
        <>
          {data?.exact === false && <Note tone="warn">{t('reg.byLabel')}</Note>}
          <p className="text-sm font-medium text-foreground">{data?.name}</p>
          <FieldGrid>
            <Field label="CIK" value={data?.cik != null ? String(data.cik) : undefined} />
            <Field label={t('f.tickers')} value={[...(data?.tickers ?? [])].join(', ') || undefined} />
            <Field label={t('sec.exchanges')} value={(data?.exchanges ?? []).join(', ') || undefined} />
            <Field label={t('reg.activity')} value={data?.sic ? `SIC ${data.sic}${data.sic_description ? ` · ${data.sic_description}` : ''}` : undefined} />
            <Field label={t('reg.sector')} value={data?.sector ? sectorLabel(data.sector) : undefined} />
            <Field label={t('sec.incorporated')} value={data?.incorporation ?? undefined} />
            <Field label={t('sec.business')} value={[data?.address?.city, data?.hq_country ? countryName(data.hq_country, locale) : data?.address?.region].filter(Boolean).join(', ') || undefined} />
            <Field label={t('sec.category')} value={data?.category ?? undefined} />
            <Field label={t('reg.previousNames')} value={(data?.former_names ?? []).join(' · ') || undefined} />
          </FieldGrid>
          {subs && subCountries.length > 0 && (
            <Field
              label={t('sec.subsidiaries', { form: subs.form, date: fmtDate(subs.filed, locale) ?? '' })}
              value={<Chips items={subCountries.map(([c, n]) => `${countryName(c, locale)} (${n})`)} max={20} />}
            />
          )}
          {subs && subCountries.length === 0 && <Note>{t('sec.subsidiariesNone', { form: subs.form, date: fmtDate(subs.filed, locale) ?? '' })}</Note>}
          {subs?.document && <SourceLink href={subs.document}>{t('sec.exhibit')}</SourceLink>}
        </>
      )}
      {data?.link && <SourceLink href={data.link}>{t('card.viewOn', { source: 'SEC EDGAR' })}</SourceLink>}
    </SourceCard>
  )
}
