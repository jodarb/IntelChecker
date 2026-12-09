import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, Chips, SourceLink } from './SourceCard'
import { useI18n } from '@/i18n/useI18n'
import { fmtDate } from '@/lib/format'
import { countryName } from '@/lib/countries'
import { useSectorLabel } from '@/hooks/useSectorLabel'

interface AnnuaireResponse {
  found?: boolean
  exact?: boolean
  query?: string
  candidates?: { siren?: string; name?: string; status?: string }[]
  siren?: string
  name?: string
  acronym?: string | null
  status?: 'active' | 'ceased'
  naf?: string | null
  naf_label?: string | null
  sector?: string | null
  category?: string | null
  staff?: string | null
  establishments_open?: number | null
  created?: string | null
  head_office?: { address?: string | null; city?: string | null; country?: string | null } | null
  revenue?: { year: string; amount: number | null } | null
  link?: string
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: AnnuaireResponse | null
  score?: number | null
  weight?: CardWeight | null
}

const HOLDING = /^(64\.20|70\.10)/

// Annuaire des Entreprises (company): the French register (Sirene + RNE) — NAF
// activity code, head office, size. Only French entities.
export default function AnnuaireCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const sectorLabel = useSectorLabel()
  const found = data?.found === true
  const money = (n: number) => new Intl.NumberFormat(locale, { style: 'currency', currency: 'EUR', notation: 'compact' }).format(n)
  return (
    <SourceCard title="Annuaire des Entreprises (FR)" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={found}>
      {!found && (
        <>
          <Note>{t('reg.notFound', { q: data?.query ?? '', country: countryName('FR', locale) })}</Note>
          {(data?.candidates ?? []).length > 0 && (
            <Field label={t('reg.candidates')} value={<Chips items={(data?.candidates ?? []).map(c => c.name ?? c.siren ?? '')} />} />
          )}
        </>
      )}
      {found && (
        <>
          {data?.exact === false && <Note tone="warn">{t('reg.byLabel')}</Note>}
          <p className="text-sm font-medium text-foreground">{data?.name}{data?.acronym ? ` (${data.acronym})` : ''}</p>
          <FieldGrid>
            <Field label="SIREN" value={data?.siren} />
            <Field label={t('reg.status')} value={data?.status === 'ceased' ? t('reg.ceased') : data?.status === 'active' ? t('reg.active') : undefined} />
            <Field label={t('reg.activity')} value={data?.naf ? `NAF ${data.naf}${data.naf_label ? ` · ${data.naf_label}` : ''}` : undefined} />
            <Field label={t('reg.sector')} value={data?.sector ? sectorLabel(data.sector) : undefined} />
            <Field label={t('reg.size')} value={data?.category ?? undefined} />
            <Field label={t('reg.staff')} value={data?.staff ?? undefined} />
            <Field label={t('reg.establishments')} value={data?.establishments_open != null ? String(data.establishments_open) : undefined} />
            <Field label={t('reg.created')} value={fmtDate(data?.created, locale)} />
            <Field label={t('reg.headOffice')} value={data?.head_office?.address ?? data?.head_office?.city ?? undefined} />
            {data?.revenue?.amount != null && (
              <Field label={t('reg.revenue', { year: data.revenue.year })} value={money(data.revenue.amount)} />
            )}
          </FieldGrid>
          {data?.naf && HOLDING.test(data.naf) && <Note>{t('reg.holding')}</Note>}
        </>
      )}
      {data?.link && <SourceLink href={data.link}>{t('card.viewOn', { source: 'Annuaire des Entreprises' })}</SourceLink>}
    </SourceCard>
  )
}
