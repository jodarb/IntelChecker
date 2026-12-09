import type { CardWeight } from './WeightBadge'
import { SourceCard, Note } from './SourceCard'
import { useI18n } from '@/i18n/useI18n'
import { countryName } from '@/lib/countries'
import type { LandscapeResponse } from '@/lib/landscape'
import { TierBadge } from '@/components/company/LikelyActors'
import { useSectorLabel } from '@/hooks/useSectorLabel'

interface Props {
  loading: boolean
  error: string | null
  data: LandscapeResponse | null
  score?: number | null
  weight?: CardWeight | null
}

// Threat landscape (company): the source's own result. The report's "Most likely
// actors" block shows the same lists merged with what ties actors to the company.
export default function LandscapeCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, tn, locale } = useI18n()
  const sectorLabel = useSectorLabel()
  const p = data?.profile
  const groups = data?.ransomware ?? []
  const actors = data?.apt ?? []
  return (
    <SourceCard title="Threat landscape" loading={loading} error={error} data={data} score={score} weight={weight}
      hasResult={groups.length + actors.length > 0}>
      <Note>{t('ls.card.profile', { sector: sectorLabel(p?.sector), country: p?.country ? countryName(p.country, locale) : t('ls.unknown') })}</Note>
      {(p?.sector_source || p?.country_source) && (
        <p className="text-xs text-muted-foreground">
          {[p?.sector_source && t('ls.card.sectorFrom', { source: p.sector_source + (p.sector_from ? ` · ${p.sector_from}` : '') }),
            p?.country_source && t('ls.card.countryFrom', { source: p.country_source })].filter(Boolean).join(' · ')}
        </p>
      )}
      {!!p?.presence?.length && (
        <p className="text-xs text-muted-foreground">{t('ls.card.presence', { list: p.presence.map(x => countryName(x.code, locale)).join(', ') })}</p>
      )}
      {data?.found === false && <Note>{t('ls.noProfile')}</Note>}
      {data?.found && (
        <>
          <p className="text-sm text-foreground">{t('ls.card.counts', { r: data.ransomware_total ?? 0, a: data.apt_total ?? 0 })}</p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
            <ul className="flex flex-col gap-1">
              <li className="text-xs uppercase tracking-wide text-muted-foreground">{t('ls.ransomware')}</li>
              {groups.slice(0, 5).map(g => (
                <li key={g.group} className="flex items-center gap-2"><TierBadge tier={g.tier} /><span className="text-foreground">{g.group}</span>
                  <span className="text-xs text-muted-foreground">{tn('ls.r.sectorCountry', g.sector_country)}</span></li>
              ))}
            </ul>
            <ul className="flex flex-col gap-1">
              <li className="text-xs uppercase tracking-wide text-muted-foreground">{t('ls.apt')}</li>
              {actors.slice(0, 5).map(a => (
                <li key={a.name} className="flex items-center gap-2"><TierBadge tier={a.tier} /><span className="text-foreground">{a.name}</span>
                  <span className="text-xs text-muted-foreground">{a.evidence.map(e => e.source).join(', ')}</span></li>
              ))}
            </ul>
          </div>
          {!!data.consulted?.length && <p className="text-xs text-muted-foreground">{t('ls.consulted', { list: data.consulted.join(', ') })}</p>}
          {!!data.errors?.length && (
            <Note tone="warn">{t('ls.notConsulted', { list: data.errors.map(e => `${e.source} (${e.message})`).join(', ') })}</Note>
          )}
        </>
      )}
    </SourceCard>
  )
}
