import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, Chips } from './SourceCard'
import MiniTable from './MiniTable'
import { useI18n } from '@/i18n/useI18n'

interface Tunnel { type?: string; operator?: string; anonymous?: boolean; entries?: string[] }

interface SpurResponse {
  ip?: string
  as?: { number?: number; organization?: string } | null
  organization?: string | null
  infrastructure?: string | null
  location?: { country?: string; state?: string; city?: string } | null
  client?: {
    behaviors?: string[]
    count?: number
    countries?: number
    proxies?: string[]
    types?: string[]
    spread?: number
  } | null
  tunnels?: Tunnel[]
  risks?: string[]
  services?: string[]
  queries_remaining?: number
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: SpurResponse | null
  score?: number | null
  weight?: CardWeight | null
}

// Spur (IP): VPN / proxy services behind the address (residential proxies included),
// the clients seen using it and Spur's risk tags. Context only.
export default function SpurCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const tunnels = data?.tunnels ?? []
  const proxies = data?.client?.proxies ?? []
  const risks = data?.risks ?? []
  const anonymous = tunnels.length > 0 || proxies.length > 0
  return (
    <SourceCard title="Spur" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={!!data}>
      {anonymous ? <Note tone="warn">{t('spur.anonymous')}</Note> : <Note tone="good">{t('spur.none')}</Note>}
      {proxies.length > 0 && <Field label={t('spur.proxies')} value={<Chips items={proxies} />} />}
      {tunnels.length > 0 && (
        <MiniTable
          headers={[t('spur.tunnelType'), t('spur.operator'), t('spur.anonymousCol')]}
          rows={tunnels.map((x, i) => ({
            key: `${x.operator}-${i}`,
            cells: [x.type, x.operator, x.anonymous ? t('common.yes') : t('common.no')],
          }))}
        />
      )}
      {risks.length > 0 && <Field label={t('spur.risks')} value={<Chips items={risks} />} />}
      <FieldGrid>
        <Field label={t('spur.infrastructure')} value={data?.infrastructure ?? undefined} />
        <Field label={t('f.organization')} value={data?.organization ?? data?.as?.organization} />
        <Field label={t('f.asn')} value={data?.as?.number ? `AS${data.as.number}` : undefined} />
        <Field label={t('f.country')} value={[data?.location?.city, data?.location?.country].filter(Boolean).join(', ') || undefined} />
        <Field label={t('spur.clients')} value={data?.client?.count?.toLocaleString(locale)} />
        <Field label={t('spur.clientCountries')} value={data?.client?.countries?.toLocaleString(locale)} />
      </FieldGrid>
      {(data?.client?.types?.length ?? 0) > 0 && <Field label={t('spur.clientTypes')} value={<Chips items={data?.client?.types ?? []} />} />}
      {(data?.client?.behaviors?.length ?? 0) > 0 && <Field label={t('spur.behaviors')} value={<Chips items={data?.client?.behaviors ?? []} />} />}
      {(data?.services?.length ?? 0) > 0 && <Field label={t('spur.services')} value={<Chips items={data?.services ?? []} />} />}
      {typeof data?.queries_remaining === 'number' && (
        <p className="text-xs text-muted-foreground">{t('spur.remaining', { n: data.queries_remaining.toLocaleString(locale) })}</p>
      )}
    </SourceCard>
  )
}
