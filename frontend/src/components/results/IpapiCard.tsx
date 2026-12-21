import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, Chips } from './SourceCard'
import { useI18n } from '@/i18n/useI18n'
import type { MessageKey } from '@/i18n/types'

interface IpapiResponse {
  ip?: string
  hostname?: string | null
  is_bogon?: boolean
  is_vpn?: boolean
  is_proxy?: boolean
  is_tor?: boolean
  is_datacenter?: boolean
  is_abuser?: boolean
  is_crawler?: boolean
  is_mobile?: boolean
  is_satellite?: boolean
  is_anycast?: boolean
  vpn?: { service?: string; url?: string; type?: string; last_seen_str?: string; exit_node_region?: string } | null
  egress_service?: { type?: string; provider?: string } | null
  datacenter?: { datacenter?: string; domain?: string; network?: string } | null
  company?: { name?: string; type?: string; domain?: string; abuser_score?: string } | null
  asn?: { asn?: number; org?: string; type?: string; route?: string; abuser_score?: string } | null
  location?: { country?: string; city?: string } | null
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: IpapiResponse | null
  score?: number | null
  weight?: CardWeight | null
}

/** Flags in display order (the first five mean the address hides or hosts someone). */
const IPAPI_FLAG_KEYS = [
  'is_vpn', 'is_proxy', 'is_tor', 'is_datacenter', 'is_abuser', 'is_crawler', 'is_mobile', 'is_satellite', 'is_anycast',
] as const

// ipapi.is (IP): VPN, proxy, Tor, hosting, mobile… and who runs the address. Context only.
export default function IpapiCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t } = useI18n()
  const flags = IPAPI_FLAG_KEYS.filter(f => data?.[f] === true)
  const anonymous = flags.some(f => f === 'is_vpn' || f === 'is_proxy' || f === 'is_tor')
  return (
    <SourceCard title="ipapi.is" loading={loading} error={error} data={data} score={score} weight={weight}
      hasResult={!!data && !data.is_bogon}>
      {data?.is_bogon && <Note>{t('ipapi.bogon')}</Note>}
      {!data?.is_bogon && flags.length === 0 && <Note tone="good">{t('ipapi.none')}</Note>}
      {flags.length > 0 && (
        <Field label={t('ipapi.flags')} value={<Chips items={flags.map(f => t(`ipapi.flag.${f}` as MessageKey))} />} />
      )}
      {anonymous && <Note tone="warn">{t('ipapi.anonymous')}</Note>}
      {data?.egress_service?.provider && (
        <Note>{t('ipapi.egress', { provider: data.egress_service.provider, kind: data.egress_service.type ?? '—' })}</Note>
      )}
      <FieldGrid>
        <Field label={t('ipapi.vpnService')} value={data?.vpn?.service} />
        <Field label={t('ipapi.vpnRegion')} value={data?.vpn?.exit_node_region} />
        <Field label={t('ipapi.datacenter')} value={data?.datacenter?.datacenter} />
        <Field label={t('f.organization')} value={data?.company?.name} />
        <Field label={t('ipapi.networkType')} value={data?.company?.type ?? data?.asn?.type} />
        <Field label={t('f.asn')} value={data?.asn?.asn ? `AS${data.asn.asn}${data.asn.org ? ` ${data.asn.org}` : ''}` : undefined} />
        <Field label={t('ipapi.abuserScore')} value={data?.company?.abuser_score} />
        <Field label={t('f.hostname')} value={data?.hostname ?? undefined} />
        <Field label={t('f.country')} value={[data?.location?.city, data?.location?.country].filter(Boolean).join(', ') || undefined} />
      </FieldGrid>
    </SourceCard>
  )
}
