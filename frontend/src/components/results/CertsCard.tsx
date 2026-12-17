import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, Chips, SourceLink } from './SourceCard'
import { useI18n } from '@/i18n/useI18n'
import { fmtDate } from '@/lib/format'

interface Certificate {
  names: string[]
  issuer: string | null
  not_before: string
  not_after: string
  link: string
}

interface CertsResponse {
  found?: boolean
  applicable?: boolean
  host?: string
  source?: string
  partial?: boolean
  truncated?: boolean
  total?: number
  active?: number
  first_issued?: string | null
  last_issued?: string | null
  issuers?: Record<string, number>
  wildcard?: boolean
  subdomains_total?: number
  subdomains?: string[]
  certificates?: Certificate[]
  link?: string
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: CertsResponse | null
  score?: number | null
  weight?: CardWeight | null
}

// Certificate Transparency (domain, URL host): crt.sh, or Cert Spotter when it fails.
export default function CertsCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const found = data?.found === true
  const subdomains = data?.subdomains ?? []
  const certs = data?.certificates ?? []
  return (
    <SourceCard title="Certificate Transparency" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={found}>
      {!found && <Note>{t(data?.applicable === false ? 'certs.notApplicable' : data?.partial ? 'certs.nonePartial' : 'certs.none', { host: data?.host ?? '' })}</Note>}
      {data?.partial && <Note tone="warn">{t('certs.partial')}</Note>}
      {found && (
        <>
          <FieldGrid>
            <Field label={t('certs.total')} value={`${(data?.total ?? 0).toLocaleString(locale)}${data?.truncated ? '+' : ''}`} />
            <Field label={t('certs.active')} value={`${(data?.active ?? 0).toLocaleString(locale)}${data?.truncated ? '+' : ''}`} />
            <Field label={t('certs.wildcard')} value={data?.wildcard ? t('common.yes') : t('common.no')} />
            <Field label={t(data?.partial ? 'certs.oldestActive' : 'certs.first')} value={fmtDate(data?.first_issued, locale)} />
            <Field label={t('certs.last')} value={fmtDate(data?.last_issued, locale)} />
          </FieldGrid>
          <Field label={t('certs.issuers')} value={<Chips items={Object.entries(data?.issuers ?? {}).map(([k, n]) => `${k} × ${n}`)} />} />
          <Field label={t('certs.subdomains', { n: (data?.subdomains_total ?? subdomains.length).toLocaleString(locale) })}
            value={<Chips items={subdomains} max={40} />} />
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-muted-foreground">
                <tr className="text-left">
                  <th className="py-1 pr-3 font-medium">{t('certs.issued')}</th>
                  <th className="py-1 pr-3 font-medium">{t('f.expires')}</th>
                  <th className="py-1 pr-3 font-medium">{t('certs.issuer')}</th>
                  <th className="py-1 font-medium">{t('certs.names')}</th>
                </tr>
              </thead>
              <tbody>
                {certs.slice(0, 10).map(c => (
                  <tr key={c.link} className="border-t border-border align-top">
                    <td className="py-1 pr-3 whitespace-nowrap">
                      <a href={c.link} target="_blank" rel="noreferrer" className="text-primary hover:underline">{fmtDate(c.not_before, locale)}</a>
                    </td>
                    <td className="py-1 pr-3 whitespace-nowrap">{fmtDate(c.not_after, locale)}</td>
                    <td className="py-1 pr-3">{c.issuer}</td>
                    <td className="py-1 font-mono break-all">{c.names.join(', ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {(data?.total ?? 0) > 10 && <p className="text-xs text-muted-foreground mt-1">{t('common.more', { n: (data?.total ?? 0) - 10 })}</p>}
          </div>
        </>
      )}
      {data?.link && <SourceLink href={data.link}>{t('card.viewOn', { source: 'crt.sh' })}</SourceLink>}
    </SourceCard>
  )
}
