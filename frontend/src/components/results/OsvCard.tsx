import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, Chips, SourceLink } from './SourceCard'
import { useI18n } from '@/i18n/useI18n'
import { fmtDate } from '@/lib/format'

interface Range { introduced: string | null; fixed: string | null; last_affected: string | null }
interface Package { ecosystem: string; name: string; ranges: Range[]; fixed: string[] }

interface OsvResponse {
  found?: boolean
  cve?: string
  summary?: string | null
  severity?: string | null
  published?: string | null
  modified?: string | null
  advisories?: { id: string; summary?: string | null; published?: string | null; link: string }[]
  packages_total?: number
  packages?: Package[]
  patched?: boolean
  related?: string[]
  link?: string
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: OsvResponse | null
  score?: number | null
  weight?: CardWeight | null
}

/** "≥ 2.4, < 2.12.2" — introduced "0" means every earlier version. */
function rangeText(r: Range): string {
  if (r.introduced && r.introduced === r.last_affected) return r.introduced
  const from = r.introduced && r.introduced !== '0' ? `≥ ${r.introduced}` : ''
  const to = r.fixed ? `< ${r.fixed}` : r.last_affected ? `≤ ${r.last_affected}` : ''
  return [from, to].filter(Boolean).join(', ') || '*'
}

// OSV (CVE): open source packages affected and the version that fixes each one.
export default function OsvCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const found = data?.found === true
  const packages = data?.packages ?? []
  return (
    <SourceCard title="OSV" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={found}>
      {!found && <Note>{t('osv.none')}</Note>}
      {found && (
        <>
          {data?.summary && <p className="text-sm font-medium text-foreground">{data.summary}</p>}
          {packages.length === 0 && <Note>{t('osv.noPackages')}</Note>}
          {packages.length > 0 && !data?.patched && <Note tone="warn">{t('osv.noFix')}</Note>}
          <FieldGrid>
            <Field label={t('osv.severity')} value={data?.severity ?? undefined} />
            <Field label={t('f.published')} value={fmtDate(data?.published, locale)} />
            <Field label={t('f.lastModified')} value={fmtDate(data?.modified, locale)} />
          </FieldGrid>
          {packages.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="text-muted-foreground">
                  <tr className="text-left">
                    <th className="py-1 pr-3 font-medium">{t('osv.package')}</th>
                    <th className="py-1 pr-3 font-medium">{t('osv.affected')}</th>
                    <th className="py-1 font-medium">{t('osv.fixed')}</th>
                  </tr>
                </thead>
                <tbody>
                  {packages.map(p => (
                    <tr key={`${p.ecosystem}/${p.name}`} className="border-t border-border align-top">
                      <td className="py-1 pr-3 break-all"><span className="text-muted-foreground">{p.ecosystem}</span> <span className="font-mono">{p.name}</span></td>
                      <td className="py-1 pr-3 font-mono">{p.ranges.map((r, i) => <div key={i}>{rangeText(r)}</div>)}</td>
                      <td className="py-1 font-mono">{p.fixed.length > 0 ? p.fixed.join(', ') : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {(data?.packages_total ?? 0) > packages.length && (
                <p className="text-xs text-muted-foreground mt-1">{t('common.more', { n: (data?.packages_total ?? 0) - packages.length })}</p>
              )}
            </div>
          )}
          {(data?.advisories ?? []).length > 0 && (
            <Field label={t('osv.advisories')} value={
              <span className="flex flex-wrap gap-x-3 gap-y-1">
                {(data?.advisories ?? []).map(a => <SourceLink key={a.id} href={a.link}>{a.id}</SourceLink>)}
              </span>
            } />
          )}
          {(data?.related ?? []).length > 0 && <Field label={t('osv.related')} value={<Chips items={data?.related ?? []} />} />}
        </>
      )}
      {data?.link && <SourceLink href={data.link}>{t('card.viewOn', { source: 'OSV' })}</SourceLink>}
    </SourceCard>
  )
}
