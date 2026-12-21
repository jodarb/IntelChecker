import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note } from './SourceCard'
import MiniTable, { CellLink } from './MiniTable'
import { useI18n } from '@/i18n/useI18n'
import { fmtDate } from '@/lib/format'

interface Module {
  name?: string | null
  fullname?: string | null
  type?: string | null
  rank?: string | null
  disclosure_date?: string | null
  platform?: string | null
  check?: boolean
  post_auth?: boolean
  link?: string | null
}

interface MetasploitResponse {
  cve?: string
  listed?: boolean
  total?: number
  exploit_modules?: number
  best_rank?: string | null
  modules?: Module[]
  list_size?: number
  list_updated?: string | null
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: MetasploitResponse | null
  score?: number | null
  weight?: CardWeight | null
}

// Metasploit (CVE): framework modules that exploit the vulnerability or check for it.
export default function MetasploitCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const listed = data?.listed === true
  const exploits = data?.exploit_modules ?? 0
  return (
    <SourceCard title="Metasploit" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={listed}>
      {!listed && <Note>{t('msf.notListed')}</Note>}
      {listed && exploits > 0 && <Note tone="warn">{t('msf.exploit', { n: exploits, rank: data?.best_rank ?? '—' })}</Note>}
      {listed && exploits === 0 && <Note>{t('msf.auxOnly')}</Note>}
      {listed && (
        <MiniTable
          headers={[t('msf.module'), t('msf.type'), t('msf.rank'), t('msf.disclosed'), t('msf.check')]}
          rows={(data?.modules ?? []).map((m, i) => ({
            key: m.fullname ?? String(i),
            cells: [
              <span><CellLink href={m.link}><span className="font-mono">{m.fullname}</span></CellLink>
                {m.name && <span className="block text-muted-foreground">{m.name}</span>}</span>,
              m.type, m.rank, fmtDate(m.disclosure_date, locale), m.check ? t('common.yes') : t('common.no'),
            ],
          }))}
        />
      )}
      <FieldGrid>
        <Field label={t('msf.indexSize')} value={data?.list_size?.toLocaleString(locale)} />
        <Field label={t('f.listUpdated')} value={fmtDate(data?.list_updated, locale)} />
      </FieldGrid>
    </SourceCard>
  )
}
