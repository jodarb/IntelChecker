import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, Chips, SourceLink } from './SourceCard'
import MiniTable from './MiniTable'
import { useI18n } from '@/i18n/useI18n'
import { fmtDate } from '@/lib/format'

interface Entry {
  port?: string | null
  status?: string | null
  first_seen?: string | null
  last_online?: string | null
  malware?: string | null
}

interface FeodoResponse {
  ip?: string
  listed?: boolean
  online?: boolean
  malware?: string[]
  first_seen?: string | null
  last_online?: string | null
  days_since_online?: number | null
  entries?: Entry[]
  list_size?: number
  list_updated?: string | null
  link?: string | null
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: FeodoResponse | null
  score?: number | null
  weight?: CardWeight | null
}

/** "2021-01-17 07:30:05" (UTC) → a date the browser can read */
const utc = (v?: string | null) => (v && v.includes(' ') ? `${v.replace(' ', 'T')}Z` : v)

// Feodo Tracker (IP): botnet C&C servers of Emotet, QakBot, Dridex, TrickBot, BazarLoader.
export default function FeodoTrackerCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const listed = data?.listed === true
  const recent = typeof data?.days_since_online === 'number' && data.days_since_online <= 30
  return (
    <SourceCard title="Feodo Tracker · abuse.ch" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={listed}>
      {!listed && <Note>{t('feodo.notListed')}</Note>}
      {listed && (
        <>
          <Note tone="warn">{data?.online && recent ? t('feodo.online') : t('feodo.listed')}</Note>
          {!recent && <Note>{t('feodo.historical', { days: data?.days_since_online ?? '—' })}</Note>}
          <FieldGrid>
            <Field label={t('f.malware')} value={<Chips items={data?.malware ?? []} />} />
            <Field label={t('f.firstSeen')} value={fmtDate(utc(data?.first_seen), locale)} />
            <Field label={t('feodo.lastOnline')} value={fmtDate(data?.last_online, locale)} />
          </FieldGrid>
          <MiniTable
            headers={[t('feodo.port'), t('f.status'), t('f.malware'), t('f.firstSeen'), t('feodo.lastOnline')]}
            rows={(data?.entries ?? []).map((e, i) => ({
              key: `${e.port}-${i}`,
              cells: [e.port, e.status, e.malware, fmtDate(utc(e.first_seen), locale), fmtDate(e.last_online, locale)],
            }))}
          />
        </>
      )}
      <Note>{t('feodo.empty')}</Note>
      <FieldGrid>
        <Field label={t('f.listSize')} value={data?.list_size?.toLocaleString(locale)} />
        <Field label={t('f.listUpdated')} value={fmtDate(data?.list_updated, locale)} />
      </FieldGrid>
      {data?.link && <SourceLink href={data.link}>{t('card.viewOn', { source: 'Feodo Tracker' })}</SourceLink>}
    </SourceCard>
  )
}
