import type { CardWeight } from './WeightBadge'
import { SourceCard, Field, FieldGrid, Note, Chips } from './SourceCard'
import { useI18n } from '@/i18n/useI18n'
import { fmtDate } from '@/lib/format'

interface PicusThreat {
  id?: number
  display_id?: number
  name?: string
  severity?: string | null
  release_date?: string | null
  modules?: string[]
  categories?: string[]
  os?: string[]
  description?: string
  cves?: string[]
  cve_actions?: string[]
}

interface Ranked { name: string; count: number }

interface PicusResponse {
  found?: boolean
  exact?: boolean
  query?: string
  cve?: string
  actor?: { id?: number; name?: string; aliases?: string[] }
  threats_total?: number
  severities?: Record<string, number>
  cves?: string[]
  threats?: PicusThreat[]
  // Threat actors: intelligence read from the library's threats.
  description?: string
  families?: Ranked[]
  tools?: Ranked[]
  campaigns?: Ranked[]
  techniques?: { tactic: string; techniques: string[] }[]
  os?: string[]
  library_size?: number
  library_updated?: string | null
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: PicusResponse | null
  score?: number | null
  weight?: CardWeight | null
}

const SEVERITY_CLS: Record<string, string> = {
  High: 'text-red-400 border-red-400/40',
  Medium: 'text-amber-400 border-amber-400/40',
  Low: 'text-muted-foreground border-border',
}

function Severity({ value }: { value?: string | null }) {
  if (!value) return null
  return <span className={`px-1.5 py-0.5 rounded border text-[10px] uppercase tracking-wide ${SEVERITY_CLS[value] ?? SEVERITY_CLS.Low}`}>{value}</span>
}

function ThreatRow({ th, showCveActions }: { th: PicusThreat; showCveActions: boolean }) {
  const { t, locale } = useI18n()
  const meta = [th.display_id ? `#${th.display_id}` : null, ...(th.modules ?? []), ...(th.os ?? []),
    th.release_date ? `${t('picus.released')} ${fmtDate(th.release_date, locale)}` : null].filter(Boolean)
  const actions = showCveActions ? th.cve_actions ?? [] : []
  return (
    <li className="flex flex-col gap-0.5">
      <details className="text-sm">
        <summary className="cursor-pointer flex items-center gap-2">
          <Severity value={th.severity} />
          <span className="text-foreground">{th.name}</span>
        </summary>
        <div className="mt-1 ml-1 flex flex-col gap-1">
          {meta.length > 0 && <span className="text-xs text-muted-foreground">{meta.join(' · ')}</span>}
          {th.description && <p className="text-xs text-foreground/90 leading-relaxed whitespace-pre-line">{th.description}</p>}
          {!showCveActions && (th.cves ?? []).length > 0 && <Chips items={th.cves ?? []} max={8} />}
          {actions.length > 0 && (
            <Field label={t('picus.cveActions')} value={
              <span className="flex flex-col gap-0.5 font-normal text-xs">{actions.map(a => <span key={a}>{a}</span>)}</span>
            } />
          )}
        </div>
      </details>
    </li>
  )
}

const names = (items: Ranked[] | undefined) => (items ?? []).map(x => x.name)

/** Threat actor: what Picus knows of it (aliases, malware, campaigns, techniques…). */
function ActorIntel({ data }: { data: PicusResponse }) {
  const { t } = useI18n()
  const techniques = data.techniques ?? []
  const cves = data.cves ?? []
  const nothing = !data.description && !names(data.families).length && !names(data.campaigns).length && !techniques.length && !cves.length
  return (
    <>
      {data.exact === false && data.actor?.name && <Note>{t('picus.alias', { name: data.actor.name })}</Note>}
      {data.description && <p className="text-sm text-foreground/90 leading-relaxed whitespace-pre-line">{data.description}</p>}
      <FieldGrid>
        <Field label={t('picus.actor')} value={data.actor?.name} />
        <Field label={t('picus.os')} value={(data.os ?? []).join(', ') || undefined} />
      </FieldGrid>
      <Field label={t('picus.aliases')} value={<Chips items={data.actor?.aliases ?? []} max={20} />} />
      {names(data.families).length > 0 && (
        <Field label={t('picus.families', { n: names(data.families).length })} value={<Chips items={names(data.families)} max={30} />} />
      )}
      {names(data.tools).length > 0 && <Field label={t('picus.tools', { n: names(data.tools).length })} value={<Chips items={names(data.tools)} />} />}
      {names(data.campaigns).length > 0 && (
        <Field label={t('picus.campaigns', { n: names(data.campaigns).length })} value={<Chips items={names(data.campaigns)} />} />
      )}
      {cves.length > 0 && <Field label={t('picus.cves', { n: cves.length })} value={<Chips items={cves} max={20} />} />}
      {techniques.length > 0 && (
        <Field label={t('picus.techniques', { n: techniques.reduce((n, x) => n + x.techniques.length, 0) })} value={
          <span className="flex flex-col gap-1 font-normal">
            {techniques.map(x => (
              <span key={x.tactic} className="text-xs">
                <span className="text-muted-foreground">{x.tactic}:</span> {x.techniques.join(', ')}
              </span>
            ))}
          </span>
        } />
      )}
      {nothing && <Note>{t('picus.noIntel')}</Note>}
      <p className="text-xs text-muted-foreground">{t('picus.fromThreats', { n: data.threats_total ?? 0 })}</p>
    </>
  )
}

export default function PicusCard({ loading, error, data, score = null, weight = null }: Props) {
  const { t, locale } = useI18n()
  const isCve = typeof data?.cve === 'string'
  const threats = data?.threats ?? []
  const found = data?.found === true
  const hasThreats = (data?.threats_total ?? 0) > 0
  const severities = Object.entries(data?.severities ?? {})
    .map(([s, n]) => `${n} ${s}`).join(' · ')

  return (
    <SourceCard title="Picus" loading={loading} error={error} data={data} score={score} weight={weight} hasResult={isCve ? hasThreats : found}>
      {!found && <Note>{t(isCve ? 'picus.notFound.cve' : 'picus.notFound.actor')}</Note>}
      {found && !isCve && <ActorIntel data={data!} />}
      {found && isCve && (
        <>
          <Note>{t('picus.about.cve')}</Note>
          <Field label={t('picus.threats', { n: data?.threats_total ?? 0 })} value={severities || '—'} />
          {threats.length > 0 && (
            <ul className="flex flex-col gap-1.5">
              {threats.map((th, i) => <ThreatRow key={th.id ?? i} th={th} showCveActions />)}
            </ul>
          )}
        </>
      )}
      {isCve && data?.library_updated && (
        <p className="text-xs text-muted-foreground">
          {t('picus.library', { date: fmtDate(data.library_updated, locale) ?? '', n: (data.library_size ?? 0).toLocaleString(locale) })}
        </p>
      )}
    </SourceCard>
  )
}
