import { useState } from 'react'
import { Loader2, ChevronDown, FileCode2, ExternalLink } from 'lucide-react'
import RawJsonModal from './RawJsonModal'
import ScoreBadge from './ScoreBadge'
import WeightBadge, { type CardWeight } from './WeightBadge'
import { useI18n } from '@/i18n/useI18n'
import { apiErrorText } from '@/i18n/errors'
import { clickOnEnterOrSpace } from '@/lib/a11y'

interface ThreatFoxIOC {
  id: string
  ioc: string
  ioc_type: string
  threat_type: string
  threat_type_desc: string
  malware_printable: string
  malware_alias: string | null
  confidence_level: number
  first_seen: string
  last_seen: string | null
  reporter: string
  tags: string[] | null
  reference: string | null
}

interface ThreatFoxResponse {
  query_status?: string
  data?: ThreatFoxIOC[]
  /** Others on the same host (domain / URL lookups): context, not scored. */
  related?: ThreatFoxIOC[]
  related_total?: number
  error?: { code: string; message: string }
}

interface Props {
  loading: boolean
  error: string | null
  data: ThreatFoxResponse | null
  score?: number | null
  weight?: CardWeight | null
}

function ConfidenceBadge({ level }: { level: number }) {
  const { t } = useI18n()
  const color =
    level >= 75 ? 'text-red-400 bg-red-500/10 border-red-500/30' :
    level >= 50 ? 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30' :
                  'text-muted-foreground bg-muted/40 border-border'
  return (
    <span className={`inline-flex px-2 py-0.5 rounded-full border text-xs font-semibold ${color}`}>
      {t('threatfox.confidence', { n: level })}
    </span>
  )
}

function IOCRow({ ioc }: { ioc: ThreatFoxIOC }) {
  const { t, locale } = useI18n()
  return (
    <div className="rounded-md border border-border bg-muted/20 px-4 py-3 flex flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-mono text-sm text-foreground font-medium">{ioc.ioc}</span>
        <ConfidenceBadge level={ioc.confidence_level} />
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-x-6 gap-y-1.5 text-xs">
        <div>
          <span className="text-muted-foreground uppercase tracking-wide">{t('f.threat')}</span>
          <p className="text-foreground font-medium mt-0.5">{ioc.threat_type_desc}</p>
        </div>
        <div>
          <span className="text-muted-foreground uppercase tracking-wide">{t('f.malware')}</span>
          <p className="text-foreground font-medium mt-0.5">
            {ioc.malware_printable}
            {ioc.malware_alias ? ` (${ioc.malware_alias})` : ''}
          </p>
        </div>
        <div>
          <span className="text-muted-foreground uppercase tracking-wide">{t('f.reporter')}</span>
          <p className="text-foreground font-medium mt-0.5">{ioc.reporter}</p>
        </div>
        <div>
          <span className="text-muted-foreground uppercase tracking-wide">{t('f.firstSeen')}</span>
          <p className="text-foreground font-medium mt-0.5">
            {new Date(ioc.first_seen).toLocaleString(locale)}
          </p>
        </div>
        {ioc.last_seen && (
          <div>
            <span className="text-muted-foreground uppercase tracking-wide">{t('f.lastSeen')}</span>
            <p className="text-foreground font-medium mt-0.5">
              {new Date(ioc.last_seen).toLocaleString(locale)}
            </p>
          </div>
        )}
        {ioc.tags && ioc.tags.length > 0 && (
          <div className="col-span-2 sm:col-span-3">
            <span className="text-muted-foreground uppercase tracking-wide">{t('f.tags')}</span>
            <div className="flex flex-wrap gap-1 mt-0.5">
              {ioc.tags.map(tag => (
                <span key={tag} className="px-1.5 py-0.5 rounded bg-muted border border-border text-xs text-muted-foreground">
                  {tag}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
      <a
        href={`https://threatfox.abuse.ch/ioc/${ioc.id}/`}
        target="_blank"
        rel="noreferrer"
        className="inline-flex items-center gap-1 text-xs text-primary hover:underline w-fit"
      >
        <ExternalLink className="h-3 w-3" /> {t('card.viewOn', { source: 'ThreatFox' })}
      </a>
    </div>
  )
}

export default function AbuseCHCard({ loading, error, data, score = null, weight = null }: Props) {
  const i18n = useI18n()
  const { t } = i18n
  const [open, setOpen] = useState(false)
  const [rawOpen, setRawOpen] = useState(false)
  const apiError = data?.error ?? null
  const iocs = data?.data ?? null
  const hasData = iocs !== null
  const related = data?.related ?? []
  const relatedTotal = data?.related_total ?? related.length

  return (
    <div className="rounded-lg border border-border overflow-hidden">
      <div role="button" tabIndex={0} onKeyDown={clickOnEnterOrSpace} aria-expanded={open}
        onClick={() => setOpen(o => !o)}
        className="w-full flex items-center justify-between px-4 py-3 border-b border-border bg-muted/40 hover:bg-muted/60 transition-colors text-left"
      >
        <span className="font-semibold text-sm text-foreground">ThreatFox · abuse.ch</span>
        <div className="flex items-center gap-2">
          {loading && <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />}
          <WeightBadge weight={weight} />
          {!loading && <ScoreBadge score={score} isError={!!(error || apiError)} />}
          {!loading && data && (
            <button
              onClick={e => { e.stopPropagation(); setRawOpen(true) }}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full border border-border text-xs font-medium text-muted-foreground bg-muted/30 hover:bg-muted/70 hover:text-foreground transition-colors"
              title={t('raw.buttonTitle')}
            >
              <FileCode2 className="h-3 w-3" />
              RAW
            </button>
          )}
          <ChevronDown className={`h-4 w-4 text-muted-foreground transition-transform ${open ? 'rotate-180' : ''}`} />
        </div>
      </div>

      {open && (
        <div className="px-4 py-4 flex flex-col gap-3">
          {loading && (
            <p className="text-sm text-muted-foreground">{t('card.querying', { source: 'ThreatFox' })}</p>
          )}

          {!loading && (error || apiError) && (
            <p className="text-sm text-red-400">{error ?? apiErrorText(i18n, apiError, 'ThreatFox · abuse.ch')}</p>
          )}

          {!loading && hasData && iocs.length === 0 && (
            <p className="text-sm text-muted-foreground">{t('threatfox.none')}</p>
          )}

          {!loading && hasData && iocs.map(ioc => (
            <IOCRow key={ioc.id} ioc={ioc} />
          ))}

          {!loading && related.length > 0 && (
            <>
              <p className="text-sm text-muted-foreground">
                {relatedTotal === 1 ? t('threatfox.relatedOne') : t('threatfox.related', { n: relatedTotal })}
              </p>
              {related.map(ioc => <IOCRow key={ioc.id} ioc={ioc} />)}
            </>
          )}
        </div>
      )}
      <RawJsonModal open={rawOpen} onClose={() => setRawOpen(false)} data={data} title="ThreatFox · abuse.ch" />
    </div>
  )
}
