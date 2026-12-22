import { useMemo, useState } from 'react'
import { useFetchJson } from '@/hooks/useFetchJson'
import { useParams, Link } from 'react-router-dom'
import { History, RotateCw, UserRound } from 'lucide-react'
import { Button } from '@/components/ui/button'
import Layout from '@/components/Layout'
import SummarySection from '@/components/results/SummarySection'
import CompanyReport from '@/components/company/CompanyReport'
import ActorReport from '@/components/actor/ActorReport'
import SearchFrequencyCard from '@/components/results/SearchFrequencyCard'
import RawJsonModal from '@/components/results/RawJsonModal'
import { useEngines } from '@/hooks/useEngines'
import {
  getEngineAssessment, type Quadrant, type VerdictContributions, type VerdictResult } from '@/verdictEngine'
import { useVerdictWeights } from '@/hooks/useVerdictWeights'
import type { IndicatorType, QueryResult } from '@/registry'
import { useI18n } from '@/i18n/useI18n'
import { BACKEND_DOWN } from '@/i18n/errors'
import { cardState, compareCards } from '@/resultOrder'
import { useAuth } from '@/auth/context'
import { LIVE_RUN, rerunUrl } from '@/lib/rerun'
import { MispUploadButton, MispUploadedNote } from '@/components/MispUpload'
import CheckLink from '@/components/check/CheckLink'
import BackButton from '@/components/BackButton'

interface StoredEngineResult {
  label: string
  data: unknown
  error: string | null
}

interface HistoryDetail {
  id: number
  indicator: string
  type: IndicatorType
  timestamp: string
  score: number | null            // Risk Score
  knowledge_score: number | null  // null for entries saved before the two-score model
  quadrant: Quadrant | null
  username: string | null
  via: 'ui' | 'api' | null
  results: Record<string, StoredEngineResult>
  contributions: VerdictContributions
}

const BACKEND = '/api'

function formatTimestamp(ts: string, locale: string): string {
  return new Date(ts.replace(' ', 'T') + 'Z').toLocaleString(locale)
}

function UnknownEngineCard({ label, data }: { label: string; data: unknown }) {
  const [rawOpen, setRawOpen] = useState(false)
  const { t } = useI18n()
  return (
    <div className="rounded-lg border border-border overflow-hidden">
      <div className="w-full flex items-center justify-between px-4 py-3 border-b border-border bg-muted/40">
        <span className="font-semibold text-sm text-foreground">{label}</span>
        <button
          onClick={() => setRawOpen(true)}
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full border border-border text-xs font-medium text-muted-foreground bg-muted/30 hover:bg-muted/70 hover:text-foreground transition-colors"
        >
          {t('raw.button')}
        </button>
      </div>
      <div className="px-4 py-4">
        <p className="text-sm text-muted-foreground">
          {t('history.unknownEngine')}
        </p>
      </div>
      <RawJsonModal open={rawOpen} onClose={() => setRawOpen(false)} data={data} title={label} />
    </div>
  )
}

export default function HistoryDetailPage() {
  const { id } = useParams()
  const { engines } = useEngines()
  const { t, locale } = useI18n()
  const { can } = useAuth()
  const config = useVerdictWeights()
  const { data: entry, failed } = useFetchJson<HistoryDetail>(`${BACKEND}/history/${id}`)
  const error = failed ? t('history.loadError') : null
  // Threat actor activity is measured from when the lookup ran, not from today.
  // Memoised (before the early returns) so the actor activity isn't recomputed on every render.
  const timestamp = entry?.timestamp
  const archivedAt = useMemo(
    () => (timestamp ? new Date(timestamp.replace(' ', 'T') + 'Z') : undefined),
    [timestamp],
  )

  if (error) {
    return (
      <Layout>
        <main className="flex-1 px-6 py-6 w-full max-w-5xl mx-auto flex flex-col gap-6">
          <BackButton fallback="/history" />
          <p className="text-sm text-red-400">{error}</p>
        </main>
      </Layout>
    )
  }

  if (!entry) {
    return (
      <Layout>
        <main className="flex-1 px-6 py-6 w-full max-w-5xl mx-auto flex flex-col gap-6">
          <p className="text-sm text-muted-foreground">{t('common.loading')}</p>
        </main>
      </Layout>
    )
  }

  const resultsForSummary: Record<string, QueryResult> = Object.fromEntries(
    Object.entries(entry.results).map(([id, r]) => [id, { loading: false, data: r.data, error: r.error }]),
  )
  const enginesForSummary = engines.filter(e => e.id in entry.results)
  const assessments = Object.fromEntries(
    Object.keys(entry.results).map(id => [id, getEngineAssessment(id, entry.type, resultsForSummary[id])]),
  )
  // Scores are the ones computed at query time (with the weights in force then),
  // not recomputed with today's weights.
  const verdict: VerdictResult = {
    risk: entry.score,
    knowledge: entry.knowledge_score,
    quadrant: entry.quadrant,
    contributions: entry.contributions,
    responded: Object.values(assessments).filter(a => a.outcome !== 'excluded').length,
    queried: Object.values(entry.results)
      .filter(r => (r.data as { error?: { code?: string } })?.error?.code !== 'MissingApiKey').length }
  const isLegacy = entry.knowledge_score == null && entry.contributions.knowledge.length === 0

  // Same order as the live results page (resultOrder.ts), with the weights stored
  // in the entry. Sources that had no API key at the time are not shown.
  const weightsOf = (engineId: string) => ({
    risk: entry.contributions.risk.find(c => c.engineId === engineId)?.weight ?? 0,
    knowledge: entry.contributions.knowledge.find(c => c.engineId === engineId)?.weight ?? 0 })
  const orderedResults = Object.entries(entry.results)
    .filter(([, stored]) => (stored.data as { error?: { code?: string } } | null)?.error?.code !== 'MissingApiKey')
    .map(([engineId, stored]) => {
      const a = assessments[engineId]
      const w = weightsOf(engineId)
      return {
        engineId, stored,
        rank: {
          state: cardState(resultsForSummary[engineId], a), subscore: a.subscore, depth: a.depth,
          riskWeight: w.risk, knowledgeWeight: w.knowledge } }
    })
    .sort((x, y) => compareCards(x.rank, y.rank))

  const cards = orderedResults.map(({ engineId, stored }) => {
    const engine = engines.find(e => e.id === engineId)
    if (!engine) {
      return <UnknownEngineCard key={engineId} label={stored.label} data={stored.data} />
    }
    const Component = engine.component
    const assessment = assessments[engineId]
    return (
      <Component
        key={engineId}
        loading={false}
        error={stored.error === BACKEND_DOWN ? t('common.backendDown') : stored.error}
        data={stored.data}
        label={stored.label}
        score={assessment.subscore}
        weight={{ ...weightsOf(engineId), depth: assessment.depth }}
        indicator={entry.indicator}
        type={entry.type}
      />
    )
  })

  return (
    <Layout>
      <main className="flex-1 px-6 py-6 w-full max-w-5xl mx-auto flex flex-col gap-6">

        {/* "Back" first, then the title; "run again" and the search frequency on the right */}
        <div className="flex flex-wrap items-start gap-x-4 gap-y-2">
          <BackButton fallback="/history" />
          <div className="min-w-0 flex-1 basis-64">
            <h2 className="text-xl font-semibold text-foreground font-mono break-all">{entry.indicator}</h2>
            {/* Type, then when / by whom it was archived, on one line */}
            <span className="text-xs text-muted-foreground inline-flex flex-wrap items-center gap-x-1.5">
              <span className="uppercase tracking-wide">{t(`type.${entry.type}`)}</span>
              <span aria-hidden>·</span>
              <History className="h-3 w-3" />
              {t('history.archived', { date: formatTimestamp(entry.timestamp, locale) })}
              {entry.username && <><span aria-hidden>·</span><span className="inline-flex items-center gap-1 whitespace-nowrap"><UserRound className="h-3 w-3" aria-hidden />{t('history.ranBy', { username: entry.username })}</span></>}
              {entry.via === 'api' && <> · {t('history.viaApi')}</>}
            </span>
          </div>
          {/* Right column: "run again" (live lookup) on top, the search frequency below */}
          <div className="mt-1 flex flex-col items-start sm:items-end gap-1.5">
            {can('analyze') && (
              <Button variant="outline" size="sm" asChild className="h-7 px-2.5 text-xs" title={t('history.rerunTitle', { indicator: entry.indicator })}>
                <Link to={rerunUrl(entry.type, entry.indicator)} state={LIVE_RUN}>
                  <RotateCw className="h-3.5 w-3.5 mr-1" />
                  {t('history.rerun')}
                </Link>
              </Button>
            )}
            <MispUploadButton historyId={entry.id} type={entry.type} indicator={entry.indicator} />
            <CheckLink type={entry.type} indicator={entry.indicator} />
            <SearchFrequencyCard indicator={entry.indicator} excludeSelf />
          </div>
        </div>

        <MispUploadedNote type={entry.type} indicator={entry.indicator} />

        {entry.type === 'company' ? (
          <CompanyReport indicator={entry.indicator} results={resultsForSummary}>
            {cards}
          </CompanyReport>
        ) : entry.type === 'threat-actor' ? (
          <ActorReport indicator={entry.indicator} engines={enginesForSummary} results={resultsForSummary}
            verdict={verdict} thresholds={config?.thresholds ?? null} asOf={archivedAt}>
            {cards}
          </ActorReport>
        ) : (<>
        <SummarySection
          indicator={entry.indicator}
          type={entry.type}
          engines={enginesForSummary}
          results={resultsForSummary}
          verdict={verdict}
          thresholds={config?.thresholds ?? null}
          unconfigured={Object.values(entry.results)
            .filter(r => (r.data as { error?: { code?: string } } | null)?.error?.code === 'MissingApiKey').length}
        />

        {isLegacy && (
          <p className="text-xs text-muted-foreground -mt-3">
            {t('history.legacy')}
          </p>
        )}

        <div className="flex flex-col gap-3">
          <p className="text-xs text-muted-foreground uppercase tracking-wide font-medium">{t('results.byEngine')}</p>
          <div className="grid grid-cols-1 gap-4">{cards}</div>
        </div>
        </>)}

      </main>
    </Layout>
  )
}
