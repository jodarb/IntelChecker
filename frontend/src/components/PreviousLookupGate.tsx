import { useEffect, useState, type ReactNode } from 'react'
import { Link, useLocation, useNavigationType } from 'react-router-dom'
import { History, RotateCw } from 'lucide-react'
import { useAuth } from '@/auth/context'
import BackButton from '@/components/BackButton'
import Layout from '@/components/Layout'
import ScoreBadge from '@/components/results/ScoreBadge'
import { Button } from '@/components/ui/button'
import { useQuota } from '@/hooks/useQuota'
import { useI18n } from '@/i18n/useI18n'
import { agoText, artifactKey, latestLookups, type PreviousLookup } from '@/lib/previousLookup'
import { isLiveRun } from '@/lib/rerun'
import { knowledgeColor } from '@/lib/scoreColors'
import { QUADRANT_META, quadrantLabel } from '@/quadrants'
import type { IndicatorType } from '@/registry'

interface Props {
  indicator: string
  type: IndicatorType
  tab: 'artifacts' | 'actors' | 'companies'
  fallback: string
  /** The page that runs the lookup: mounted only once it has to run */
  children: ReactNode
}

/**
 * Before a lookup runs (and spends a token and the sources' quotas): if the same indicator
 * was looked up recently, offers that result, and the user chooses. "Run again" skips the
 * question, but reloading the page it opened, or going back to it, doesn't.
 */
export default function PreviousLookupGate({ indicator, type, tab, fallback, children }: Props) {
  const key = artifactKey({ indicator, type })
  const { state } = useLocation()
  const navigation = useNavigationType()
  const live = isLiveRun(state) && navigation !== 'POP'
  // The lookup that can run. Once set it stays, so the results never disappear.
  const [cleared, setCleared] = useState<string | null>(live || !indicator ? key : null)
  if (live && cleared !== key) setCleared(key)
  const [found, setFound] = useState<{ key: string; previous: PreviousLookup } | null>(null)
  const go = cleared === key

  useEffect(() => {
    if (go) return
    let stale = false
    latestLookups([{ indicator, type }])
      .then(m => m.get(key))
      .catch(() => undefined)   // the question is a courtesy: never in the way of the lookup
      .then(previous => {
        if (stale) return
        if (previous) setFound({ key, previous })
        else setCleared(key)
      })
    return () => { stale = true }
  }, [go, key, indicator, type])

  if (go) return children
  return (
    <Layout tab={tab}>
      <main className="flex-1 px-6 py-6 w-full max-w-5xl mx-auto flex flex-col gap-6">
        <Header indicator={indicator} type={type} fallback={fallback} />
        {found?.key === key && <Notice previous={found.previous} type={type} onLive={() => setCleared(key)} />}
      </main>
    </Layout>
  )
}

function Header({ indicator, type, fallback }: Pick<Props, 'indicator' | 'type' | 'fallback'>) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-start gap-x-4 gap-y-2">
      <BackButton fallback={fallback} />
      <div className="min-w-0 flex-1 basis-64">
        <h2 className="text-xl font-semibold text-foreground font-mono break-all">{indicator}</h2>
        <span className="text-xs text-muted-foreground uppercase tracking-wide">{t(`type.${type}`)}</span>
      </div>
    </div>
  )
}

function Notice({ previous: p, type, onLive }: { previous: PreviousLookup; type: IndicatorType; onLive: () => void }) {
  const { t, locale } = useI18n()
  const { user } = useAuth()
  const { quota } = useQuota()
  const ago = agoText(p.age_seconds, locale)
  const scored = type !== 'company' && type !== 'threat-actor'
  return (
    <section role="status" className="flex flex-col gap-4 rounded-lg border border-sky-500/40 bg-sky-500/10 p-4 text-sm">
      <p className="flex items-center gap-2 font-medium text-foreground">
        <History className="h-5 w-5 shrink-0 text-sky-600 dark:text-sky-400" aria-hidden />
        <span title={new Date(p.timestamp.replace(' ', 'T') + 'Z').toLocaleString(locale)}>
          {p.username && p.username === user?.username ? t('previous.byYou', { ago })
            : p.username ? t('previous.by', { ago, username: p.username }) : t('previous.byUnknown', { ago })}
        </span>
      </p>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-muted-foreground">
        {scored && (<>
          {p.quadrant && (
            <span className={`inline-flex px-2 py-0.5 rounded-full border text-xs font-medium ${QUADRANT_META[p.quadrant].className}`}>
              {quadrantLabel(p.quadrant, t, type)}
            </span>
          )}
          <span className="inline-flex items-center gap-1.5">{t('bulk.colRisk')} <ScoreBadge score={p.score} hasResult /></span>
          <span className="inline-flex items-center gap-1.5">{t('bulk.colKnowledge')}
            <span className="font-semibold tabular-nums" style={p.knowledge_score == null ? undefined : { color: knowledgeColor(p.knowledge_score) }}>
              {p.knowledge_score == null ? '—' : `${p.knowledge_score}/10`}
            </span>
          </span>
        </>)}
        <span>{t('previous.responded', { responded: p.responded, queried: p.queried })}</span>
      </div>
      <p className="text-muted-foreground">{t(quota ? 'previous.helpTokens' : 'previous.help')}</p>
      <div className="flex flex-wrap gap-2">
        <Button asChild variant={p.fresh ? 'default' : 'outline'}>
          {/* replace: from the saved result, "Back" returns to the search, not to this question */}
          <Link to={`/history/${p.id}`} replace><History className="h-4 w-4" />{t('previous.open')}</Link>
        </Button>
        <Button variant={p.fresh ? 'outline' : 'default'} onClick={onLive}><RotateCw className="h-4 w-4" />{t('previous.live')}</Button>
      </div>
    </section>
  )
}
