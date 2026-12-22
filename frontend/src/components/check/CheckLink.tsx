import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ScanSearch } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useAuth } from '@/auth/context'
import { useI18n } from '@/i18n/useI18n'
import { apiJson } from '@/lib/api'
import { checkUrl, type CheckGroup } from '@/lib/check'

// The types the user's Check groups can search (an enabled tool that supports them). One
// GET /check/groups shared by every button on the page (History lists many), asked again
// after a minute so a new group or tool shows up without reloading.
let cached: { at: number; types: Promise<Set<string>> } | null = null
function checkTypes(): Promise<Set<string>> {
  if (!cached || Date.now() - cached.at > 60_000) {
    const types = apiJson<CheckGroup[]>('/check/groups')
      .then(groups => new Set(groups.flatMap(g => g.tools.filter(x => x.enabled).flatMap(x => x.supports as string[]))))
      .catch(() => { cached = null; return new Set<string>() })
    cached = { at: Date.now(), types }
  }
  return cached.types
}

function useCheckTypes(enabled: boolean): Set<string> | null {
  const [types, setTypes] = useState<Set<string> | null>(null)
  useEffect(() => {
    if (!enabled) return
    let live = true
    void checkTypes().then(t => { if (live) setTypes(t) })
    return () => { live = false }
  }, [enabled])
  return types
}

/**
 * "Check": opens the Check tab with this artifact typed in, without running it. Nothing when
 * the user can't use Check, Check can't search this kind of artifact, or no enabled tool of
 * the user's groups can (no group at all included). `icon` is the bare
 * icon of a History row.
 */
export default function CheckLink({ type, indicator, icon = false }: { type: string; indicator: string; icon?: boolean }) {
  const { t } = useI18n()
  const { can } = useAuth()
  const to = checkUrl(type, indicator)
  const allowed = can('check') && !!to
  const types = useCheckTypes(allowed)
  const checkType = to && new URLSearchParams(to.split('?')[1]).get('type')
  if (!allowed || !to || !checkType || !types?.has(checkType)) return null
  const title = t('check.openTitle', { indicator })
  if (icon) {
    return (
      <Link to={to} title={title} aria-label={title}
        className="shrink-0 flex items-center px-3 border-l border-border text-muted-foreground hover:text-foreground hover:bg-muted/40 transition-colors">
        <ScanSearch className="h-4 w-4" />
      </Link>
    )
  }
  return (
    <Button variant="outline" size="sm" asChild className="h-7 px-2.5 text-xs" title={title}>
      <Link to={to}><ScanSearch className="h-3.5 w-3.5 mr-1" />{t('check.open')}</Link>
    </Button>
  )
}
