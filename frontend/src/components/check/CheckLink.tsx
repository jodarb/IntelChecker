import { Link } from 'react-router-dom'
import { ScanSearch } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useAuth } from '@/auth/context'
import { useI18n } from '@/i18n/useI18n'
import { checkUrl } from '@/lib/check'

/**
 * "Check": opens the Check tab with this artifact typed in, without running it. Nothing when
 * the user can't use Check or Check can't search this kind of artifact. `icon` is the bare
 * icon of a History row.
 */
export default function CheckLink({ type, indicator, icon = false }: { type: string; indicator: string; icon?: boolean }) {
  const { t } = useI18n()
  const { can } = useAuth()
  const to = checkUrl(type, indicator)
  if (!can('check') || !to) return null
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
