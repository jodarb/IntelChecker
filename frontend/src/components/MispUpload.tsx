import { ExternalLink, Upload } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Button } from '@/components/ui/button'
import { useFetchJson } from '@/hooks/useFetchJson'
import { useMispUpload } from '@/hooks/useMispUpload'
import { useI18n } from '@/i18n/useI18n'
import { mispEventUrl, mispTypesFor } from '@/lib/mispEvent'

/** An event uploaded from here (GET /misp/events). */
export interface MispExport {
  id: number
  timestamp: string
  username: string | null
  instance_id: string
  instance_name: string
  info: string
  event_id: string
  event_url: string
  published: boolean
  attributes: number
}

/** "Upload to MISP" for one saved lookup; nothing when no instance accepts uploads. */
export function MispUploadButton({ historyId, type, indicator }: {
  historyId: number | null; type: string; indicator: string
}) {
  const { t } = useI18n()
  const canUpload = useMispUpload()
  if (!canUpload || historyId == null || mispTypesFor(type, indicator).length === 0) return null
  return (
    <Button variant="outline" size="sm" asChild className="h-7 px-2.5 text-xs" title={t('mispEvent.openTitle')}>
      <Link to={mispEventUrl([historyId])}><Upload className="h-3.5 w-3.5 mr-1" />{t('mispEvent.open')}</Link>
    </Button>
  )
}

/** The MISP events this artifact was uploaded to, if any. */
export function MispUploadedNote({ type, indicator }: { type: string; indicator: string }) {
  const { t } = useI18n()
  const { data } = useFetchJson<MispExport[]>(
    mispTypesFor(type, indicator).length > 0 ? `/misp/events?indicator=${encodeURIComponent(indicator)}` : null)
  if (!data?.length) return null
  return (
    <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
      <span className="inline-flex items-center gap-1"><Upload className="h-3 w-3" />{t('mispEvent.uploaded')}</span>
      {data.slice(0, 5).map(e => (
        <a key={e.id} href={e.event_url} target="_blank" rel="noreferrer" title={e.info}
          className="inline-flex items-center gap-1 text-primary hover:underline">
          {t('mispEvent.uploadedLink', { id: e.event_id, name: e.instance_name })}<ExternalLink className="h-3 w-3" />
        </a>
      ))}
    </p>
  )
}
