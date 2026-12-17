import { useAuth } from '@/auth/context'
import { useEngines } from '@/hooks/useEngines'

/** Whether this user can create MISP events: analyst or admin, and an instance accepts them. */
export function useMispUpload(): boolean {
  const { can } = useAuth()
  const { status } = useEngines()
  return can('analyze') && !!status && Object.values(status).some(s => s.upload)
}
