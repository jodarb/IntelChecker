import { useAuth } from '@/auth/context'
import { useFetchJson } from '@/hooks/useFetchJson'

/** Whether to offer "Upload to MISP": analyst or admin, and a share destination exists. */
export function useMispUpload(): boolean {
  const { can } = useAuth()
  const { data } = useFetchJson<unknown[]>(can('analyze') ? '/misp/targets' : null)
  return !!data?.length
}
