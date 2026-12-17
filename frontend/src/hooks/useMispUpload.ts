import { useAuth } from '@/auth/context'
import { useFetchJson } from '@/hooks/useFetchJson'

/** Whether to offer "Upload to MISP": the user may share, and a share destination exists. */
export function useMispUpload(): boolean {
  const { can } = useAuth()
  const { data } = useFetchJson<unknown[]>(can('share') ? '/misp/targets' : null)
  return !!data?.length
}
