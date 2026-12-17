import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useAuth } from '@/auth/context'
import { QuotaContext, type Quota } from '@/hooks/useQuota'
import { apiJson } from '@/lib/api'

/** Keeps the user's lookup tokens for the header, the account page and the bulk lookup. */
export function QuotaProvider({ children }: { children: ReactNode }) {
  const { can } = useAuth()
  const metered = can('analyze') && !can('admin')
  const [quota, setQuota] = useState<Quota | null>(null)

  const refresh = useCallback(() => {
    if (!metered) return
    // Display only: a failure keeps the last known balance, the backend decides on each lookup.
    apiJson<Quota | null>('/quota').then(setQuota).catch(() => {})
  }, [metered])

  // Also when coming back to the tab: they may have been renewed, or spent through the API.
  useEffect(() => {
    refresh()
    window.addEventListener('focus', refresh)
    return () => window.removeEventListener('focus', refresh)
  }, [refresh])

  const value = useMemo(() => ({ quota: metered ? quota : null, refresh }), [metered, quota, refresh])
  return <QuotaContext.Provider value={value}>{children}</QuotaContext.Provider>
}
