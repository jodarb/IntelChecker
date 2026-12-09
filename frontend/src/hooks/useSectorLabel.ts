import { useI18n } from '@/i18n/useI18n'
import type { MessageKey } from '@/i18n/types'
import { SECTORS } from '@/lib/landscape'

/** A landscape sector, translated ("Healthcare" → "Sanidad"); "unknown" for none. */
export function useSectorLabel() {
  const { t } = useI18n()
  return (s: string | null | undefined) => (s ? (SECTORS.includes(s) ? t(`sector.${s}` as MessageKey) : s) : t('ls.unknown'))
}
