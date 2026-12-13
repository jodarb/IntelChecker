import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search, ListPlus } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import Layout from '@/components/Layout'
import EngineStatusPanel from '@/components/EngineStatusPanel'
import { useI18n } from '@/i18n/useI18n'
import { ARTIFACT_TYPES } from '@/registry'
import { normalizeIndicator } from '@/lib/detect'
import BulkLookupModal from '@/components/BulkLookupModal'

export default function HomePage() {
  const navigate = useNavigate()
  const { t } = useI18n()
  const [query, setQuery] = useState('')
  const [iocType, setIocType] = useState('ip')
  const [bulkOpen, setBulkOpen] = useState(false)

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    const q = query.trim()
    if (!q) return
    navigate(`/results?indicator=${encodeURIComponent(normalizeIndicator(q, iocType))}&type=${iocType}`)
  }

  return (
    <Layout tab="artifacts">
      <main className="flex-1 flex flex-col items-center justify-start px-4 pt-16 pb-10 gap-8">
        <div className="text-center space-y-2">
          <h1 className="text-3xl font-bold tracking-tight text-foreground">{t('home.title')}</h1>
          <p className="text-muted-foreground text-sm">{t('home.subtitle')}</p>
        </div>

        <form onSubmit={handleSubmit} className="w-full max-w-2xl flex flex-col gap-3">
          <div className="flex gap-2">
            <Select value={iocType} onValueChange={setIocType}>
              <SelectTrigger className="w-44 shrink-0">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {ARTIFACT_TYPES.map(type => (
                  <SelectItem key={type} value={type}>
                    {t(`type.${type}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Input
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder={t('home.placeholder')}
              className="flex-1"
              autoFocus
            />
          </div>
          <div className="flex gap-2">
            <Button type="submit" className="flex-1 gap-2" disabled={!query.trim()}>
              <Search className="h-4 w-4" />
              {t('home.analyze')}
            </Button>
            <Button type="button" variant="outline" className="gap-2" onClick={() => setBulkOpen(true)} title={t('bulk.openTitle')}>
              <ListPlus className="h-4 w-4" />
              {t('bulk.open')}
            </Button>
          </div>
        </form>
        <BulkLookupModal open={bulkOpen} onClose={() => setBulkOpen(false)} />

        <EngineStatusPanel selectedType={iocType} />
      </main>
    </Layout>
  )
}
