import { useEffect, useRef, useState } from 'react'
import { Search, History, SlidersHorizontal, BookOpen, LogOut, UserRound, TriangleAlert, Users, Plug, Crosshair, Building2, VenetianMask, Menu, X, Share2, ScanSearch } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Button } from '@/components/ui/button'
import HeaderControls from '@/components/HeaderControls'
import { QuotaChip } from '@/components/QuotaInfo'
import { useAuth } from '@/auth/context'
import { companyLogo } from '@/lib/companyLogo'
import { rich } from '@/i18n/rich'
import { useI18n } from '@/i18n/useI18n'

export type SearchTab = 'artifacts' | 'actors' | 'companies' | 'check' | 'share'

interface LayoutProps {
  children: React.ReactNode
  /** Shows the search tabs under the header, with this one active (search and result pages) */
  tab?: SearchTab
}

// The tabs right under the header, not in the header menu: they are the app's workspaces, the
// menu holds everything else (history, admin, docs). Two groups, each with a small title above:
// External — the three search tools that query intel sources (artifacts / IOCs, threat actors,
// companies) — and Internal — Check (looking for an artifact in the customers' /
// own security tools) and Share (uploading artifacts to MISP), same style as the others. Both
// groups are centred in the row, with a vertical divider between them.
// The row never scrolls: on narrow screens tabs other than the active one show only their icon
// (the label stays for screen readers and as a tooltip), and labels truncate before overflowing.
type TabDef = { id: SearchTab; to: string; icon: React.ReactNode; label: string }

function TabGroup({ id, title, tabs, active, className = '' }: { id: string; title: string; tabs: TabDef[]; active: SearchTab; className?: string }) {
  if (tabs.length === 0) return null
  return (
    <div role="group" aria-labelledby={id} className={`flex flex-col min-w-0 ${className}`}>
      <span id={id} className="px-3 lg:px-5 pt-2 text-center text-xs lg:text-sm font-semibold uppercase tracking-wider text-muted-foreground/80 truncate select-none">
        {title}
      </span>
      <div className="flex gap-0.5 sm:gap-1 min-w-0">
        {tabs.map(tab => {
          const on = tab.id === active
          return (
            <Link
              key={tab.id}
              to={tab.to}
              aria-current={on ? 'page' : undefined}
              title={tab.label}
              className={`search-tab inline-flex items-center gap-2 px-3 lg:px-5 pt-1.5 pb-2.5 whitespace-nowrap min-w-0 -mb-px border-b-[3px] rounded-t-md text-sm lg:text-base transition-colors ${
                on ? 'font-semibold text-foreground' : 'font-medium border-transparent text-muted-foreground hover:text-foreground hover:bg-muted/40 hover:border-border'
              }`}
            >
              <span className="shrink-0">{tab.icon}</span>
              <span className={`truncate ${on ? '' : 'sr-only md:not-sr-only'}`}>{tab.label}</span>
            </Link>
          )
        })}
      </div>
    </div>
  )
}

function SearchTabs({ active }: { active: SearchTab }) {
  const { t } = useI18n()
  const { can } = useAuth()
  const external: TabDef[] = [
    { id: 'artifacts', to: '/', icon: <Crosshair className="h-5 w-5" />, label: t('tabs.artifacts') },
    { id: 'actors', to: '/actors', icon: <VenetianMask className="h-5 w-5" />, label: t('tabs.actors') },
    { id: 'companies', to: '/companies', icon: <Building2 className="h-5 w-5" />, label: t('tabs.companies') },
  ]
  const internal: TabDef[] = [
    ...(can('check') ? [{ id: 'check' as const, to: '/check', icon: <ScanSearch className="h-5 w-5" />, label: t('tabs.check') }] : []),
    ...(can('share') ? [{ id: 'share' as const, to: '/share', icon: <Share2 className="h-5 w-5" />, label: t('tabs.share') }] : []),
  ]
  return (
    <nav aria-label={t('tabs.label')} className="border-b border-border px-2 sm:px-6 flex justify-center gap-2 sm:gap-6 shrink-0 bg-muted/10">
      <TabGroup id="tabs-external" title={t('tabs.external')} tabs={external} active={active} />
      {internal.length > 0 && <div aria-hidden className="w-px self-stretch my-2 bg-border shrink-0" />}
      <TabGroup id="tabs-internal" title={t('tabs.internal')} tabs={internal} active={active} />
    </nav>
  )
}

// Logo of the company running the app (optional), next to the brand behind a thin divider and
// smaller than it; on phones it goes below. CSS picks the file of the current theme.
function CompanyLogo({ logo }: { logo: NonNullable<typeof companyLogo> }) {
  const { t } = useI18n()
  const size = 'h-6 md:h-9 w-auto max-w-48 object-contain object-left'
  return (
    <div className="shrink-0 md:border-l md:border-border md:pl-5 md:py-2">
      <img src={logo.light} alt={t('layout.companyLogo')} className={`${size} dark:hidden`} />
      <img src={logo.dark} alt={t('layout.companyLogo')} className={`${size} hidden dark:block`} />
    </div>
  )
}

// Header menu entry. Between `md` and `xl` the labels don't fit next to the brand:
// icon only, with the label as tooltip / accessible name (phones use the drop-down).
// With a company logo next to the brand, the labels need a wider screen.
const navLabelClass = companyLogo ? 'hidden min-[1640px]:inline' : 'hidden xl:inline'

function NavItem({ to, icon, label }: { to: string; icon: React.ReactNode; label: string }) {
  return (
    <Button variant="ghost" size="sm" asChild className="gap-1.5" title={label}>
      <Link to={to} aria-label={label}>
        {icon}
        <span className={navLabelClass}>{label}</span>
      </Link>
    </Button>
  )
}

export default function Layout({ children, tab }: LayoutProps) {
  const { t } = useI18n()
  const { user, can, logout } = useAuth()
  const [menuOpen, setMenuOpen] = useState(false)
  const menuRef = useRef<HTMLDivElement>(null)

  // The drop-down closes with Escape or a click outside it.
  useEffect(() => {
    if (!menuOpen) return
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setMenuOpen(false) }
    const onDown = (e: MouseEvent) => { if (!menuRef.current?.contains(e.target as Node)) setMenuOpen(false) }
    window.addEventListener('keydown', onKey)
    window.addEventListener('mousedown', onDown)
    return () => { window.removeEventListener('keydown', onKey); window.removeEventListener('mousedown', onDown) }
  }, [menuOpen])

  const nav: { to: string; icon: React.ReactNode; label: string }[] = [
    // Back to the search tools from anywhere (history, admin, docs…)
    ...(can('analyze') ? [{ to: '/', icon: <Search className="h-4 w-4" />, label: t('layout.search') }] : []),
    { to: '/history', icon: <History className="h-4 w-4" />, label: t('layout.history') },
    ...(can('admin') ? [
      { to: '/admin', icon: <SlidersHorizontal className="h-4 w-4" />, label: t('layout.admin') },
      { to: '/users', icon: <Users className="h-4 w-4" />, label: t('layout.users') },
      { to: '/connectors', icon: <Plug className="h-4 w-4" />, label: t('layout.connectors') },
    ] : []),
    { to: '/docs', icon: <BookOpen className="h-4 w-4" />, label: t('layout.docs') },
  ]

  return (
    <div className="min-h-screen bg-background flex flex-col">
      <header className="border-b border-border px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 shrink-0">
        {/* Brand, with the default admin / admin password warning right below the logo */}
        <div className="flex flex-col items-start gap-1.5 min-w-0">
        <div className="flex flex-col md:flex-row items-start md:items-center gap-x-5 gap-y-2">
        <Link to="/" aria-label={t('layout.home')} className="flex items-center gap-3 hover:opacity-85 transition-opacity">
          <img src="/app-logo.png" alt="" className="h-14 sm:h-20 w-auto" />
          <span className="brand-wordmark flex flex-col">
            <span className="text-[2rem] sm:text-[2.75rem]">
              <span className="brand-ink">INTEL</span><span className="brand-steel">CHECKER</span>
            </span>
            <span className="brand-tagline hidden sm:block text-[0.6rem] font-semibold uppercase text-muted-foreground mt-1 pl-0.5">
              {t('layout.tagline')}
            </span>
          </span>
        </Link>
        {companyLogo && <CompanyLogo logo={companyLogo} />}
        </div>
        {user?.default_password && (
          <div role="alert" className="inline-flex items-center gap-2 px-3 py-1.5 rounded-md border-2 border-yellow-500/60 bg-yellow-500/10 text-xs sm:whitespace-nowrap text-yellow-800 dark:text-yellow-200">
            <TriangleAlert className="h-4 w-4 shrink-0 text-yellow-600 dark:text-yellow-400" />
            <span>{rich(t('auth.defaultPasswordWarning'))}</span>
          </div>
        )}
        </div>
        {/* Wide screens: the menu in the header (labels when they fit, see NavItem; icons below) */}
        <div className="ml-auto hidden md:flex flex-wrap items-center gap-1">
          {nav.map(n => <NavItem key={n.to} {...n} />)}
          <HeaderControls />
          {user && (
            <div className="ml-2 pl-2 border-l border-border flex items-center gap-1">
              <Button variant="ghost" size="sm" asChild className="gap-1.5" title={t('auth.account')}>
                <Link to="/account">
                  <UserRound className="h-4 w-4" />
                  <span className="flex flex-col items-start leading-tight">
                    <span className="text-sm">{user.username}</span>
                    <span className="text-[0.65rem] text-muted-foreground uppercase tracking-wide">{t(`role.${user.role}`)}</span>
                  </span>
                </Link>
              </Button>
              <QuotaChip />
              <Button variant="ghost" size="icon" onClick={() => logout()} aria-label={t('auth.signOut')} title={t('auth.signOut')}>
                <LogOut className="h-4 w-4" />
              </Button>
            </div>
          )}
        </div>
        {/* Phones: one menu button, the entries with their labels in a drop-down */}
        <div ref={menuRef} className="ml-auto md:hidden relative">
          <Button variant="ghost" size="icon" onClick={() => setMenuOpen(o => !o)}
            aria-expanded={menuOpen} aria-controls="app-menu" aria-label={t('layout.menu')}>
            {menuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </Button>
          {menuOpen && (
            <div id="app-menu" className="absolute right-0 top-full mt-2 z-50 w-64 rounded-lg border border-border bg-background shadow-xl p-2 flex flex-col gap-1"
              onClick={e => { if ((e.target as HTMLElement).closest('a')) setMenuOpen(false) }}>
              {nav.map(n => (
                <Link key={n.to} to={n.to} className="flex items-center gap-2 px-3 py-2 rounded-md text-sm hover:bg-muted/60">
                  {n.icon}{n.label}
                </Link>
              ))}
              <div className="flex items-center gap-1 px-2 py-1 border-t border-border mt-1 pt-2"><HeaderControls /></div>
              {user && (
                <div className="flex items-center justify-between gap-1 border-t border-border mt-1 pt-1">
                  <Link to="/account" className="flex items-center gap-2 px-3 py-2 rounded-md text-sm hover:bg-muted/60 min-w-0">
                    <UserRound className="h-4 w-4 shrink-0" />
                    <span className="truncate">{user.username}</span>
                    <span className="text-[0.65rem] text-muted-foreground uppercase tracking-wide">{t(`role.${user.role}`)}</span>
                  </Link>
                  <QuotaChip />
                  <Button variant="ghost" size="icon" onClick={() => logout()} aria-label={t('auth.signOut')} title={t('auth.signOut')}>
                    <LogOut className="h-4 w-4" />
                  </Button>
                </div>
              )}
            </div>
          )}
        </div>
      </header>
      {tab && can('analyze') && <SearchTabs active={tab} />}
      {children}
    </div>
  )
}
