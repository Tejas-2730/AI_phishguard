import { useState, useCallback } from 'react'
import { NavLink, useNavigate } from 'react-router-dom'
import {
  LayoutDashboard, Search, History, Settings, Shield, UserCircle2, LogOut,
  AlertTriangle, FileText, Share2, Clock, Bot, BrainCircuit, Activity,
  ChevronLeft, ChevronRight, PanelLeftClose, PanelLeft, Radar, Network,
  Fingerprint, PanelLeftOpen,
  LucideIcon
} from 'lucide-react'
import { useAuthStore } from '@/store/authStore'
import { cn } from '@/lib/utils'
import { motion, AnimatePresence } from 'framer-motion'
import toast from 'react-hot-toast'
import { Badge } from '@/components/ui/badge'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import { useSocCounts } from '@/hooks/useSocCounts'

interface NavItem {
  to: string
  label: string
  icon: LucideIcon
  badge?: number
  badgeVariant?: 'danger' | 'warning' | 'info' | 'success'
}

const WORKSPACE_NAV: NavItem[] = [
  { to: '/dashboard', label: 'Command Center', icon: LayoutDashboard },
  { to: '/analyze', label: 'URL Analysis', icon: Search },
  { to: '/history', label: 'Scan History', icon: History },
]

const SOC_NAV: NavItem[] = [
  { to: '/soc/dashboard', label: 'SOC Dashboard', icon: Shield },
  { to: '/soc/alerts', label: 'Alerts', icon: AlertTriangle },
  { to: '/soc/cases', label: 'Cases', icon: FileText },
  { to: '/soc/hunting', label: 'Threat Hunting', icon: Radar },
  { to: '/soc/iocs', label: 'IOC Explorer', icon: Fingerprint },
]

const INTELLIGENCE_NAV: NavItem[] = [
  { to: '/soc/graph', label: 'Knowledge Graph', icon: Network },
  { to: '/soc/timeline', label: 'Event Timeline', icon: Clock },
  { to: '/soc/reports', label: 'Reports', icon: FileText },
]

const AI_NAV: NavItem[] = [
  { to: '/soc/assistant', label: 'AI Security Analyst', icon: Bot },
  { to: '/soc/brain', label: 'SOC Brain', icon: BrainCircuit },
]

const ACCOUNT_NAV: NavItem[] = [
  { to: '/profile', label: 'Profile', icon: UserCircle2 },
  { to: '/settings', label: 'Settings', icon: Settings },
]

const ADMIN_ITEM: NavItem = { to: '/admin', label: 'Admin Panel', icon: Shield }

interface SidebarProps {
  collapsed: boolean
  onToggle: () => void
  pinned: boolean
  onPin: () => void
}

function SidebarLink({ item, collapsed }: { item: NavItem; collapsed: boolean }) {
  return (
    <Tooltip delayDuration={collapsed ? 100 : 1000000}>
      <TooltipTrigger asChild>
        <NavLink to={item.to} className="block">
          {({ isActive }) => (
            <div
              className={cn(
                'group relative flex items-center gap-3 px-3 py-2 rounded-lg text-[13px] font-medium transition-all duration-200 cursor-pointer',
                isActive
                  ? 'text-primary-400'
                  : 'text-text-muted hover:bg-white/[0.04] hover:text-text-primary',
              )}
            >
              {isActive && (
                <motion.div
                  layoutId="sidebar-active"
                  className="absolute inset-0 bg-primary-500/[0.08] rounded-lg border border-primary-500/20"
                  transition={{ type: 'spring', stiffness: 350, damping: 32 }}
                />
              )}
              {isActive && (
                <span className="absolute left-0 top-1/2 -translate-y-1/2 h-4 w-0.5 rounded-full bg-primary-500 shadow-glow-blue" />
              )}
              <div className="relative flex items-center gap-3 w-full">
                <div className={cn(
                  'flex items-center justify-center shrink-0 transition-colors duration-200',
                  isActive ? 'text-primary-400' : 'text-text-muted group-hover:text-text-primary'
                )}>
                  <item.icon className="w-4 h-4" strokeWidth={2.2} />
                </div>
                {!collapsed && (
                  <>
                    <span className="flex-1 truncate">{item.label}</span>
                    {item.badge && item.badge > 0 && (
                      <span className={cn(
                        'min-w-[1.25rem] h-5 px-1.5 rounded-md text-[10px] font-bold flex items-center justify-center',
                        item.badgeVariant === 'danger' && 'bg-danger-500/15 text-danger-400 border border-danger-500/25',
                        item.badgeVariant === 'warning' && 'bg-warning-500/15 text-warning-400 border border-warning-500/25',
                        item.badgeVariant === 'success' && 'bg-success-500/15 text-success-400 border border-success-500/25',
                        (!item.badgeVariant || item.badgeVariant === 'info') && 'bg-primary-500/15 text-primary-400 border border-primary-500/25',
                      )}>
                        {item.badge > 99 ? '99+' : item.badge}
                      </span>
                    )}
                  </>
                )}
              </div>
            </div>
          )}
        </NavLink>
      </TooltipTrigger>
      {collapsed && (
        <TooltipContent side="right" className="flex items-center gap-2">
          <span>{item.label}</span>
          {item.badge && item.badge > 0 && (
            <Badge variant={item.badgeVariant || 'default'}>{item.badge}</Badge>
          )}
        </TooltipContent>
      )}
    </Tooltip>
  )
}

function NavGroup({
  title,
  items,
  collapsed,
}: {
  title: string
  items: NavItem[]
  collapsed: boolean
}) {
  return (
    <div className="space-y-0.5">
      {!collapsed && (
        <p className="px-3 pt-4 pb-1.5 text-[10px] font-bold text-text-muted uppercase tracking-[0.16em]">
          {title}
        </p>
      )}
      <div className="space-y-0.5">
        {items.map((item) => (
          <SidebarLink key={item.to} item={item} collapsed={collapsed} />
        ))}
      </div>
    </div>
  )
}

export default function Sidebar({ collapsed, onToggle, pinned, onPin }: SidebarProps) {
  const { user, isAdmin, logout } = useAuthStore()
  const navigate = useNavigate()
  const [searchQuery, setSearchQuery] = useState('')
  const counts = useSocCounts()

  const socItems: NavItem[] = SOC_NAV.map((item) => {
    if (item.to === '/soc/alerts') {
      return { ...item, badge: counts.alerts, badgeVariant: counts.criticalAlerts > 0 ? 'danger' : 'warning' as const }
    }
    if (item.to === '/soc/cases') return { ...item, badge: counts.activeCases, badgeVariant: 'info' as const }
    if (item.to === '/soc/iocs') return { ...item, badge: counts.iocs, badgeVariant: 'success' as const }
    return item
  })

  const handleLogout = async () => {
    await logout()
    toast.success('Signed out successfully')
    navigate('/login')
  }

  const allItems = [
    ...WORKSPACE_NAV,
    ...socItems,
    ...INTELLIGENCE_NAV,
    ...AI_NAV,
    ...ACCOUNT_NAV,
    ...(isAdmin() ? [ADMIN_ITEM] : []),
  ]

  const filteredItems = searchQuery
    ? allItems.filter((item) =>
        item.label.toLowerCase().includes(searchQuery.toLowerCase())
      )
    : null

  return (
    <TooltipProvider>
      <motion.aside
        initial={false}
        animate={{ width: collapsed ? 68 : 264 }}
        transition={{ duration: 0.25, ease: [0.25, 0.8, 0.35, 1] }}
        className={cn(
          'h-screen bg-gradient-sidebar border-r border-border/50 flex flex-col shrink-0 overflow-hidden',
          'relative z-30 bg-surface-secondary'
        )}
      >
        {/* Brand Header */}
        <div className={cn(
          'flex items-center h-16 shrink-0 border-b border-border/30',
          collapsed ? 'justify-center px-2' : 'px-4 justify-between'
        )}>
          {collapsed ? (
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-primary-500 to-ai-500 flex items-center justify-center shadow-lg shadow-primary-500/25">
              <Shield className="w-4.5 h-4.5 text-white" />
            </div>
          ) : (
            <>
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-primary-500 to-ai-500 flex items-center justify-center shadow-lg shadow-primary-500/25 shrink-0">
                  <Shield className="w-4.5 h-4.5 text-white" />
                </div>
                <div className="min-w-0">
                  <div className="font-display text-sm font-bold text-text-primary leading-tight tracking-tight">
                    PhishGuard
                  </div>
                  <div className="text-[9px] font-semibold text-text-muted uppercase tracking-[0.14em]">
                    Security Operations
                  </div>
                </div>
              </div>
              <button
                onClick={onPin}
                className={cn(
                  'p-1.5 rounded-lg transition-colors',
                  pinned ? 'text-primary-400 bg-primary-500/10' : 'text-text-muted hover:bg-white/[0.06] hover:text-text-secondary'
                )}
                title={pinned ? 'Unpin sidebar' : 'Pin sidebar'}
              >
                <PanelLeftClose className="w-3.5 h-3.5" />
              </button>
            </>
          )}
        </div>

        {/* Search */}
        {!collapsed && (
          <div className="px-3 pt-3">
            <div className="relative">
              <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-text-muted" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search navigation..."
                className="w-full h-9 rounded-lg bg-white/[0.04] border border-border/50 pl-9 pr-3 text-xs text-text-primary placeholder:text-text-muted focus:outline-none focus:border-primary-500/50 focus:ring-2 focus:ring-primary-500/10 transition-all duration-200"
              />
            </div>
          </div>
        )}

        {/* Navigation */}
        <ScrollArea className="flex-1 px-2.5 py-2">
          {filteredItems ? (
            <div className="space-y-0.5 pt-2">
              {filteredItems.map((item) => (
                <SidebarLink key={item.to} item={item} collapsed={collapsed} />
              ))}
              {filteredItems.length === 0 && (
                <p className="text-xs text-text-muted text-center py-8">No results found</p>
              )}
            </div>
          ) : (
            <div className={cn('pb-2', collapsed && 'space-y-3')}>
              <NavGroup title="Workspace" items={WORKSPACE_NAV} collapsed={collapsed} />
              <NavGroup title="SOC Operations" items={socItems} collapsed={collapsed} />
              <NavGroup title="Intelligence" items={INTELLIGENCE_NAV} collapsed={collapsed} />
              <NavGroup title="AI Capabilities" items={AI_NAV} collapsed={collapsed} />
              <NavGroup title="Account" items={ACCOUNT_NAV} collapsed={collapsed} />
              {isAdmin() && <NavGroup title="Administration" items={[ADMIN_ITEM]} collapsed={collapsed} />}
            </div>
          )}
        </ScrollArea>

        {/* Collapse Toggle */}
        <div className="px-2.5 py-2 border-t border-border/30">
          <button
            onClick={onToggle}
            className="flex items-center justify-center w-full h-8 rounded-lg text-text-muted hover:bg-white/[0.06] hover:text-text-secondary transition-colors"
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? <PanelLeftOpen className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
        </div>

        {/* User Footer */}
        {!collapsed && user && (
          <div className="px-3 py-3 border-t border-border/30 bg-white/[0.02]">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5 min-w-0">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-gradient-to-tr from-primary-600 to-ai-500 text-xs font-bold text-white">
                  {(user.full_name || user.email).charAt(0).toUpperCase()}
                </div>
                <div className="min-w-0">
                  <p className="text-xs font-semibold text-text-primary truncate">
                    {user.full_name || user.email}
                  </p>
                  <p className="text-[9px] font-medium text-text-muted uppercase tracking-wider">{user.role}</p>
                </div>
              </div>
              <button
                onClick={handleLogout}
                className="p-1.5 rounded-lg text-text-muted hover:text-danger-400 hover:bg-danger-500/10 transition-colors"
                title="Sign Out"
              >
                <LogOut className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}
      </motion.aside>
    </TooltipProvider>
  )
}
