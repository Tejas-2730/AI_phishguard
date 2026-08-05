import { useState, useRef, useEffect, useCallback } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import {
  Bell, Search, ChevronDown, LogOut, UserCircle2,
  Settings, Command, MessageSquare, Plus,
  Menu, Shield, Bot, FileText, Activity, AlertTriangle, Sparkles,
} from 'lucide-react'
import { useAuthStore } from '@/store/authStore'
import { cn } from '@/lib/utils'
import { motion, AnimatePresence } from 'framer-motion'
import toast from 'react-hot-toast'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { socService } from '@/services/socService'
import type { SOCAlert } from '@/types/soc'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip'

interface NavbarProps {
  onMenuToggle?: () => void
  sidebarCollapsed?: boolean
}

const BREADCRUMB_MAP: Record<string, string> = {
  dashboard: 'Command Center',
  analyze: 'URL Analysis',
  history: 'Scan History',
  profile: 'Profile',
  settings: 'Settings',
  admin: 'Admin Panel',
  'soc/dashboard': 'SOC Dashboard',
  'soc/alerts': 'SOC Alerts',
  'soc/cases': 'SOC Cases',
  'soc/hunting': 'Threat Hunting',
  'soc/iocs': 'IOC Explorer',
  'soc/graph': 'Knowledge Graph',
  'soc/timeline': 'Timeline',
  'soc/reports': 'Reports',
  'soc/assistant': 'AI Security Analyst',
  'soc/brain': 'SOC Brain',
}

const QUICK_ACTIONS = [
  { label: 'New Scan', icon: Plus, action: '/analyze' },
  { label: 'AI Analyst', icon: Bot, action: '/soc/assistant' },
  { label: 'Reports', icon: FileText, action: '/soc/reports' },
]

function timeAgo(iso: string | null): string {
  if (!iso) return '—'
  const diff = Date.now() - new Date(iso).getTime()
  const mins = Math.floor(diff / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins}m ago`
  const hrs = Math.floor(mins / 60)
  if (hrs < 24) return `${hrs}h ago`
  return `${Math.floor(hrs / 24)}d ago`
}

export default function Navbar({ onMenuToggle }: NavbarProps) {
  const { user, logout } = useAuthStore()
  const location = useLocation()
  const navigate = useNavigate()
  const [notifOpen, setNotifOpen] = useState(false)
  const [notifications, setNotifications] = useState<SOCAlert[]>([])
  const [notifLoading, setNotifLoading] = useState(true)
  const notifRef = useRef<HTMLDivElement>(null)

  const pathSegments = location.pathname.split('/').filter(Boolean)

  const loadNotifications = useCallback(() => {
    socService
      .searchAlerts({ page_size: 8 })
      .then((res) => setNotifications(res.items || []))
      .catch(() => {})
      .finally(() => setNotifLoading(false))
  }, [])

  useEffect(() => {
    loadNotifications()
    const t = setInterval(loadNotifications, 30000)
    return () => clearInterval(t)
  }, [loadNotifications])

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setNotifOpen(false)
      }
    }
    document.addEventListener('mousedown', handleClickOutside)
    return () => document.removeEventListener('mousedown', handleClickOutside)
  }, [])

  const handleLogout = async () => {
    await logout()
    toast.success('Signed out successfully')
    navigate('/login')
  }

  const unresolved = notifications.filter((n) => n.status === 'new' || n.status === 'acknowledged')
  const unreadCount = unresolved.length
  const criticalCount = notifications.filter(
    (n) => (n.severity === 'critical' || n.severity === 'high') && n.status === 'new'
  ).length

  const variantFor = (severity: string): 'danger' | 'warning' | 'success' | 'info' =>
    severity === 'critical' || severity === 'high' ? 'danger'
    : severity === 'medium' ? 'warning'
    : severity === 'low' ? 'success'
    : 'info'

  return (
    <header className="sticky top-0 z-40 bg-surface-secondary/80 backdrop-blur-xl border-b border-border/40">
      <div className="flex h-16 items-center justify-between px-4 lg:px-6 gap-4">
        {/* Left Section */}
        <div className="flex items-center gap-3 min-w-0">
          <button
            onClick={onMenuToggle}
            className="lg:hidden p-2 rounded-lg text-text-muted hover:bg-white/[0.06] hover:text-text-primary transition-colors"
            aria-label="Open navigation"
          >
            <Menu className="w-4.5 h-4.5" />
          </button>

          {/* Breadcrumb */}
          <nav className="hidden sm:flex items-center gap-1.5 text-[13px]" aria-label="Breadcrumb">
            <span className="text-text-muted font-medium">PhishGuard</span>
            {pathSegments.map((segment, index) => (
              <span key={segment} className="flex items-center gap-1.5">
                <span className="text-text-muted">/</span>
                <span
                  className={cn(
                    index === pathSegments.length - 1
                      ? 'text-text-primary font-semibold'
                      : 'text-text-muted hover:text-text-secondary cursor-pointer'
                  )}
                >
                  {BREADCRUMB_MAP[pathSegments.slice(0, index + 1).join('/')] || segment}
                </span>
              </span>
            ))}
          </nav>
        </div>

        {/* Center - Global Search → Command Palette */}
        <div className="hidden md:block relative max-w-md w-full">
          <button
            onClick={() => window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true }))}
            className="w-full flex items-center gap-2.5 h-9 rounded-xl bg-white/[0.04] border border-border/50 pl-3 pr-2.5 text-sm text-text-muted transition-all duration-200 hover:border-border hover:bg-white/[0.06] cursor-text group"
          >
            <Search className="w-4 h-4 shrink-0" />
            <span className="flex-1 text-left text-[13px]">Search threats, domains, IOCs...</span>
            <kbd className="inline-flex items-center gap-0.5 rounded-md border border-border/50 bg-surface-card/60 px-1.5 py-0.5 text-[10px] font-medium text-text-muted group-hover:text-text-secondary">
              <Command className="w-2.5 h-2.5" />K
            </kbd>
          </button>
        </div>

        {/* Right Section */}
        <div className="flex items-center gap-1">
          {/* Quick Actions */}
          <TooltipProvider>
            <div className="hidden lg:flex items-center gap-1 mr-2">
              {QUICK_ACTIONS.map((action) => (
                <Tooltip key={action.label}>
                  <TooltipTrigger asChild>
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      onClick={() => navigate(action.action)}
                      className="hover:bg-white/[0.06]"
                    >
                      <action.icon className="w-4 h-4" />
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent>{action.label}</TooltipContent>
                </Tooltip>
              ))}
            </div>
          </TooltipProvider>

          {/* AI Analyst Shortcut */}
          <TooltipProvider>
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  onClick={() => navigate('/soc/assistant')}
                  className="relative hidden sm:flex hover:bg-ai-500/10 hover:text-ai-400"
                >
                  <Sparkles className="w-4 h-4 text-ai-400" />
                </Button>
              </TooltipTrigger>
              <TooltipContent>AI Security Analyst</TooltipContent>
            </Tooltip>
          </TooltipProvider>

          {/* Notifications */}
          <div ref={notifRef} className="relative">
            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => setNotifOpen(!notifOpen)}
                    className="relative hover:bg-white/[0.06]"
                    aria-label={`Notifications, ${unreadCount} unread`}
                  >
                    <Bell className="w-4 h-4" />
                    {unreadCount > 0 && (
                      <span className="absolute -top-0.5 -right-0.5 flex h-4 w-4 items-center justify-center rounded-full bg-danger-500 text-[9px] font-bold text-white ring-2 ring-surface-secondary">
                        {unreadCount > 9 ? '9+' : unreadCount}
                      </span>
                    )}
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Notifications</TooltipContent>
              </Tooltip>
            </TooltipProvider>

            <AnimatePresence>
              {notifOpen && (
                <motion.div
                  initial={{ opacity: 0, scale: 0.96, y: -8 }}
                  animate={{ opacity: 1, scale: 1, y: 0 }}
                  exit={{ opacity: 0, scale: 0.96, y: -8 }}
                  transition={{ duration: 0.15 }}
                  className="absolute right-0 top-full mt-2 w-[22rem] rounded-2xl border border-border/60 bg-surface-secondary shadow-elevated glass-blur overflow-hidden"
                >
                  <div className="flex items-center justify-between px-4 py-3 border-b border-border/30">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-text-primary">Notifications</span>
                      {criticalCount > 0 && (
                        <Badge variant="danger" dot pulse>{criticalCount} critical</Badge>
                      )}
                    </div>
                    <button
                      onClick={() => navigate('/soc/alerts')}
                      className="text-[11px] text-primary-400 font-medium hover:text-primary-300 transition-colors"
                    >
                      View all alerts
                    </button>
                  </div>
                  <div className="max-h-80 overflow-y-auto py-1">
                    {notifLoading ? (
                      <div className="px-4 py-6 space-y-3">
                        {[0, 1, 2].map((i) => (
                          <div key={i} className="skeleton h-12 w-full" />
                        ))}
                      </div>
                    ) : notifications.length === 0 ? (
                      <div className="flex flex-col items-center justify-center py-10 text-center">
                        <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-success-500/10 border border-success-500/20 mb-3">
                          <Shield className="w-5 h-5 text-success-400" />
                        </div>
                        <p className="text-sm font-medium text-text-primary">All clear</p>
                        <p className="text-xs text-text-muted mt-1">No security alerts right now.</p>
                      </div>
                    ) : (
                      notifications.map((notif) => (
                        <button
                          key={notif.id}
                          onClick={() => {
                            setNotifOpen(false)
                            navigate('/soc/alerts')
                          }}
                          className={cn(
                            'w-full text-left flex gap-3 px-4 py-3 transition-colors hover:bg-white/[0.03] border-b border-border/20 last:border-0',
                            notif.status === 'new' && 'bg-primary-500/[0.04]'
                          )}
                        >
                          <div className={cn(
                            'flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border shrink-0',
                            notif.severity === 'critical' || notif.severity === 'high'
                              ? 'bg-danger-500/10 text-danger-400 border-danger-500/20'
                              : notif.severity === 'medium'
                                ? 'bg-warning-500/10 text-warning-400 border-warning-500/20'
                                : 'bg-success-500/10 text-success-400 border-success-500/20'
                          )}>
                            {notif.severity === 'critical' || notif.severity === 'high'
                              ? <AlertTriangle className="w-3.5 h-3.5" />
                              : <Activity className="w-3.5 h-3.5" />}
                          </div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="text-xs font-semibold text-text-primary truncate">{notif.title}</span>
                              {notif.status === 'new' && (
                                <span className="w-1.5 h-1.5 rounded-full bg-danger-500 shrink-0" />
                              )}
                            </div>
                            <p className="text-[11px] text-text-muted mt-0.5 truncate">
                              {notif.description || notif.domain || 'Security alert'}
                            </p>
                            <div className="flex items-center gap-2 mt-1">
                              <Badge variant={variantFor(notif.severity)} className="text-[8px] px-1.5 py-px rounded">
                                {notif.severity}
                              </Badge>
                              <span className="text-[10px] text-text-muted">{timeAgo(notif.created_at)}</span>
                            </div>
                          </div>
                        </button>
                      ))
                    )}
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>

          {/* User Menu */}
          {user && (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="ghost" size="icon-sm" className="ml-1 gap-2 px-2 hidden sm:flex hover:bg-white/[0.06]">
                  <div className="flex items-center gap-2">
                    <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-tr from-primary-600 to-ai-500 text-[10px] font-bold text-white">
                      {(user.full_name || user.email).charAt(0).toUpperCase()}
                    </div>
                    <div className="hidden lg:block text-left">
                      <p className="text-xs font-semibold text-text-primary leading-tight">
                        {user.full_name || user.email}
                      </p>
                      <p className="text-[9px] text-text-muted uppercase tracking-wider">{user.role}</p>
                    </div>
                    <ChevronDown className="w-3 h-3 text-text-muted hidden lg:block" />
                  </div>
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-56">
                <DropdownMenuLabel>
                  <div className="flex flex-col">
                    <span className="text-sm font-semibold text-text-primary">{user.full_name || 'User'}</span>
                    <span className="text-xs text-text-muted font-normal">{user.email}</span>
                  </div>
                </DropdownMenuLabel>
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={() => navigate('/profile')}>
                  <UserCircle2 className="w-4 h-4" />
                  Profile
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => navigate('/settings')}>
                  <Settings className="w-4 h-4" />
                  Settings
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => navigate('/soc/assistant')}>
                  <MessageSquare className="w-4 h-4" />
                  AI Security Analyst
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => navigate('/soc/dashboard')}>
                  <Activity className="w-4 h-4" />
                  SOC Dashboard
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={handleLogout} className="text-danger-400 focus:text-danger-400">
                  <LogOut className="w-4 h-4" />
                  Sign Out
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          )}
        </div>
      </div>
    </header>
  )
}
