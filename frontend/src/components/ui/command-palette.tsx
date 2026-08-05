import { useState, useEffect, useRef, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Search, LayoutDashboard, Shield, AlertTriangle, FileText, Activity,
  Settings, UserCircle2, History, Bot, BrainCircuit, Share2, Clock,
  Globe, Server, Users, Command, ArrowRight,
} from 'lucide-react'
import { cn } from '@/lib/utils'
import { motion, AnimatePresence } from 'framer-motion'

interface CommandItem {
  id: string
  label: string
  description?: string
  icon: React.ElementType
  action: () => void
  category: string
  shortcut?: string
}

interface CommandPaletteProps {
  open: boolean
  onClose: () => void
}

export function CommandPalette({ open, onClose }: CommandPaletteProps) {
  const [query, setQuery] = useState('')
  const [selectedIndex, setSelectedIndex] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLDivElement>(null)
  const navigate = useNavigate()

  const commands: CommandItem[] = [
    // Pages
    { id: 'go-dashboard', label: 'Go to Dashboard', description: 'Security Command Center', icon: LayoutDashboard, action: () => navigate('/dashboard'), category: 'Pages', shortcut: 'G D' },
    { id: 'go-analyze', label: 'Analyze URL', description: 'Scan a website for threats', icon: Shield, action: () => navigate('/analyze'), category: 'Pages', shortcut: 'G A' },
    { id: 'go-history', label: 'View History', description: 'Recent scan activity', icon: History, action: () => navigate('/history'), category: 'Pages', shortcut: 'G H' },
    { id: 'go-soc', label: 'SOC Dashboard', description: 'Security Operations Center', icon: Activity, action: () => navigate('/soc/dashboard'), category: 'Pages', shortcut: 'G S' },
    { id: 'go-alerts', label: 'SOC Alerts', description: 'Active security alerts', icon: AlertTriangle, action: () => navigate('/soc/alerts'), category: 'Pages' },
    { id: 'go-cases', label: 'SOC Cases', description: 'Incident case management', icon: FileText, action: () => navigate('/soc/cases'), category: 'Pages' },
    { id: 'go-hunting', label: 'Threat Hunting', description: 'Proactive threat search', icon: Search, action: () => navigate('/soc/hunting'), category: 'Pages' },
    { id: 'go-iocs', label: 'IOC Explorer', description: 'Indicators of Compromise', icon: Shield, action: () => navigate('/soc/iocs'), category: 'Pages' },
    { id: 'go-graph', label: 'Knowledge Graph', description: 'Visual threat intelligence', icon: Share2, action: () => navigate('/soc/graph'), category: 'Pages' },
    { id: 'go-timeline', label: 'Event Timeline', description: 'Security event chronology', icon: Clock, action: () => navigate('/soc/timeline'), category: 'Pages' },
    { id: 'go-reports', label: 'Reports', description: 'Security intelligence reports', icon: FileText, action: () => navigate('/soc/reports'), category: 'Pages' },
    { id: 'go-assistant', label: 'AI Assistant', description: 'AI security analyst', icon: Bot, action: () => navigate('/soc/assistant'), category: 'Pages', shortcut: 'G I' },
    { id: 'go-brain', label: 'SOC Brain', description: 'Autonomous decision engine', icon: BrainCircuit, action: () => navigate('/soc/brain'), category: 'Pages' },
    { id: 'go-profile', label: 'Profile', description: 'Account settings', icon: UserCircle2, action: () => navigate('/profile'), category: 'Account' },
    { id: 'go-settings', label: 'Settings', description: 'System preferences', icon: Settings, action: () => navigate('/settings'), category: 'Account' },
    // Actions
    { id: 'new-scan', label: 'New URL Scan', description: 'Start a new phishing analysis', icon: Search, action: () => navigate('/analyze'), category: 'Actions', shortcut: 'N' },
    { id: 'view-reports', label: 'Generate Report', description: 'Create security report', icon: FileText, action: () => navigate('/soc/reports'), category: 'Actions' },
  ]

  const filtered = query
    ? commands.filter(c =>
        c.label.toLowerCase().includes(query.toLowerCase()) ||
        c.description?.toLowerCase().includes(query.toLowerCase()) ||
        c.category.toLowerCase().includes(query.toLowerCase())
      )
    : commands

  const reset = useCallback(() => {
    setQuery('')
    setSelectedIndex(0)
  }, [])

  useEffect(() => {
    if (open) {
      setTimeout(() => inputRef.current?.focus(), 50)
    } else {
      reset()
    }
  }, [open, reset])

  useEffect(() => {
    setSelectedIndex(0)
  }, [query])

  useEffect(() => {
    if (!open) return
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { e.preventDefault(); onClose(); return }
      if (e.key === 'ArrowDown') { e.preventDefault(); setSelectedIndex(i => Math.min(i + 1, filtered.length - 1)) }
      if (e.key === 'ArrowUp') { e.preventDefault(); setSelectedIndex(i => Math.max(i - 1, 0)) }
      if (e.key === 'Enter' && filtered[selectedIndex]) {
        e.preventDefault()
        filtered[selectedIndex].action()
        onClose()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [open, filtered, selectedIndex, onClose])

  // Scroll selected into view
  useEffect(() => {
    if (listRef.current) {
      const el = listRef.current.children[selectedIndex] as HTMLElement
      el?.scrollIntoView({ block: 'nearest' })
    }
  }, [selectedIndex])

  // Group commands by category
  const grouped = filtered.reduce<Record<string, CommandItem[]>>((acc, cmd) => {
    if (!acc[cmd.category]) acc[cmd.category] = []
    acc[cmd.category].push(cmd)
    return acc
  }, {})

  let globalIndex = 0

  return (
    <AnimatePresence>
      {open && (
        <>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm"
            onClick={onClose}
          />
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: -20 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: -20 }}
            transition={{ duration: 0.15, ease: 'easeOut' }}
            role="dialog"
            aria-modal="true"
            aria-label="Command palette"
            className="fixed top-[15%] left-1/2 -translate-x-1/2 z-50 w-full max-w-xl"
          >
            <div className="rounded-2xl border border-border/50 bg-surface-secondary shadow-modal backdrop-blur-xl overflow-hidden">
              {/* Search Input */}
              <div className="flex items-center gap-3 px-5 py-3.5 border-b border-border/30">
                <Search className="w-5 h-5 text-text-muted shrink-0" />
                <input
                  ref={inputRef}
                  type="text"
                  value={query}
                  onChange={e => setQuery(e.target.value)}
                  placeholder="Search pages, threats, entities..."
                  aria-label="Search commands"
                  className="flex-1 bg-transparent border-none text-sm text-text-primary placeholder:text-text-muted focus:outline-none"
                />
                <kbd className="hidden sm:inline-flex items-center gap-0.5 rounded-md border border-border/50 bg-surface-card/60 px-1.5 py-0.5 text-[10px] font-medium text-text-muted">
                  <Command className="w-2.5 h-2.5" />K
                </kbd>
              </div>

              {/* Results */}
              <div ref={listRef} className="max-h-80 overflow-y-auto p-2 space-y-1">
                {Object.entries(grouped).map(([category, items]) => (
                  <div key={category}>
                    <p className="px-3 py-1.5 text-[10px] font-semibold text-text-muted uppercase tracking-widest">
                      {category}
                    </p>
                    {items.map((cmd) => {
                      const currentIndex = globalIndex++
                      const isSelected = currentIndex === selectedIndex
                      return (
                        <button
                          key={cmd.id}
                          onClick={() => { cmd.action(); onClose() }}
                          onMouseEnter={() => setSelectedIndex(currentIndex)}
                          className={cn(
                            'flex items-center gap-3 w-full px-3 py-2.5 rounded-xl text-left transition-all duration-150',
                            isSelected
                              ? 'bg-primary-500/10 text-text-primary'
                              : 'text-text-secondary hover:bg-surface-card/40 hover:text-text-primary'
                          )}
                        >
                          <div className={cn(
                            'flex items-center justify-center w-8 h-8 rounded-lg shrink-0',
                            isSelected ? 'bg-primary-500/15 text-primary-400' : 'bg-surface-card/40 text-text-muted'
                          )}>
                            <cmd.icon className="w-4 h-4" />
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className="text-sm font-medium truncate">{cmd.label}</p>
                            {cmd.description && (
                              <p className="text-xs text-text-muted truncate">{cmd.description}</p>
                            )}
                          </div>
                          {cmd.shortcut && (
                            <kbd className="hidden sm:inline-flex items-center gap-0.5 rounded-md border border-border/30 bg-surface-card/40 px-1.5 py-0.5 text-[10px] font-medium text-text-muted">
                              {cmd.shortcut}
                            </kbd>
                          )}
                          {isSelected && <ArrowRight className="w-4 h-4 text-primary-400 shrink-0" />}
                        </button>
                      )
                    })}
                  </div>
                ))}
                {filtered.length === 0 && (
                  <div className="py-8 text-center text-sm text-text-muted">
                    No results found for &ldquo;{query}&rdquo;
                  </div>
                )}
              </div>

              {/* Footer */}
              <div className="flex items-center gap-4 px-5 py-2.5 border-t border-border/30 bg-surface-card/20">
                <div className="flex items-center gap-1.5 text-[10px] text-text-muted">
                  <kbd className="rounded border border-border/30 px-1 py-0.5 font-medium">↑↓</kbd>
                  <span>Navigate</span>
                </div>
                <div className="flex items-center gap-1.5 text-[10px] text-text-muted">
                  <kbd className="rounded border border-border/30 px-1 py-0.5 font-medium">↵</kbd>
                  <span>Open</span>
                </div>
                <div className="flex items-center gap-1.5 text-[10px] text-text-muted">
                  <kbd className="rounded border border-border/30 px-1 py-0.5 font-medium">Esc</kbd>
                  <span>Close</span>
                </div>
              </div>
            </div>
          </motion.div>
        </>
      )}
    </AnimatePresence>
  )
}
