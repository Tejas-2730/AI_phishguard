import { useCallback, useEffect, useState } from 'react'
import { Clock, Search, RefreshCw, AlertTriangle, Activity, ShieldAlert } from 'lucide-react'
import { motion } from 'framer-motion'
import { PageHeader } from '@/components/ui/page-header'
import { Card } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { EmptyState } from '@/components/ui/empty-state'
import { socService } from '@/services/socService'
import type { SOCTimelineEvent } from '@/types/soc'
import { cn } from '@/lib/utils'

const typeStyles: Record<string, string> = {
  alert: 'border-danger-500/30 bg-danger-500/5',
  case: 'border-primary-500/30 bg-primary-500/5',
  intel: 'border-warning-500/30 bg-warning-500/5',
  scan: 'border-success-500/30 bg-success-500/5',
  workflow: 'border-primary-400/30 bg-primary-400/5',
  system: 'border-neutral-500/30 bg-neutral-500/5',
}
const typeIcons: Record<string, any> = { alert: ShieldAlert, case: Activity, scan: Activity, intel: Clock, workflow: Activity, system: Clock }

export default function TimelinePage() {
  const [events, setEvents] = useState<SOCTimelineEvent[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [eventType, setEventType] = useState('all')
  const [minSeverity, setMinSeverity] = useState('all')
  const [page, setPage] = useState(1)
  const pageSize = 25

  const load = useCallback(() => {
    setLoading(true)
    setError(null)
    socService.getTimeline({
      event_type: eventType === 'all' ? undefined : eventType,
      min_severity: minSeverity === 'all' ? undefined : minSeverity,
      page,
      page_size: pageSize,
    })
      .then(data => {
        const items = Array.isArray(data) ? data : (data as any).items ?? []
        setEvents(items)
        setTotal((data as any).total ?? items.length)
      })
      .catch((err: any) => setError(err?.response?.data?.detail || err?.message || 'Failed to load timeline'))
      .finally(() => setLoading(false))
  }, [eventType, minSeverity, page])

  useEffect(() => {
    const t = setTimeout(load, 300)
    return () => clearTimeout(t)
  }, [load])

  useEffect(() => { setPage(1) }, [eventType, minSeverity])

  const filtered = search
    ? events.filter(e =>
        (e.title || '').toLowerCase().includes(search.toLowerCase()) ||
        (e.domain || '').toLowerCase().includes(search.toLowerCase()) ||
        (e.entity_name || '').toLowerCase().includes(search.toLowerCase()))
    : events

  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
      <PageHeader
        eyebrow="SOC Operations"
        title="Event Timeline"
        subtitle="Chronological security event stream from scans, alerts, intel, and cases."
        icon={<Clock className="w-5 h-5" />}
        actions={
          <div className="flex items-center gap-2">
            <Input icon={<Search className="w-4 h-4" />} placeholder="Search events..." value={search} onChange={e => setSearch(e.target.value)} className="w-40 sm:w-48" />
            <Select value={eventType} onValueChange={setEventType}>
              <SelectTrigger className="w-28"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Types</SelectItem>
                <SelectItem value="scan">Scan</SelectItem>
                <SelectItem value="alert">Alert</SelectItem>
                <SelectItem value="intel">Intel</SelectItem>
                <SelectItem value="case">Case</SelectItem>
                <SelectItem value="workflow">Workflow</SelectItem>
                <SelectItem value="system">System</SelectItem>
              </SelectContent>
            </Select>
            <Select value={minSeverity} onValueChange={setMinSeverity}>
              <SelectTrigger className="w-28"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">Any Severity</SelectItem>
                <SelectItem value="low">Low+</SelectItem>
                <SelectItem value="medium">Medium+</SelectItem>
                <SelectItem value="high">High+</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
              </SelectContent>
            </Select>
            <Button variant="outline" size="icon-sm" onClick={load} disabled={loading} aria-label="Refresh"><RefreshCw className={cn('w-4 h-4', loading && 'animate-spin')} /></Button>
          </div>
        }
      />

      {error && (
        <div className="p-4 rounded-xl border border-danger-500/30 bg-danger-500/5 text-danger-300 text-sm flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 shrink-0" />
          <span>{error}</span>
          <Button variant="ghost" size="sm" onClick={load} className="ml-auto">Retry</Button>
        </div>
      )}

      {loading && !events.length ? (
        <div className="space-y-4">{[...Array(6)].map((_, i) => <div key={i} className="skeleton h-16 rounded-xl" />)}</div>
      ) : !filtered.length ? (
        <EmptyState
          icon={search ? Search : Clock}
          title={search ? 'No matching events' : 'No timeline events yet'}
          description={search ? 'No events match your search.' : 'Security events appear here as scans complete and alerts fire.'}
        />
      ) : (
        <>
          <div className="relative">
            <div className="absolute left-[19px] top-0 bottom-0 w-px bg-border/50" />
            <div className="space-y-4">
              {filtered.map(event => {
                const Icon = typeIcons[event.event_type] ?? Clock
                return (
                  <div key={event.id} className="relative pl-12">
                    <div className={cn(
                      'absolute left-3 w-3 h-3 rounded-full border-2 -translate-x-1/2 top-4',
                      event.severity === 'critical' ? 'border-danger-500 bg-danger-500/20' :
                      event.severity === 'high' ? 'border-warning-500 bg-warning-500/20' :
                      event.severity === 'medium' ? 'border-warning-400 bg-warning-400/20' :
                      'border-success-500 bg-success-500/20'
                    )} />
                    <Card className={cn('p-4 border-l-2', typeStyles[event.event_type] ?? typeStyles.scan)}>
                      <div className="flex items-center justify-between gap-4">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <Icon className="w-4 h-4 text-text-muted shrink-0" />
                            <span className="text-sm font-medium text-text-primary">{event.title}</span>
                            <Badge variant={event.severity === 'critical' ? 'danger' : event.severity === 'high' ? 'warning' : event.severity === 'medium' ? 'info' : 'success'}>{event.severity}</Badge>
                            <Badge variant="neutral">{event.event_type}</Badge>
                          </div>
                          {event.description && <p className="text-xs text-text-muted mt-1 line-clamp-2">{event.description}</p>}
                          <p className="text-xs text-text-muted mt-1 font-mono">{event.domain || event.entity_name || event.entity_type || '—'}</p>
                        </div>
                        <span className="text-xs text-text-muted shrink-0 tabular-nums">{new Date(event.timestamp).toLocaleString()}</span>
                      </div>
                    </Card>
                  </div>
                )
              })}
            </div>
          </div>
          {total > pageSize && (
            <div className="flex items-center justify-between pt-2">
              <span className="text-xs text-text-muted">{total} events · page {page}</span>
              <div className="flex gap-2">
                <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage(p => p - 1)}>Prev</Button>
                <Button variant="outline" size="sm" disabled={page * pageSize >= total} onClick={() => setPage(p => p + 1)}>Next</Button>
              </div>
            </div>
          )}
        </>
      )}
    </motion.div>
  )
}
