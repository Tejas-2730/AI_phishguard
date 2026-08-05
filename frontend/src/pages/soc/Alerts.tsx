import { useCallback, useEffect, useState } from 'react'
import { AlertTriangle, Search, RefreshCw, Eye, CheckCircle2, XCircle, ChevronLeft, ChevronRight, BellRing, X } from 'lucide-react'
import { motion } from 'framer-motion'
import { PageHeader } from '@/components/ui/page-header'
import { SecurityCard } from '@/components/ui/security-card'
import { Card } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { EmptyState } from '@/components/ui/empty-state'
import { socService } from '@/services/socService'
import type { SOCAlert, SOCAlertList } from '@/types/soc'
import { cn } from '@/lib/utils'

const priorityColors = { critical: 'danger', high: 'warning', medium: 'warning', low: 'success' } as const
const statusColors = { new: 'danger', acknowledged: 'warning', resolved: 'success', dismissed: 'neutral' } as const

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<SOCAlertList | null>(null)
  const [counts, setCounts] = useState<{ total: number; critical: number; high: number; unresolved: number }>({ total: 0, critical: 0, high: 0, unresolved: 0 })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [searchTerm, setSearchTerm] = useState('')
  const [severity, setSeverity] = useState<string>('all')
  const [status, setStatus] = useState<string>('all')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<SOCAlert | null>(null)
  const [acting, setActing] = useState<string | null>(null)
  const pageSize = 10

  const loadCounts = useCallback(() => {
    socService.getAlertCounts()
      .then(c => setCounts({
        total: c.total ?? 0,
        critical: c.by_priority?.critical ?? 0,
        high: c.by_priority?.high ?? 0,
        unresolved: c.unresolved ?? 0,
      }))
      .catch(() => {})
  }, [])

  const load = useCallback(() => {
    setLoading(true)
    setError(null)
    socService.searchAlerts({
      severity: severity === 'all' ? undefined : severity,
      status: status === 'all' ? undefined : status,
      search: searchTerm || undefined,
      page,
      page_size: pageSize,
    })
      .then(setAlerts)
      .catch((err: any) => setError(err?.response?.data?.detail || err?.message || 'Failed to load alerts'))
      .finally(() => setLoading(false))
  }, [severity, status, searchTerm, page])

  useEffect(() => {
    const t = setTimeout(load, 300)
    return () => clearTimeout(t)
  }, [load])

  useEffect(() => {
    loadCounts()
    const t = setInterval(loadCounts, 30000)
    return () => clearInterval(t)
  }, [loadCounts])

  useEffect(() => {
    setPage(1)
  }, [severity, status])

  const updateAlert = async (alert: SOCAlert, patch: Partial<any>, refreshSelected = false) => {
    setActing(alert.id)
    try {
      const updated = await socService.updateAlert(alert.id, patch)
      setAlerts(prev => prev ? {
        ...prev,
        items: prev.items.map(a => a.id === updated.id ? updated : a),
      } : prev)
      if (refreshSelected) setSelected(updated)
      loadCounts()
    } catch (e: any) {
      setError(e?.response?.data?.detail || 'Update failed')
    } finally {
      setActing(null)
    }
  }

  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
      <PageHeader
        eyebrow="SOC Operations"
        title="SOC Alerts"
        subtitle="Real-time security alerts generated from ML risk scoring, threat intelligence, and heuristic analysis."
        icon={<BellRing className="w-5 h-5" />}
        actions={
          <div className="flex items-center gap-2">
            <Input icon={<Search className="w-4 h-4" />} placeholder="Search alerts..." value={searchTerm} onChange={e => setSearchTerm(e.target.value)} className="w-44 sm:w-52" />
            <Select value={severity} onValueChange={setSeverity}>
              <SelectTrigger className="w-32"><SelectValue placeholder="Severity" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Severities</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="low">Low</SelectItem>
              </SelectContent>
            </Select>
            <Select value={status} onValueChange={setStatus}>
              <SelectTrigger className="w-32"><SelectValue placeholder="Status" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Statuses</SelectItem>
                <SelectItem value="new">New</SelectItem>
                <SelectItem value="acknowledged">Acknowledged</SelectItem>
                <SelectItem value="resolved">Resolved</SelectItem>
                <SelectItem value="dismissed">Dismissed</SelectItem>
              </SelectContent>
            </Select>
            <Button variant="outline" size="icon-sm" onClick={load} disabled={loading} aria-label="Refresh alerts">
              <RefreshCw className={cn('w-4 h-4', loading && 'animate-spin')} />
            </Button>
          </div>
        }
      />

      {/* Summary cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <SecurityCard title="Total Alerts" value={counts.total} icon={<BellRing className="w-5 h-5" />} loading={loading} animateValue />
        <SecurityCard title="Unresolved" value={counts.unresolved} icon={<AlertTriangle className="w-5 h-5" />} tone="warning" loading={loading} animateValue />
        <SecurityCard title="Critical" value={counts.critical} icon={<AlertTriangle className="w-5 h-5" />} tone="danger" loading={loading} animateValue />
        <SecurityCard title="High Priority" value={counts.high} icon={<AlertTriangle className="w-5 h-5" />} tone="danger" loading={loading} animateValue />
      </div>

      {error && (
        <div className="p-4 rounded-xl border border-danger-500/30 bg-danger-500/5 text-danger-300 text-sm flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 shrink-0" />
          <span>{error}</span>
          <Button variant="ghost" size="sm" onClick={load} className="ml-auto">Retry</Button>
        </div>
      )}

      <Card>
        {loading && !alerts ? (
          <div className="p-8 space-y-3">
            {[0, 1, 2, 3, 4].map(i => <div key={i} className="skeleton h-12" />)}
          </div>
        ) : !alerts?.items?.length ? (
          <EmptyState
            icon={searchTerm || severity !== 'all' || status !== 'all' ? Search : BellRing}
            title={searchTerm || severity !== 'all' || status !== 'all' ? 'No matching alerts' : 'No alerts yet'}
            description={searchTerm || severity !== 'all' || status !== 'all'
              ? 'No alerts match your filters. Try broadening your search.'
              : 'Alerts are created automatically when the ML pipeline detects high-risk phishing (risk score > 80).'}
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Title</th>
                    <th>Domain</th>
                    <th>Severity</th>
                    <th>Priority</th>
                    <th>Status</th>
                    <th>Confidence</th>
                    <th>Age</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.items.map(alert => (
                    <tr key={alert.id} className="cursor-pointer hover:bg-white/[0.03]" onClick={() => setSelected(alert)}>
                      <td className="max-w-[280px]">
                        <span className="text-sm text-text-primary font-medium block truncate">{alert.title}</span>
                        <span className="text-xs text-text-muted font-mono block truncate">{alert.id.slice(0, 8)}…</span>
                      </td>
                      <td><span className="font-mono text-xs text-primary-400">{alert.domain || '—'}</span></td>
                      <td><Badge variant={priorityColors[alert.severity as keyof typeof priorityColors]} dot>{alert.severity}</Badge></td>
                      <td><Badge variant={priorityColors[alert.priority as keyof typeof priorityColors]}>{alert.priority}</Badge></td>
                      <td><Badge variant={statusColors[alert.status as keyof typeof statusColors]} dot={alert.status === 'new'}>{alert.status}</Badge></td>
                      <td>
                        <div className="flex items-center gap-2">
                          <div className="w-14 h-1.5 bg-white/[0.06] rounded-full overflow-hidden">
                            <div
                              className={cn('h-full rounded-full', alert.confidence > 0.8 ? 'bg-danger-500' : alert.confidence > 0.6 ? 'bg-warning-500' : 'bg-primary-500')}
                              style={{ width: `${Math.min(100, alert.confidence * 100)}%` }}
                            />
                          </div>
                          <span className="text-xs font-medium tabular-nums text-text-secondary">{Math.round(alert.confidence * 100)}%</span>
                        </div>
                      </td>
                      <td className="text-xs text-text-muted tabular-nums">{alert.age_hours.toFixed(1)}h</td>
                      <td className="text-right">
                        <div className="flex items-center justify-end gap-1" onClick={e => e.stopPropagation()}>
                          <Button variant="ghost" size="icon-sm" onClick={() => setSelected(alert)} aria-label="View alert"><Eye className="w-4 h-4" /></Button>
                          {alert.status === 'new' && (
                            <Button variant="ghost" size="icon-sm" disabled={acting === alert.id} onClick={() => updateAlert(alert, { status: 'acknowledged' })} aria-label="Acknowledge">
                              <CheckCircle2 className="w-4 h-4 text-warning-400" />
                            </Button>
                          )}
                          {alert.status !== 'resolved' && alert.status !== 'dismissed' && (
                            <Button variant="ghost" size="icon-sm" disabled={acting === alert.id} onClick={() => updateAlert(alert, { status: 'resolved' })} aria-label="Resolve">
                              <XCircle className="w-4 h-4 text-success-500" />
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {alerts.total_pages > 1 && (
              <div className="flex items-center justify-between p-4 border-t border-border/30">
                <span className="text-xs text-text-muted">
                  {alerts.total} alerts · page {alerts.page} of {alerts.total_pages}
                </span>
                <div className="flex gap-2">
                  <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage(p => p - 1)}>
                    <ChevronLeft className="w-4 h-4" /> Prev
                  </Button>
                  <Button variant="outline" size="sm" disabled={page >= alerts.total_pages} onClick={() => setPage(p => p + 1)}>
                    Next <ChevronRight className="w-4 h-4" />
                  </Button>
                </div>
              </div>
            )}
          </>
        )}
      </Card>

      {/* Detail drawer */}
      {selected && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex justify-end" onClick={() => setSelected(null)}>
          <motion.div
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ type: 'spring', damping: 28, stiffness: 260 }}
            className="w-full max-w-lg bg-surface-secondary border-l border-border p-6 space-y-5 overflow-y-auto"
            onClick={e => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2 mb-2">
                  <Badge variant={priorityColors[selected.severity as keyof typeof priorityColors]} dot>{selected.severity}</Badge>
                  <Badge variant={statusColors[selected.status as keyof typeof statusColors]}>{selected.status}</Badge>
                </div>
                <h2 className="text-lg font-bold text-text-primary leading-tight">{selected.title}</h2>
              </div>
              <Button variant="ghost" size="icon-sm" onClick={() => setSelected(null)} aria-label="Close">
                <X className="w-4 h-4" />
              </Button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-sm">
              <div className="p-3 rounded-xl bg-white/[0.03] border border-border/40">
                <p className="text-xs text-text-muted mb-1">Domain</p>
                <p className="font-mono text-xs text-primary-400 break-all">{selected.domain || '—'}</p>
              </div>
              <div className="p-3 rounded-xl bg-white/[0.03] border border-border/40">
                <p className="text-xs text-text-muted mb-1">Confidence</p>
                <div className="flex items-center gap-2">
                  <div className="flex-1 h-1.5 bg-white/[0.06] rounded-full overflow-hidden">
                    <div className="h-full rounded-full bg-primary-500" style={{ width: `${Math.min(100, selected.confidence * 100)}%` }} />
                  </div>
                  <p className="font-semibold text-text-primary tabular-nums text-xs">{Math.round(selected.confidence * 100)}%</p>
                </div>
              </div>
              <div className="p-3 rounded-xl bg-white/[0.03] border border-border/40">
                <p className="text-xs text-text-muted mb-1">Priority</p>
                <p className="font-semibold text-text-primary capitalize">{selected.priority}</p>
              </div>
              <div className="p-3 rounded-xl bg-white/[0.03] border border-border/40">
                <p className="text-xs text-text-muted mb-1">Source</p>
                <p className="font-semibold text-text-primary">{selected.source}</p>
              </div>
            </div>

            <div>
              <h4 className="text-xs font-semibold text-text-muted uppercase tracking-wider mb-2">Description</h4>
              <p className="text-sm text-text-secondary leading-relaxed">{selected.description || 'No description provided.'}</p>
            </div>

            {selected.recommended_action && (
              <div className="p-3 rounded-xl bg-warning-500/5 border border-warning-500/20">
                <h4 className="text-xs font-semibold text-warning-400 uppercase tracking-wider mb-1">Recommended action</h4>
                <p className="text-sm text-text-secondary">{selected.recommended_action}</p>
              </div>
            )}

            <div className="flex flex-wrap gap-2 pt-2 border-t border-border/30">
              {selected.status === 'new' && (
                <Button size="sm" className="gap-2" disabled={acting === selected.id} onClick={() => updateAlert(selected, { status: 'acknowledged' }, true)}>
                  <CheckCircle2 className="w-4 h-4" /> Acknowledge
                </Button>
              )}
              {selected.status !== 'resolved' && selected.status !== 'dismissed' && (
                <Button size="sm" variant="success" className="gap-2" disabled={acting === selected.id} onClick={() => updateAlert(selected, { status: 'resolved' }, true)}>
                  <XCircle className="w-4 h-4" /> Resolve
                </Button>
              )}
              {selected.status !== 'dismissed' && selected.status !== 'resolved' && (
                <Button size="sm" variant="outline" className="gap-2" disabled={acting === selected.id} onClick={() => updateAlert(selected, { status: 'dismissed' }, true)}>
                  Dismiss
                </Button>
              )}
            </div>
          </motion.div>
        </div>
      )}
    </motion.div>
  )
}
