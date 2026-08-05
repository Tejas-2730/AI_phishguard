import { useCallback, useEffect, useState } from 'react'
import { Shield, Search, Filter, Plus, Trash2, RefreshCw, AlertTriangle, Link2 } from 'lucide-react'
import { motion } from 'framer-motion'
import { PageHeader } from '@/components/ui/page-header'
import { Card } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { SecurityCard } from '@/components/ui/security-card'
import { socService } from '@/services/socService'
import type { SOCIOC } from '@/types/soc'
import { cn } from '@/lib/utils'

const sevColors: Record<string, string> = { critical: 'danger', high: 'warning', medium: 'info', low: 'success', info: 'neutral' }
const typeColors: Record<string, string> = { domain: 'info', ip: 'warning', hash: 'neutral', url: 'danger', email: 'success', file: 'neutral' }

export default function IOCExplorerPage() {
  const [iocs, setIocs] = useState<{ items: SOCIOC[]; total: number } | null>(null)
  const [stats, setStats] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [iocType, setIocType] = useState('all')
  const [severity, setSeverity] = useState('all')
  const [addOpen, setAddOpen] = useState(false)
  const [correlating, setCorrelating] = useState<string | null>(null)
  const [correlation, setCorrelation] = useState<any>(null)
  const [saving, setSaving] = useState(false)

  const load = useCallback(() => {
    setLoading(true)
    setError(null)
    Promise.all([
      socService.searchIocs({
        query: search || undefined,
        ioc_type: iocType === 'all' ? undefined : iocType,
        severity: severity === 'all' ? undefined : severity,
        page: 1,
        page_size: 100,
      }),
      socService.getIocStats(),
    ])
      .then(([data, statData]) => {
        const items = Array.isArray(data) ? data : (data as any).items ?? []
        setIocs({ items, total: (data as any).total ?? items.length })
        setStats(statData)
      })
      .catch((err: any) => setError(err?.response?.data?.detail || err?.message || 'Failed to load IOCs'))
      .finally(() => setLoading(false))
  }, [search, iocType, severity])

  useEffect(() => {
    const t = setTimeout(load, 300)
    return () => clearTimeout(t)
  }, [load])

  const addIoc = async (ioc_type: string, value: string, severity: string, confidence: number, source: string) => {
    setSaving(true)
    try {
      await socService.addIoc({ ioc_type, value, severity, confidence, source: source || 'manual', tags: [] })
      setAddOpen(false)
      load()
    } catch (e: any) {
      setError(e?.response?.data?.detail || 'Failed to add IOC')
    } finally {
      setSaving(false)
    }
  }

  const removeIoc = async (id: string) => {
    try {
      await socService.deleteIoc(id)
      load()
    } catch (e: any) {
      setError(e?.response?.data?.detail || 'Failed to delete IOC')
    }
  }

  const correlate = async (value: string) => {
    setCorrelating(value)
    setCorrelation(null)
    try {
      const res = await socService.correlateIocs(value)
      setCorrelation(res)
    } catch (e: any) {
      setError(e?.response?.data?.detail || 'Correlation failed')
    } finally {
      setCorrelating(null)
    }
  }

  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
      <PageHeader
        eyebrow="Threat Intelligence"
        title="IOC Explorer"
        subtitle="Indicators of Compromise database — correlate indicators against known infrastructure."
        icon={<Shield className="w-5 h-5" />}
        actions={
          <div className="flex items-center gap-2">
            <Input icon={<Search className="w-4 h-4" />} placeholder="Search IOCs..." value={search} onChange={e => setSearch(e.target.value)} className="w-44 sm:w-52" />
            <Select value={iocType} onValueChange={setIocType}>
              <SelectTrigger className="w-28"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Types</SelectItem>
                <SelectItem value="domain">Domain</SelectItem>
                <SelectItem value="ip">IP</SelectItem>
                <SelectItem value="url">URL</SelectItem>
                <SelectItem value="hash">Hash</SelectItem>
                <SelectItem value="email">Email</SelectItem>
              </SelectContent>
            </Select>
            <Select value={severity} onValueChange={setSeverity}>
              <SelectTrigger className="w-28"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Severities</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="low">Low</SelectItem>
              </SelectContent>
            </Select>
            <Button className="gap-2" onClick={() => setAddOpen(true)}><Plus className="w-4 h-4" /> Add IOC</Button>
            <Button variant="outline" size="icon-sm" onClick={load} disabled={loading} aria-label="Refresh"><RefreshCw className={cn('w-4 h-4', loading && 'animate-spin')} /></Button>
          </div>
        }
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <SecurityCard title="Total IOCs" value={stats?.total_count ?? 0} icon={<Shield className="w-5 h-5" />} loading={loading} animateValue />
        <SecurityCard title="Critical" value={stats?.severity_counts?.critical ?? 0} icon={<AlertTriangle className="w-5 h-5" />} tone="danger" loading={loading} animateValue />
        <SecurityCard title="High" value={stats?.severity_counts?.high ?? 0} icon={<AlertTriangle className="w-5 h-5" />} tone="warning" loading={loading} animateValue />
        <SecurityCard title="Seen in 24h" value={stats?.recent_24h ?? 0} icon={<RefreshCw className="w-5 h-5" />} tone="success" loading={loading} animateValue />
      </div>

      {error && (
        <div className="p-4 rounded-xl border border-danger-500/30 bg-danger-500/5 text-danger-300 text-sm flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 shrink-0" />
          <span>{error}</span>
          <Button variant="ghost" size="sm" onClick={load} className="ml-auto">Retry</Button>
        </div>
      )}

      {correlation && (
        <Card className="p-4 border-l-2 border-l-primary-500">
          <div className="flex items-center justify-between mb-2">
            <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2"><Link2 className="w-4 h-4 text-primary-400" /> Correlation: {correlation.domain}</h3>
            <Badge variant={correlation.max_severity === 'critical' ? 'danger' : correlation.max_severity === 'high' ? 'warning' : 'info'}>{correlation.correlation_score} score</Badge>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <div className="p-2 rounded-lg bg-white/[0.03]"><p className="text-text-muted mb-1">IOC matches</p><p className="font-semibold text-text-primary">{correlation.match_count}</p></div>
            <div className="p-2 rounded-lg bg-white/[0.03]"><p className="text-text-muted mb-1">Shared infrastructure</p><p className="font-semibold text-text-primary">{correlation.shared_infrastructure?.length ?? 0}</p></div>
            <div className="p-2 rounded-lg bg-white/[0.03]"><p className="text-text-muted mb-1">Campaigns</p><p className="font-semibold text-text-primary">{correlation.related_campaigns?.length ?? 0}</p></div>
          </div>
          {correlation.new_insights?.length > 0 && (
            <ul className="mt-3 space-y-1 text-xs text-text-secondary">
              {correlation.new_insights.map((i: string, idx: number) => <li key={idx}>• {i}</li>)}
            </ul>
          )}
          <Button variant="ghost" size="sm" className="mt-2" onClick={() => setCorrelation(null)}>Dismiss</Button>
        </Card>
      )}

      <Card>
        {loading && !iocs ? (
          <div className="p-8 space-y-3">{[...Array(5)].map((_, i) => <div key={i} className="skeleton h-10" />)}</div>
        ) : !iocs?.items?.length ? (
          <EmptyState
            icon={search || iocType !== 'all' || severity !== 'all' ? Search : Shield}
            title={search || iocType !== 'all' || severity !== 'all' ? 'No matching IOCs' : 'No IOCs yet'}
            description={search || iocType !== 'all' || severity !== 'all'
              ? 'No indicators match your filters.'
              : 'Add indicators of compromise to build your threat intelligence database.'}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr><th>Type</th><th>Value</th><th>Severity</th><th>Confidence</th><th>Source</th><th>Last Seen</th><th className="text-right">Actions</th></tr>
              </thead>
              <tbody>
                {iocs.items.map(ioc => (
                  <tr key={ioc.id}>
                    <td><Badge variant={typeColors[ioc.ioc_type] as any}>{ioc.ioc_type}</Badge></td>
                    <td><span className="font-mono text-xs break-all">{ioc.value}</span></td>
                    <td><Badge variant={sevColors[ioc.severity] as any}>{ioc.severity}</Badge></td>
                    <td>
                      <span className={cn('text-xs font-medium', ioc.confidence > 0.9 ? 'text-success-500' : ioc.confidence > 0.6 ? 'text-warning-500' : 'text-text-muted')}>
                        {Math.round(ioc.confidence * 100)}%
                      </span>
                    </td>
                    <td className="text-xs text-text-secondary">{ioc.source || '—'}</td>
                    <td className="text-xs text-text-muted">{ioc.freshness_hours?.toFixed(1) ?? 0}h ago</td>
                    <td className="text-right">
                      <div className="flex items-center justify-end gap-1">
                        <Button variant="ghost" size="icon-sm" disabled={correlating === ioc.value} onClick={() => correlate(ioc.value)} aria-label="Correlate">
                          <Link2 className={cn('w-4 h-4 text-primary-400', correlating === ioc.value && 'animate-pulse')} />
                        </Button>
                        <Button variant="ghost" size="icon-sm" onClick={() => removeIoc(ioc.id)} aria-label="Delete">
                          <Trash2 className="w-4 h-4 text-danger-500" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <AddIocDialog open={addOpen} onClose={() => setAddOpen(false)} saving={saving} onSubmit={addIoc} />
    </motion.div>
  )
}

function AddIocDialog({ open, onClose, saving, onSubmit }: {
  open: boolean
  onClose: () => void
  saving: boolean
  onSubmit: (ioc_type: string, value: string, severity: string, confidence: number, source: string) => void
}) {
  const [iocType, setIocType] = useState('domain')
  const [value, setValue] = useState('')
  const [severity, setSeverity] = useState('medium')
  const [confidence, setConfidence] = useState(0.8)
  const [source, setSource] = useState('manual')

  return (
    <Dialog open={open} onOpenChange={o => !o && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Add Indicator of Compromise</DialogTitle>
          <DialogDescription>Indicators are deduplicated by a hash of (type, value).</DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <Select value={iocType} onValueChange={setIocType}>
            <SelectTrigger><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="domain">Domain</SelectItem>
              <SelectItem value="ip">IP Address</SelectItem>
              <SelectItem value="url">URL</SelectItem>
              <SelectItem value="hash">File Hash</SelectItem>
              <SelectItem value="email">Email</SelectItem>
            </SelectContent>
          </Select>
          <Input placeholder={iocType === 'hash' ? 'SHA-256 / MD5 hash' : `Indicator ${iocType}`} value={value} onChange={e => setValue(e.target.value)} />
          <div className="grid grid-cols-2 gap-3">
            <Select value={severity} onValueChange={setSeverity}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="critical">Critical</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="low">Low</SelectItem>
                <SelectItem value="info">Info</SelectItem>
              </SelectContent>
            </Select>
            <Input type="number" min={0} max={1} step={0.05} value={confidence} onChange={e => setConfidence(parseFloat(e.target.value) || 0)} />
          </div>
          <Input placeholder="Source (e.g. OpenPhish, manual)" value={source} onChange={e => setSource(e.target.value)} />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>Cancel</Button>
          <Button disabled={!value.trim() || saving} onClick={() => onSubmit(iocType, value.trim(), severity, confidence, source.trim())}>
            {saving ? 'Adding…' : 'Add IOC'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
