import { useEffect, useState } from 'react'
import { BrainCircuit, Activity, Shield, AlertTriangle, CheckCircle2, RefreshCw, BarChart3, ScrollText, ShieldCheck, ShieldX } from 'lucide-react'
import { motion } from 'framer-motion'
import { PageHeader } from '@/components/ui/page-header'
import { Card } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Progress } from '@/components/ui/progress'
import { cn } from '@/lib/utils'
import { socService } from '@/services/socService'
import type { SOCStats, SOCSecurityReport, SOCAuditEntry } from '@/types/soc'

export default function SOCBrainPage() {
  const [stats, setStats] = useState<SOCStats | null>(null)
  const [security, setSecurity] = useState<SOCSecurityReport | null>(null)
  const [audit, setAudit] = useState<SOCAuditEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = () => {
    setLoading(true)
    setError(null)
    Promise.all([
      socService.getStats(),
      socService.getSecurityReport(),
      socService.getAuditLog({ limit: 25 }),
    ])
      .then(([s, sec, a]) => {
        setStats(s)
        setSecurity(sec)
        setAudit(Array.isArray(a) ? a : (a as any).items ?? [])
      })
      .catch((e: any) => setError(e?.response?.data?.detail || e?.message || 'Failed to load SOC brain data'))
      .finally(() => setLoading(false))
  }

  useEffect(load, [])

  const modules = [
    { name: 'IOC Database', value: stats?.iocs ?? 0, max: Math.max(stats?.iocs ?? 0, 1), note: 'indicators tracked' },
    { name: 'Cases', value: stats?.cases?.total ?? 0, max: Math.max(stats?.cases?.total ?? 0, 1), note: 'incident cases' },
    { name: 'Alerts', value: stats?.alerts?.total ?? 0, max: Math.max(stats?.alerts?.total ?? 0, 1), note: 'security alerts' },
    { name: 'Timeline Events', value: stats?.timeline_events ?? 0, max: Math.max(stats?.timeline_events ?? 0, 1), note: 'tracked events' },
  ]

  const systemHealth = [
    { label: 'Audit Log Integrity', value: security ? (security.audit_log_integrity ? 'Verified' : 'COMPROMISED') : '—', color: security?.audit_log_integrity ? 'text-success-500' : 'text-danger-500' },
    { label: 'Audit Entries', value: String(security?.audit_log_count ?? 0), color: 'text-text-primary' },
    { label: 'Tamper Alerts', value: String(security?.total_tamper_alerts ?? 0), color: (security?.total_tamper_alerts ?? 0) > 0 ? 'text-danger-500' : 'text-success-500' },
    { label: 'Playbooks', value: String(stats?.playbooks ?? 0), color: 'text-primary-400' },
    { label: 'Alert Groups', value: String(stats?.alert_groups ?? 0), color: 'text-text-primary' },
  ]

  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
      <PageHeader
        eyebrow="SOC Brain"
        title="SOC Brain"
        subtitle="Autonomous decision command center — live platform intelligence and audit posture."
        icon={<BrainCircuit className="w-5 h-5" />}
        actions={<Button variant="outline" size="sm" className="gap-2" onClick={load} disabled={loading}><RefreshCw className={cn('w-4 h-4', loading && 'animate-spin')} /> Refresh</Button>}
      />

      {error && (
        <div className="p-4 rounded-xl border border-danger-500/30 bg-danger-500/5 text-danger-300 text-sm flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 shrink-0" /> <span>{error}</span>
          <Button variant="ghost" size="sm" onClick={load} className="ml-auto">Retry</Button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
        <Card className="p-4 lg:col-span-3">
          <h3 className="text-sm font-semibold text-text-primary mb-4">Platform Modules</h3>
          {loading && !stats ? (
            <div className="space-y-3">{[...Array(4)].map((_, i) => <div key={i} className="skeleton h-14 rounded-xl" />)}</div>
          ) : (
            <div className="space-y-3">
              {modules.map(mod => (
                <div key={mod.name} className="flex items-center gap-4 p-3 rounded-xl bg-surface-card/20 border border-border/30">
                  <div className="w-2 h-2 rounded-full shrink-0 bg-success-500 shadow-glow-success" />
                  <div className="flex-1">
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-sm font-medium text-text-primary">{mod.name}</span>
                      <div className="flex items-center gap-3 text-xs text-text-muted">
                        <span className="font-semibold text-text-primary">{mod.value}</span>
                        <span>{mod.note}</span>
                      </div>
                    </div>
                    <Progress value={Math.min(100, (mod.value / mod.max) * 100)} variant="default" size="sm" />
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card className="p-4">
          <h3 className="text-sm font-semibold text-text-primary mb-4">System Health</h3>
          <div className="space-y-4">
            {systemHealth.map(item => (
              <div key={item.label} className="flex items-center justify-between py-2 border-b border-border/30 last:border-0">
                <span className="text-xs text-text-muted">{item.label}</span>
                <span className={cn('text-sm font-semibold flex items-center gap-1', item.color)}>
                  {item.label === 'Audit Log Integrity' && item.value === 'Verified' && <ShieldCheck className="w-3.5 h-3.5" />}
                  {item.label === 'Audit Log Integrity' && item.value === 'COMPROMISED' && <ShieldX className="w-3.5 h-3.5" />}
                  {item.value}
                </span>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card className="p-6">
          <h3 className="text-sm font-semibold text-text-primary mb-4 flex items-center gap-2"><ScrollText className="w-4 h-4 text-primary-400" /> Recent Audit Activity</h3>
          {loading && !audit.length ? (
            <div className="space-y-2">{[...Array(5)].map((_, i) => <div key={i} className="skeleton h-9 rounded-lg" />)}</div>
          ) : audit.length ? (
            <div className="space-y-2">
              {audit.slice(0, 8).map(entry => (
                <div key={entry.id} className="flex items-center justify-between p-2.5 rounded-lg bg-surface-card/20 border border-border/30">
                  <div className="flex items-center gap-3 min-w-0">
                    <Badge variant="neutral">{entry.action}</Badge>
                    <span className="text-xs text-text-secondary truncate">{entry.actor}</span>
                  </div>
                  <span className="text-xs text-text-muted shrink-0 tabular-nums">{new Date(entry.timestamp).toLocaleString()}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-text-muted text-center py-6">No audit entries recorded yet.</p>
          )}
        </Card>

        <Card className="p-6">
          <h3 className="text-sm font-semibold text-text-primary mb-4 flex items-center gap-2"><BarChart3 className="w-4 h-4 text-primary-400" /> Threat Intelligence Feed</h3>
          {loading && !stats ? (
            <div className="space-y-2">{[...Array(5)].map((_, i) => <div key={i} className="skeleton h-9 rounded-lg" />)}</div>
          ) : (
            <div className="space-y-4">
              {(Object.entries(stats?.ioc_types ?? {}) as [string, number][]).map(([type, count]) => (
                <div key={type} className="flex items-center justify-between">
                  <span className="text-sm text-text-secondary capitalize">{type} IOCs</span>
                  <span className="text-sm font-semibold text-text-primary">{count}</span>
                </div>
              ))}
              {!stats?.ioc_types || !Object.keys(stats.ioc_types).length ? (
                <p className="text-sm text-text-muted text-center py-4">No IOC type data yet.</p>
              ) : null}
            </div>
          )}
        </Card>
      </div>
    </motion.div>
  )
}
