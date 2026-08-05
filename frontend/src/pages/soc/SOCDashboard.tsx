import { useCallback, useEffect, useState } from 'react'
import { AlertTriangle, FileText, RefreshCw, Database, BrainCircuit, ShieldCheck, Activity, Globe, Server, Clock, Radar } from 'lucide-react'
import { socService } from '@/services/socService'
import type { SOCDashboard } from '@/types/soc'
import { motion } from 'framer-motion'
import { SecurityCard } from '@/components/ui/security-card'
import { ChartCard } from '@/components/ui/chart-card'
import { PageHeader } from '@/components/ui/page-header'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { EmptyState } from '@/components/ui/empty-state'
import { cn } from '@/lib/utils'

const SEVERITY_STYLES: Record<string, string> = {
  critical: 'bg-danger-500/10 text-danger-400 border-danger-500/30',
  high: 'bg-warning-500/10 text-warning-400 border-warning-500/30',
  medium: 'bg-warning-400/10 text-warning-300 border-warning-400/30',
  low: 'bg-success-500/10 text-success-400 border-success-500/30',
  info: 'bg-primary-500/10 text-primary-300 border-primary-500/30',
}

const RISK_BAR_COLORS: Record<string, string> = {
  critical: 'bg-danger-500',
  high: 'bg-warning-500',
  medium: 'bg-warning-400',
  low: 'bg-success-500',
}

export default function SOCDashboardPage() {
  const [data, setData] = useState<SOCDashboard | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(() => {
    setLoading(true)
    setError(null)
    socService.getDashboard(24)
      .then(setData)
      .catch((err: any) => {
        setError(err?.response?.data?.detail || err?.message || 'Failed to load SOC dashboard')
      })
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const health = data?.system_health
  const activity = data?.recent_activity ?? []
  const riskDistribution = data?.risk_distribution ?? {}
  const totalForPct = Math.max(1, Object.values(riskDistribution).reduce((a, b) => a + (b ?? 0), 0))

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      className="space-y-6"
    >
      <PageHeader
        eyebrow="Security Operations Center"
        title="SOC Command Center"
        subtitle="Real-time threat posture, system health, and analyst activity across your security operations."
        icon={<Radar className="w-5 h-5" />}
        actions={
          <Button variant="outline" size="sm" className="gap-2" onClick={load} disabled={loading}>
            <RefreshCw className={cn('w-4 h-4', loading && 'animate-spin')} />
            Refresh
          </Button>
        }
      />

      {error && (
        <div className="p-4 rounded-xl border border-danger-500/30 bg-danger-500/5 text-danger-300 text-sm flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 shrink-0" />
          <span>{error}</span>
          <Button variant="ghost" size="sm" onClick={load} className="ml-auto">Retry</Button>
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <SecurityCard title="Active Cases" value={data?.active_cases ?? 0} icon={<FileText className="w-5 h-5" />} tone="warning" loading={loading} animateValue />
        <SecurityCard title="Open Alerts" value={data?.open_alerts ?? 0} icon={<AlertTriangle className="w-5 h-5" />} tone="danger" loading={loading} animateValue />
        <SecurityCard title="Total IOCs" value={data?.total_iocs ?? 0} icon={<Globe className="w-5 h-5" />} tone="info" loading={loading} animateValue />
        <SecurityCard title="Campaigns" value={data?.campaigns ?? 0} icon={<Activity className="w-5 h-5" />} loading={loading} animateValue />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ChartCard title="Risk Distribution" subtitle="Domains by risk band" icon={<Activity className="w-4 h-4" />}>
          {loading ? (
            <div className="space-y-4 pt-2">
              {['critical', 'high', 'medium', 'low'].map(k => (
                <div key={k} className="skeleton h-6" />
              ))}
            </div>
          ) : Object.keys(riskDistribution).length > 0 ? (
            <div className="space-y-4 pt-2">
              {Object.entries(riskDistribution).map(([k, v]: any) => (
                <div key={k} className="flex items-center gap-3">
                  <span className="text-xs text-text-secondary w-20 capitalize font-medium">{k}</span>
                  <div className="flex-1 bg-white/[0.05] rounded-full h-2 overflow-hidden">
                    <motion.div
                      initial={{ width: 0 }}
                      animate={{ width: `${Math.min(100, (v / totalForPct) * 100)}%` }}
                      transition={{ duration: 0.8, ease: 'easeOut' }}
                      className={cn('h-2 rounded-full', RISK_BAR_COLORS[k] ?? 'bg-primary-500')}
                    />
                  </div>
                  <span className="text-xs text-text-muted tabular-nums w-10 text-right">{v}</span>
                </div>
              ))}
              <div className="flex items-center justify-between pt-2 border-t border-border/30 text-xs text-text-muted">
                <span>High-risk domains</span>
                <span className="font-semibold text-text-primary">{data?.high_risk_domains ?? 0}</span>
              </div>
            </div>
          ) : (
            <EmptyState icon={Activity} title="No scan data yet" description="Run an analysis to populate the risk distribution." compact />
          )}
        </ChartCard>

        <ChartCard title="System Health" subtitle="Backend service status" icon={<Server className="w-4 h-4" />}>
          {loading ? (
            <div className="space-y-3 pt-2">
              {[0, 1, 2].map(i => <div key={i} className="skeleton h-12" />)}
            </div>
          ) : health ? (
            <div className="space-y-3 pt-1">
              {[
                { label: 'Database', value: health.database, icon: Database },
                { label: 'ML Service', value: health.ml_service, icon: BrainCircuit },
                { label: 'Threat Intelligence', value: health.threat_intelligence, icon: ShieldCheck },
              ].map(({ label, value, icon: Icon }) => (
                <div key={label} className="flex items-center justify-between p-3 rounded-xl bg-white/[0.03] border border-border/40">
                  <span className="flex items-center gap-2.5 text-sm text-text-secondary">
                    <Icon className="w-4 h-4 text-primary-400" />
                    {label}
                  </span>
                  <Badge variant={value === 'healthy' ? 'success' : 'danger'} dot pulse={value !== 'healthy'}>
                    {value}
                  </Badge>
                </div>
              ))}
              <div className="grid grid-cols-2 gap-3 pt-2">
                <div className="p-3 rounded-xl bg-white/[0.02] border border-border/30">
                  <p className="text-[10px] font-bold uppercase tracking-wider text-text-muted">Scans today</p>
                  <p className="text-lg font-bold text-text-primary tabular-nums">{data?.scans_today ?? 0}</p>
                </div>
                <div className="p-3 rounded-xl bg-white/[0.02] border border-border/30">
                  <p className="text-[10px] font-bold uppercase tracking-wider text-text-muted">Total scans</p>
                  <p className="text-lg font-bold text-text-primary tabular-nums">{data?.total_scans ?? 0}</p>
                </div>
              </div>
            </div>
          ) : (
            <EmptyState icon={Server} title="System health unavailable" description="The health endpoint did not respond." compact />
          )}
        </ChartCard>
      </div>

      <ChartCard
        title="Recent Activity"
        subtitle="Latest security events across the SOC"
        icon={<Clock className="w-4 h-4" />}
      >
        {loading ? (
          <div className="space-y-3">
            {[0, 1, 2, 3].map(i => <div key={i} className="skeleton h-12" />)}
          </div>
        ) : activity.length > 0 ? (
          <div className="space-y-2.5">
            {activity.map((item, i) => (
              <div key={`${item.id}-${i}`} className="flex items-center gap-3 p-3 rounded-xl bg-white/[0.02] border border-border/30 hover:bg-white/[0.04] transition-colors">
                <div className={cn('w-9 h-9 rounded-lg flex items-center justify-center shrink-0', SEVERITY_STYLES[item.severity] ?? SEVERITY_STYLES.info)}>
                  {item.type === 'alert' ? <AlertTriangle className="w-4 h-4" /> : item.type === 'intel' ? <Globe className="w-4 h-4" /> : <Activity className="w-4 h-4" />}
                </div>
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-medium text-text-primary truncate">{item.event}</p>
                  {item.domain && <p className="text-xs text-text-muted font-mono truncate">{item.domain}</p>}
                </div>
                <Badge variant={item.severity === 'critical' || item.severity === 'high' ? 'danger' : item.severity === 'medium' ? 'warning' : 'neutral'} className="shrink-0">
                  {item.severity}
                </Badge>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState icon={Server} title="No activity yet" description="Run scans or trigger alerts to see events here." />
        )}
      </ChartCard>
    </motion.div>
  )
}
