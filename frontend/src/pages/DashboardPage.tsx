import { useCallback, useEffect, useState } from 'react'
import {
  Shield, ShieldAlert, Activity, Clock, TrendingUp, AlertTriangle,
  Search, Globe, BrainCircuit, RefreshCw, Zap,
  Radar, ShieldCheck, Server
} from 'lucide-react'
import { dashboardService } from '@/services'
import { socService } from '@/services/socService'
import type { DashboardStats, DashboardTrends } from '@/types'
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  ResponsiveContainer, Tooltip as RechartTooltip, XAxis, YAxis,
  CartesianGrid, Legend
} from 'recharts'
import { motion } from 'framer-motion'
import { SecurityCard } from '@/components/ui/security-card'
import { ChartCard } from '@/components/ui/chart-card'
import { PageHeader } from '@/components/ui/page-header'
import { RiskGauge } from '@/components/ui/risk-gauge'
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { EmptyState } from '@/components/ui/empty-state'
import { cn } from '@/lib/utils'

const container = {
  hidden: { opacity: 0 },
  show: {
    opacity: 1,
    transition: { staggerChildren: 0.05 },
  },
}

const item = {
  hidden: { opacity: 0, y: 12 },
  show: { opacity: 1, y: 0, transition: { duration: 0.3 } },
}

const PIE_COLORS = ['#EF4444', '#10B981', '#F59E0B', '#3B82F6']

const CUSTOM_TOOLTIP = ({ active, payload, label }: any) => {
  if (active && payload && payload.length) {
    return (
      <div className="bg-surface-secondary border border-border rounded-xl px-3 py-2 shadow-elevated backdrop-blur-xl text-xs">
        <p className="text-text-muted mb-1">{label}</p>
        {payload.map((entry: any, i: number) => (
          <p key={i} style={{ color: entry.color }} className="font-semibold">
            {entry.name}: {entry.value}{typeof entry.payload?.pct === 'number' ? ` (${entry.payload.pct}%)` : ''}
          </p>
        ))}
      </div>
    )
  }
  return null
}

function mapFeedItem(f: any, i: number) {
  return {
    id: i,
    type: f.type === 'alert' ? 'block' : f.type === 'intel' ? 'warning' : 'scan',
    message: f.event,
    time: f.time ? new Date(f.time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : 'Just now',
    severity: f.severity === 'critical' || f.severity === 'high' ? 'critical' : f.severity === 'medium' ? 'warning' : 'info',
  }
}

export default function DashboardPage() {
  const [stats, setStats] = useState<DashboardStats | null>(null)
  const [trends, setTrends] = useState<DashboardTrends | null>(null)
  const [days, setDays] = useState(30)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const [threatCategories, setThreatCategories] = useState<{ phishing: number, malware: number, fraud: number, spam: number } | null>(null)
  const [geography, setGeography] = useState<any[]>([])
  const [socHealth, setSocHealth] = useState<{ database: string, ml_service: string, threat_intelligence: string } | null>(null)
  const [riskDistribution, setRiskDistribution] = useState<Record<string, number>>({})
  const [activityStream, setActivityStream] = useState<any[]>([])

  const refresh = useCallback(() => {
    setLoading(true)
    setError(null)
    Promise.all([
      dashboardService.getStats(),
      dashboardService.getTrends(days),
      socService.getThreatCategories(),
      socService.getGeography(5),
      socService.getActivityFeed(6),
    ])
      .then(([statsData, trendsData, categories, geo, feed]) => {
        setStats(statsData)
        setTrends(trendsData)
        setThreatCategories(categories)
        setGeography(geo || [])
        setActivityStream((feed || []).map(mapFeedItem))
      })
      .catch((err: any) => {
        setError(err?.response?.data?.detail || err?.message || 'Failed to load dashboard data')
      })
      .finally(() => setLoading(false))

    socService.getDashboard(24)
      .then(soc => {
        setSocHealth(soc?.system_health ?? null)
        setRiskDistribution(soc?.risk_distribution ?? {})
      })
      .catch(() => {})
  }, [days])

  useEffect(() => {
    refresh()
  }, [refresh])

  useEffect(() => {
    const interval = setInterval(() => {
      socService.getActivityFeed(6)
        .then(feed => setActivityStream((feed || []).map(mapFeedItem)))
        .catch(() => {})
    }, 10000)
    return () => clearInterval(interval)
  }, [])

  const dailyData = trends?.daily_trends?.map(t => ({
    date: t.date,
    Total: t.total,
    Phishing: t.phishing,
    Legitimate: t.legitimate,
  })) || []

  const verdictData = Object.entries(trends?.verdict_distribution || {}).map(([name, value]) => ({
    name: name.charAt(0).toUpperCase() + name.slice(1),
    value,
  }))

  const threatCategoriesTotal = threatCategories
    ? threatCategories.phishing + threatCategories.malware + threatCategories.fraud + threatCategories.spam
    : 0

  const threatData = threatCategories
    ? [
        { name: 'Phishing', value: threatCategories.phishing, pct: threatCategoriesTotal ? Math.round((threatCategories.phishing / threatCategoriesTotal) * 100) : 0 },
        { name: 'Malware', value: threatCategories.malware, pct: threatCategoriesTotal ? Math.round((threatCategories.malware / threatCategoriesTotal) * 100) : 0 },
        { name: 'Fraud', value: threatCategories.fraud, pct: threatCategoriesTotal ? Math.round((threatCategories.fraud / threatCategoriesTotal) * 100) : 0 },
        { name: 'Spam', value: threatCategories.spam, pct: threatCategoriesTotal ? Math.round((threatCategories.spam / threatCategoriesTotal) * 100) : 0 },
      ].filter(d => d.value > 0)
    : (trends?.threat_types?.map(t => ({
        name: t.threat_type.replace(/_/g, ' '),
        value: t.count,
        pct: 0,
      })) || [])

  const detectionRate = stats?.detection_rate ? (stats.detection_rate * 100).toFixed(1) : '0'

  const criticalCount = riskDistribution.critical ?? 0
  const highCount = riskDistribution.high ?? 0
  const totalRiskCount = criticalCount + highCount + (riskDistribution.medium ?? 0) + (riskDistribution.low ?? 0)
  const criticalPct = totalRiskCount ? Math.round(((criticalCount + highCount) / totalRiskCount) * 100) : 0
  const threatLevel = criticalPct >= 50
    ? { label: 'ELEVATED', defcon: 'DEFCON 2', color: 'text-danger-400', gauge: 'critical' as const, desc: `${criticalCount + highCount} of ${totalRiskCount} analyzed domains fall in the high/critical risk band.` }
    : criticalPct >= 20
      ? { label: 'MODERATE', defcon: 'DEFCON 3', color: 'text-warning-400', gauge: 'high' as const, desc: 'Some analyzed domains show elevated risk indicators.' }
      : { label: 'NORMAL', defcon: 'DEFCON 5', color: 'text-success-400', gauge: 'low' as const, desc: 'No significant risk concentration detected in recent analyses.' }
  const healthEntries = socHealth ? Object.entries(socHealth) : null
  const healthyCount = healthEntries ? healthEntries.filter(([, v]) => v === 'healthy').length : 0
  const healthTotal = healthEntries?.length ?? 0
  const healthPct = healthTotal ? Math.round((healthyCount / healthTotal) * 100) : 0

  return (
    <motion.div variants={container} initial="hidden" animate="show" className="space-y-6 text-left">
      {/* Header */}
      <PageHeader
        eyebrow="Security Operations"
        title="Cyber Defense Command Center"
        subtitle="Real-time threat intelligence, system analytics, and live operations telemetry."
        icon={<BrainCircuit className="w-5 h-5" />}
        actions={
          <div className="flex items-center gap-2">
            {[7, 30, 90].map(d => (
              <Button
                key={d}
                variant={days === d ? 'default' : 'ghost'}
                size="sm"
                onClick={() => setDays(d)}
              >
                {d}d
              </Button>
            ))}
            <Button variant="outline" size="icon-sm" onClick={refresh} disabled={loading} aria-label="Refresh dashboard">
              <RefreshCw className={cn('w-4 h-4', loading && 'animate-spin')} />
            </Button>
          </div>
        }
      />

      {/* Error banner */}
      {error && (
        <div className="p-4 rounded-xl border border-danger-500/30 bg-danger-500/5 text-danger-300 text-sm flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 shrink-0" />
          <span>{error}</span>
          <Button variant="ghost" size="sm" onClick={refresh} className="ml-auto">Retry</Button>
        </div>
      )}

      {/* Threat Posture + System Health — real SOC data */}
      <motion.div variants={item} className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <ChartCard
          title="Security Posture"
          subtitle="Derived from SOC risk distribution"
          icon={<Radar className="w-4 h-4" />}
          className="lg:col-span-2"
          bodyClassName="flex items-center justify-between gap-6 flex-wrap"
        >
          <RiskGauge
            score={Math.max(criticalPct, 5)}
            size={170}
            level={threatLevel.gauge}
            label={threatLevel.label}
            sublabel={`${criticalPct}% high-risk domains`}
          />
          <div className="flex-1 min-w-[220px] space-y-4">
            <div className="flex items-center gap-3">
              <span className={cn('text-2xl font-display font-bold tracking-wider', threatLevel.color)}>{threatLevel.defcon}</span>
              <Badge variant={threatLevel.gauge === 'critical' ? 'danger' : threatLevel.gauge === 'high' ? 'warning' : 'success'} dot pulse={threatLevel.gauge !== 'low'}>
                {threatLevel.label}
              </Badge>
            </div>
            <p className="text-sm text-text-secondary leading-relaxed">{threatLevel.desc}</p>
            {totalRiskCount > 0 && (
              <div className="flex flex-wrap gap-2">
                {Object.entries(riskDistribution).map(([k, v]) => (
                  <span key={k} className="text-[11px] text-text-muted font-semibold">
                    {k.charAt(0).toUpperCase() + k.slice(1)}: <span className="text-text-secondary">{v}</span>
                  </span>
                ))}
              </div>
            )}
          </div>
        </ChartCard>

        <ChartCard
          title="Operations Health"
          subtitle="Backend service status"
          icon={<Server className="w-4 h-4" />}
          bodyClassName="flex flex-col justify-center"
        >
          {healthEntries && healthEntries.length > 0 ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="kpi-value text-success-400">{healthTotal ? healthPct : '—'}%</span>
                <Badge variant="success" dot>Operational</Badge>
              </div>
              <div className="h-1.5 w-full bg-white/[0.06] rounded-full overflow-hidden">
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${healthPct}%` }}
                  transition={{ duration: 1, ease: 'easeOut' }}
                  className="h-full bg-gradient-to-r from-success-500 to-cyan-500 rounded-full"
                />
              </div>
              <div className="space-y-2 pt-1">
                {healthEntries.map(([name, value]) => (
                  <div key={name} className="flex items-center justify-between text-xs">
                    <span className="text-text-secondary capitalize">{name.replace(/_/g, ' ')}</span>
                    <Badge variant={value === 'healthy' ? 'success' : 'danger'} dot pulse={value !== 'healthy'}>
                      {value}
                    </Badge>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <p className="text-sm text-text-muted">Health data unavailable.</p>
          )}
        </ChartCard>
      </motion.div>

      {/* KPI Row */}
      <motion.div variants={item} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <SecurityCard
          title="Total Scans"
          value={stats?.total_scans ?? 0}
          subtitle={`${stats?.scans_today ?? 0} today`}
          icon={<Activity className="w-5 h-5" />}
          loading={loading}
          animateValue
        />
        <SecurityCard
          title="Phishing Detected"
          value={stats?.phishing_detected ?? 0}
          subtitle={`${detectionRate}% detection rate`}
          icon={<ShieldAlert className="w-5 h-5" />}
          tone="danger"
          loading={loading}
          animateValue
        />
        <SecurityCard
          title="Safe URLs"
          value={stats?.legitimate_detected ?? 0}
          subtitle="Verified legitimate"
          icon={<ShieldCheck className="w-5 h-5" />}
          tone="success"
          loading={loading}
          animateValue
        />
        <SecurityCard
          title="Avg Risk Score"
          value={stats?.avg_risk_score?.toFixed(1) ?? '0'}
          subtitle="0-100 scale"
          icon={<TrendingUp className="w-5 h-5" />}
          tone={stats && stats.avg_risk_score > 50 ? 'warning' : 'default'}
          loading={loading}
          suffix=""
        />
        <SecurityCard
          title="AI Confidence"
          value={stats && stats.recent_scans?.length
            ? Math.round((() => {
              const avg = stats.recent_scans.reduce((acc: number, s: any) => acc + (s.confidence_score ?? 0), 0) / stats.recent_scans.length
              // Backend stores confidence as a 0–1 fraction; normalize to a percentage.
              return avg < 1 ? avg * 100 : avg
            })())
            : 0}
          subtitle="Ensemble model (avg)"
          icon={<BrainCircuit className="w-5 h-5" />}
          tone="info"
          loading={loading}
          suffix="%"
          animateValue
        />
        <SecurityCard
          title="MTTR"
          value={stats && stats.avg_processing_time_ms ? `${(stats.avg_processing_time_ms / 1000).toFixed(1)}s` : '0s'}
          subtitle="Avg processing time"
          icon={<Zap className="w-5 h-5" />}
          loading={loading}
        />
      </motion.div>

      {/* Primary Analytics Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <motion.div variants={item} className="lg:col-span-2">
          <ChartCard title="Scan Volume & Threat Trends" subtitle={`Last ${days} days`} icon={<TrendingUp className="w-4 h-4" />}>
            {dailyData.length === 0 ? (
              <EmptyState icon={Search} title="No trend data yet" description="Run URL analyses to populate scan trends." compact />
            ) : (
              <div className="h-[300px]">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={dailyData}>
                    <defs>
                      <linearGradient id="totalGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#3B82F6" stopOpacity={0.25} />
                        <stop offset="100%" stopColor="#3B82F6" stopOpacity={0} />
                      </linearGradient>
                      <linearGradient id="phishGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#EF4444" stopOpacity={0.25} />
                        <stop offset="100%" stopColor="#EF4444" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" vertical={false} />
                    <XAxis dataKey="date" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} width={36} />
                    <RechartTooltip content={<CUSTOM_TOOLTIP />} cursor={{ stroke: 'rgba(148,163,184,0.2)' }} />
                    <Area type="monotone" dataKey="Total" stroke="#3B82F6" strokeWidth={2} fill="url(#totalGrad)" />
                    <Area type="monotone" dataKey="Phishing" stroke="#EF4444" strokeWidth={2} fill="url(#phishGrad)" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
          </ChartCard>
        </motion.div>

        {/* Live Threat Activity Stream */}
        <motion.div variants={item}>
          <ChartCard
            title="Live Threat Activity"
            subtitle="Real-time SOC event feed"
            icon={<Activity className="w-4 h-4 text-danger-400" />}
            className="h-full"
            bodyClassName="overflow-y-auto max-h-[300px] space-y-3"
            footer={
              <div className="flex items-center gap-2">
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-danger-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-danger-500" />
                </span>
                <span className="text-[11px] text-text-muted font-medium">Streaming live — auto-refreshes</span>
              </div>
            }
          >
            {activityStream.length === 0 ? (
              <EmptyState icon={Activity} title="No recent activity" description="Detections and alert events will stream here in real time." compact />
            ) : (
              activityStream.map((evt) => (
                <div key={evt.id} className="flex gap-3 items-start">
                  <div className={cn(
                    "w-8 h-8 rounded-lg flex items-center justify-center shrink-0",
                    evt.severity === 'critical' ? 'bg-danger-500/10 text-danger-400' : evt.severity === 'warning' ? 'bg-warning-500/10 text-warning-400' : 'bg-primary-500/10 text-primary-400'
                  )}>
                    {evt.type === 'block' ? <ShieldAlert className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="text-xs font-medium text-text-primary leading-tight truncate">{evt.message}</p>
                    <div className="flex items-center gap-2 mt-1">
                      <span className="text-[10px] text-text-muted flex items-center gap-1">
                        <Clock className="w-2.5 h-2.5" />{evt.time}
                      </span>
                      <Badge variant={evt.severity === 'critical' ? 'danger' : evt.severity === 'warning' ? 'warning' : 'info'} className="text-[8px] px-1.5 py-px rounded">
                        {evt.severity}
                      </Badge>
                    </div>
                  </div>
                </div>
              ))
            )}
          </ChartCard>
        </motion.div>
      </div>

      {/* Analytics Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <motion.div variants={item}>
          <ChartCard title="Verdict Distribution" subtitle="Analyzed scan outcomes" icon={<Globe className="w-4 h-4" />}>
            {verdictData.length === 0 ? (
              <EmptyState icon={Shield} title="No verdicts yet" description="Scan results will appear here." compact />
            ) : (
              <div className="h-[250px] flex items-center justify-center">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={verdictData}
                      cx="50%" cy="50%"
                      innerRadius={55} outerRadius={85}
                      paddingAngle={3}
                      dataKey="value"
                    >
                      {verdictData.map((_, i) => (
                        <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />
                      ))}
                    </Pie>
                    <RechartTooltip content={<CUSTOM_TOOLTIP />} />
                    <Legend verticalAlign="bottom" height={36} formatter={(value) => <span className="text-xs text-text-secondary">{value}</span>} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            )}
          </ChartCard>
        </motion.div>

        <motion.div variants={item}>
          <ChartCard
            title="Threat Categories"
            subtitle="ML verdicts + threat intelligence"
            icon={<ShieldAlert className="w-4 h-4" />}
            actions={<Badge variant="danger">{threatCategoriesTotal} total</Badge>}
          >
            {loading ? (
              <div className="h-[250px] space-y-3 pt-4">
                {[0, 1, 2].map(i => <div key={i} className="skeleton h-10" />)}
              </div>
            ) : threatData.length === 0 ? (
              <EmptyState icon={Shield} title="No threats detected yet" description="Run URL analyses to populate threat categories from ML verdicts and threat intel." compact />
            ) : (
              <div className="h-[250px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={threatData.slice(0, 5)} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" horizontal={false} />
                    <XAxis type="number" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis dataKey="name" type="category" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} width={90} />
                    <RechartTooltip content={<CUSTOM_TOOLTIP />} cursor={{ fill: 'rgba(255,255,255,0.03)' }} />
                    <Bar dataKey="value" name="Threats" fill="#F59E0B" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
            {threatData.length > 0 && (
              <div className="flex flex-wrap gap-2 mt-3 pt-3 border-t border-border/30">
                {threatData.map(d => (
                  <span key={d.name} className="text-[11px] text-text-muted font-semibold">
                    {d.name}: <span className="text-text-secondary">{d.pct}%</span>
                  </span>
                ))}
              </div>
            )}
          </ChartCard>
        </motion.div>

        <motion.div variants={item}>
          <ChartCard title="Geographic Distribution" subtitle="Attack origins by country" icon={<Globe className="w-4 h-4" />}>
            {loading ? (
              <div className="h-[250px] space-y-3 pt-4">
                {[0, 1, 2].map(i => <div key={i} className="skeleton h-10" />)}
              </div>
            ) : (geography.length ? geography : (trends?.top_countries || [])).length === 0 ? (
              <EmptyState icon={Globe} title="No geographic data yet" description="IP and WHOIS location data from analyzed domains will appear here." compact />
            ) : (
              <div className="h-[250px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={(geography.length ? geography : (trends?.top_countries || [])).slice(0, 5).map((c: any) => ({ name: c.country, value: c.count, pct: c.percentage ?? 0 }))} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" horizontal={false} />
                    <XAxis type="number" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis dataKey="name" type="category" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} width={90} />
                    <RechartTooltip content={<CUSTOM_TOOLTIP />} cursor={{ fill: 'rgba(255,255,255,0.03)' }} />
                    <Bar dataKey="value" name="Attacks" fill="#10B981" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </ChartCard>
        </motion.div>
      </div>

      {/* Recent Scans Table */}
      <motion.div variants={item}>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Recent Threat Scans</CardTitle>
              <CardDescription>Latest analyzed endpoints across the platform</CardDescription>
            </div>
            <Button variant="ghost" size="sm" className="gap-1">
              View Audit Trail
            </Button>
          </CardHeader>
          <CardContent>
            {!stats?.recent_scans?.length ? (
              <EmptyState icon={Search} title="No recent scans" description="Analyze a URL to begin building your threat history." />
            ) : (
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Scanned Endpoint (URL)</th>
                      <th>Verdict</th>
                      <th>Risk Rating</th>
                      <th className="text-right">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody>
                    {stats.recent_scans.slice(0, 8).map((scan: any) => (
                      <tr key={scan.analysis_id}>
                        <td className="max-w-[350px]">
                          <span className="font-mono text-xs truncate block text-primary-400">{scan.url}</span>
                        </td>
                        <td>
                          <Badge variant={scan.final_verdict === 'phishing' ? 'danger' : 'success'} dot>
                            {scan.final_verdict || 'Unknown'}
                          </Badge>
                        </td>
                        <td>
                          <span className={cn(
                            'text-xs font-semibold tabular-nums',
                            (scan.risk_score ?? 0) >= 70 ? 'text-danger-400' :
                            (scan.risk_score ?? 0) >= 40 ? 'text-warning-400' : 'text-success-400'
                          )}>
                            {scan.risk_score ?? '—'}% Risk
                          </span>
                        </td>
                        <td className="text-right text-xs text-text-muted">
                          {new Date(scan.submitted_at).toLocaleDateString()} {new Date(scan.submitted_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      </motion.div>
    </motion.div>
  )
}
