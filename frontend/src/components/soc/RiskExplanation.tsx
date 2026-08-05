import { useState } from 'react'
import {
  Shield, TrendingUp, TrendingDown, AlertTriangle, Info, ChevronDown,
  ExternalLink, Layers, Activity, Globe, Database, Users,
} from 'lucide-react'

export interface RiskFactor {
  name: string
  contribution: number // 0-100
  severity: 'critical' | 'high' | 'medium' | 'low' | 'positive'
  description: string
  source?: string
}

interface RiskExplanationProps {
  riskScore: number
  riskLevel: 'critical' | 'high' | 'medium' | 'low' | 'unknown'
  factors: RiskFactor[]
  threatSources?: string[]
  domain?: string
  explanation?: string
  className?: string
}

const RISK_COLORS: Record<string, { text: string; bg: string; border: string; glow: string; label: string }> = {
  critical: { text: 'text-red-400', bg: 'bg-red-500/10', border: 'border-red-500/30', glow: 'shadow-red-500/20', label: 'CRITICAL RISK' },
  high: { text: 'text-orange-400', bg: 'bg-orange-500/10', border: 'border-orange-500/30', glow: 'shadow-orange-500/20', label: 'HIGH RISK' },
  medium: { text: 'text-yellow-400', bg: 'bg-yellow-500/10', border: 'border-yellow-500/30', glow: 'shadow-yellow-500/20', label: 'MEDIUM RISK' },
  low: { text: 'text-green-400', bg: 'bg-green-500/10', border: 'border-green-500/30', glow: 'shadow-green-500/20', label: 'LOW RISK' },
  unknown: { text: 'text-slate-400', bg: 'bg-slate-500/10', border: 'border-slate-500/30', glow: 'shadow-slate-500/20', label: 'UNKNOWN RISK' },
}

const SEVERITY_BADGES: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/30',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
  medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  low: 'bg-slate-500/20 text-slate-300 border-slate-500/30',
  positive: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30',
}

const FACTOR_ICONS: Record<string, any> = {
  ioc: Shield,
  domain: Globe,
  infrastructure: Activity,
  campaign: Layers,
  threat_actor: Users,
  reputation: TrendingDown,
}

function getFactorIcon(name: string) {
  const key = Object.keys(FACTOR_ICONS).find(k => name.toLowerCase().includes(k))
  return key ? FACTOR_ICONS[key] : AlertTriangle
}

export default function RiskExplanation({
  riskScore,
  riskLevel,
  factors,
  threatSources = [],
  domain,
  explanation,
  className = '',
}: RiskExplanationProps) {
  const [expandedFactors, setExpandedFactors] = useState<string[]>([])
  const [showSources, setShowSources] = useState(false)

  const colors = RISK_COLORS[riskLevel] || RISK_COLORS.unknown
  const sortedFactors = [...factors].sort((a, b) => b.contribution - a.contribution)

  const toggleFactor = (name: string) => {
    setExpandedFactors(prev =>
      prev.includes(name) ? prev.filter(f => f !== name) : [...prev, name],
    )
  }

  // Risk score arc calculation
  const scoreAngle = (riskScore / 100) * 270 - 135
  const scoreRadians = (scoreAngle * Math.PI) / 180
  const arcRadius = 54
  const cx = 64
  const cy = 64
  const endX = cx + arcRadius * Math.cos(scoreRadians)
  const endY = cy + arcRadius * Math.sin(scoreRadians)
  const largeArc = riskScore > 50 ? 1 : 0

  // Aggregate severity counts
  const severityCounts = {
    critical: factors.filter(f => f.severity === 'critical').length,
    high: factors.filter(f => f.severity === 'high').length,
    medium: factors.filter(f => f.severity === 'medium').length,
    positive: factors.filter(f => f.severity === 'positive').length,
  }

  return (
    <div className={`space-y-4 ${className}`}>
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Shield className={`w-4 h-4 ${colors.text}`} />
          <span className="text-xs font-semibold text-slate-300 uppercase tracking-wider">Risk Assessment</span>
          {domain && <span className="text-xs text-slate-500">for {domain}</span>}
        </div>
        <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${colors.border} ${colors.text} ${colors.bg}`}>
          {colors.label}
        </span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {/* Risk Score Gauge */}
        <div className="bg-slate-800/50 border border-slate-700/50 rounded-xl p-4 flex items-center justify-center">
          <div className="relative w-32 h-32">
            <svg className="w-32 h-32 -rotate-90" viewBox="0 0 128 128">
              {/* Background arc */}
              <path
                d="M 64 10 A 54 54 0 1 1 63.99 10"
                fill="none"
                stroke="#1e293b"
                strokeWidth="8"
                strokeLinecap="round"
              />
              {/* Score arc */}
              <path
                d={`M 64 10 A 54 54 0 ${largeArc} 1 ${endX} ${endY}`}
                fill="none"
                stroke={colors.text.replace('text-', '')}
                className={`${colors.text.replace('text-', 'fill-').replace('400', '500')}`}
                strokeWidth="8"
                strokeLinecap="round"
                style={{ stroke: riskLevel === 'critical' ? '#ef4444' : riskLevel === 'high' ? '#f97316' : riskLevel === 'medium' ? '#eab308' : '#22c55e' }}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className={`text-3xl font-bold ${colors.text}`}>{riskScore}</span>
              <span className="text-[10px] text-slate-500 uppercase tracking-wider">Risk Score</span>
            </div>
          </div>
        </div>

        {/* Factors Breakdown */}
        <div className="md:col-span-2 space-y-3">
          {sortedFactors.slice(0, 6).map((factor) => {
            const isExpanded = expandedFactors.includes(factor.name)
            const Icon = getFactorIcon(factor.name)

            return (
              <div key={factor.name}>
                <div
                  className="flex items-center gap-3 p-2.5 rounded-lg bg-slate-800/30 border border-slate-700/30 hover:border-slate-600/50 transition-all cursor-pointer"
                  onClick={() => toggleFactor(factor.name)}>
                  {/* Factor icon */}
                  <div className={`p-1.5 rounded-lg ${
                    factor.severity === 'positive' ? 'bg-emerald-500/10 text-emerald-400' :
                    factor.severity === 'critical' ? 'bg-red-500/10 text-red-400' :
                    factor.severity === 'high' ? 'bg-orange-500/10 text-orange-400' :
                    'bg-slate-500/10 text-slate-400'
                  }`}>
                    <Icon className="w-3.5 h-3.5" />
                  </div>

                  {/* Name + severity */}
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-medium text-slate-200 truncate">{factor.name}</span>
                      <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold border ${SEVERITY_BADGES[factor.severity]}`}>
                        {factor.severity}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 truncate mt-0.5">{factor.description}</p>
                  </div>

                  {/* Contribution bar */}
                  <div className="flex items-center gap-2 shrink-0">
                    <div className="w-16 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          factor.severity === 'positive' ? 'bg-emerald-500' :
                          factor.contribution > 70 ? 'bg-red-500' :
                          factor.contribution > 40 ? 'bg-orange-500' : 'bg-yellow-500'
                        }`}
                        style={{ width: `${factor.contribution}%` }} />
                    </div>
                    <span className="text-xs text-slate-500 w-8 text-right">{factor.contribution}%</span>
                  </div>

                  <ChevronDown className={`w-3.5 h-3.5 text-slate-600 transition-transform ${isExpanded ? 'rotate-180' : ''}`} />
                </div>

                {/* Expanded detail */}
                {isExpanded && (
                  <div className="ml-9 pl-4 py-2 border-l-2 border-slate-700/30">
                    <p className="text-xs text-slate-300 leading-relaxed">{factor.description}</p>
                    {factor.source && (
                      <div className="flex items-center gap-1 mt-1.5">
                        <Database className="w-3 h-3 text-slate-500" />
                        <span className="text-[10px] text-slate-500">Source: {factor.source}</span>
                      </div>
                    )}
                    <div className="flex items-center gap-2 mt-1.5">
                      <span className="text-[10px] text-slate-500">Weight: {factor.contribution}%</span>
                      <span className="w-1 h-1 rounded-full bg-slate-700" />
                      <span className={`text-[10px] ${factor.severity === 'positive' ? 'text-emerald-400' : 'text-red-400'}`}>
                        {factor.severity === 'positive' ? 'Risk Mitigator' : 'Risk Contributor'}
                      </span>
                    </div>
                  </div>
                )}
              </div>
            )
          })}
        </div>
      </div>

      {/* Explanation */}
      {explanation && (
        <div className="bg-slate-800/30 border border-slate-700/30 rounded-xl p-4">
          <div className="flex items-center gap-2 mb-2">
            <Info className="w-4 h-4 text-slate-400" />
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Explanation</span>
          </div>
          <p className="text-sm text-slate-300 leading-relaxed">{explanation}</p>
        </div>
      )}

      {/* Threat Sources */}
      {threatSources.length > 0 && (
        <div className="border-t border-slate-700/30 pt-3">
          <button
            onClick={() => setShowSources(!showSources)}
            className="flex items-center gap-2 text-left w-full">
            <Globe className={`w-3.5 h-3.5 ${showSources ? 'text-blue-400' : 'text-slate-600'}`} />
            <span className="text-xs font-medium text-slate-400">
              Threat Intelligence Sources ({threatSources.length})
            </span>
            <ChevronDown className={`w-3 h-3 text-slate-600 ml-auto transition-transform ${showSources ? 'rotate-180' : ''}`} />
          </button>
          {showSources && (
            <div className="mt-2 grid grid-cols-2 md:grid-cols-3 gap-2">
              {threatSources.map((source, idx) => (
                <div key={idx} className="flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-800/30 border border-slate-700/30">
                  <Activity className="w-3 h-3 text-purple-400" />
                  <span className="text-xs text-slate-300">{source}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Summary stats */}
      <div className="flex flex-wrap items-center gap-3 text-[10px] text-slate-600 pt-1 border-t border-slate-700/20">
        <span className="flex items-center gap-1">
          <TrendingUp className="w-3 h-3 text-red-400" /> {severityCounts.critical + severityCounts.high} risk factors
        </span>
        <span className="w-1 h-1 rounded-full bg-slate-700" />
        <span className="flex items-center gap-1">
          <TrendingDown className="w-3 h-3 text-emerald-400" /> {severityCounts.positive} mitigators
        </span>
        <span className="w-1 h-1 rounded-full bg-slate-700" />
        <span>{factors.length} total factors considered</span>
      </div>
    </div>
  )
}

/** Extract risk factors from an SOCAssistantResponse structured_data */
export function riskFactorsFromAnalysis(structuredData: Record<string, any> | null): {
  riskScore: number
  riskLevel: 'critical' | 'high' | 'medium' | 'low' | 'unknown'
  factors: RiskFactor[]
  threatSources: string[]
  explanation?: string
} {
  const data = structuredData || {}
  const riskScore = data.risk_score ?? data.score ?? 50
  const riskLevel: RiskExplanationProps['riskLevel'] =
    (data.risk_level as RiskExplanationProps['riskLevel']) ||
    (data.severity as RiskExplanationProps['riskLevel']) ||
    (riskScore >= 80 ? 'critical' : riskScore >= 60 ? 'high' : riskScore >= 40 ? 'medium' : 'low')

  const factors: RiskFactor[] = []
  const threatSources: string[] = data.threat_sources || data.sources || []

  // Build factors from structured data
  if (data.ioc_matches && Array.isArray(data.ioc_matches)) {
    const criticalIocs = data.ioc_matches.filter((i: any) => i.severity === 'critical' || i.severity === 'high')
    if (criticalIocs.length > 0) {
      factors.push({
        name: 'Malicious IOCs',
        contribution: Math.min(criticalIocs.length * 15, 100),
        severity: criticalIocs.some((i: any) => i.severity === 'critical') ? 'critical' : 'high',
        description: `${criticalIocs.length} high-severity indicators of compromise detected`,
        source: 'IOC Database',
      })
    }
  }

  if (data.domain_analysis && typeof data.domain_analysis === 'object') {
    const da = data.domain_analysis
    if (da.risk_score && da.risk_score > 40) {
      factors.push({
        name: 'Domain Reputation',
        contribution: da.risk_score,
        severity: da.risk_score >= 80 ? 'critical' : da.risk_score >= 60 ? 'high' : 'medium',
        description: da.reasoning || da.explanation || `Domain risk score: ${da.risk_score}/100`,
        source: da.source || 'Domain Analysis',
      })
    }
  }

  if (data.threat_intel && typeof data.threat_intel === 'object') {
    const ti = data.threat_intel
    if (ti.actor || ti.threat_actor) {
      factors.push({
        name: `Threat Actor: ${ti.actor || ti.threat_actor}`,
        contribution: ti.confidence ? ti.confidence * 100 : 60,
        severity: ti.severity || 'high',
        description: ti.description || `Associated with known threat actor activities`,
        source: ti.source || 'Threat Intelligence',
      })
    }
  }

  if (data.related_campaigns && Array.isArray(data.related_campaigns) && data.related_campaigns.length > 0) {
    factors.push({
      name: 'Campaign Association',
      contribution: Math.min(data.related_campaigns.length * 10, 80),
      severity: 'medium',
      description: `Associated with ${data.related_campaigns.length} threat campaigns`,
      source: 'Campaign Intelligence',
    })
  }

  if (data.related_alerts && Array.isArray(data.related_alerts)) {
    const criticalAlerts = data.related_alerts.filter((a: any) => a.priority === 'critical' || a.priority === 'high')
    if (criticalAlerts.length > 0) {
      factors.push({
        name: 'Active Security Alerts',
        contribution: Math.min(criticalAlerts.length * 12, 90),
        severity: criticalAlerts.some((a: any) => a.priority === 'critical') ? 'high' : 'medium',
        description: `${criticalAlerts.length} active alerts with correlation to domain`,
        source: 'Alert Engine',
      })
    }
  }

  // Positive factors (risk mitigators)
  if (data.risk_mitigators && Array.isArray(data.risk_mitigators)) {
    for (const m of data.risk_mitigators) {
      factors.push({
        name: m.name || 'Risk Mitigator',
        contribution: m.weight || 20,
        severity: 'positive',
        description: m.description || 'Reduces overall risk score',
        source: m.source,
      })
    }
  }

  if (factors.length === 0) {
    factors.push({
      name: 'Baseline Risk',
      contribution: riskScore,
      severity: (riskLevel === 'unknown' ? 'medium' : riskLevel) as RiskFactor['severity'],
      description: 'Overall risk assessment based on available intelligence',
    })
  }

  const explanation = data.reasoning || data.explanation || data.analysis || undefined

  return { riskScore, riskLevel, factors, threatSources, explanation }
}
