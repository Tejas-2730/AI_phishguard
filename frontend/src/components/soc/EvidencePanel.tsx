import { useState } from 'react'
import {
  Shield, FileText, AlertTriangle, ExternalLink, ChevronDown, ChevronRight,
  Lightbulb, CheckCircle, XCircle, HelpCircle, Search, Activity, Globe,
} from 'lucide-react'

export interface EvidenceItem {
  source: string
  type: 'ioc' | 'alert' | 'case' | 'threat_intel' | 'domain_analysis' | 'timeline' | 'report'
  label: string
  value: string
  confidence?: number
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info'
  detail?: string
}

interface EvidencePanelProps {
  evidence: EvidenceItem[]
  confidence: number
  reasoning?: string
  title?: string
  className?: string
}

const TYPE_CONFIG = {
  ioc: { icon: Shield, color: 'text-cyan-400', bg: 'bg-cyan-500/10', border: 'border-cyan-500/20' },
  alert: { icon: AlertTriangle, color: 'text-amber-400', bg: 'bg-amber-500/10', border: 'border-amber-500/20' },
  case: { icon: FileText, color: 'text-blue-400', bg: 'bg-blue-500/10', border: 'border-blue-500/20' },
  threat_intel: { icon: Activity, color: 'text-purple-400', bg: 'bg-purple-500/10', border: 'border-purple-500/20' },
  domain_analysis: { icon: Globe, color: 'text-emerald-400', bg: 'bg-emerald-500/10', border: 'border-emerald-500/20' },
  timeline: { icon: Search, color: 'text-rose-400', bg: 'bg-rose-500/10', border: 'border-rose-500/20' },
  report: { icon: FileText, color: 'text-indigo-400', bg: 'bg-indigo-500/10', border: 'border-indigo-500/20' },
}

const SEVERITY_STYLES: Record<string, string> = {
  critical: 'bg-red-500 text-white',
  high: 'bg-orange-500 text-white',
  medium: 'bg-yellow-500 text-black',
  low: 'bg-slate-500 text-white',
  info: 'bg-blue-500 text-white',
}

export default function EvidencePanel({
  evidence,
  confidence,
  reasoning,
  title = 'Evidence Analysis',
  className = '',
}: EvidencePanelProps) {
  const [expanded, setExpanded] = useState<string | null>(null)
  const [showReasoning, setShowReasoning] = useState(false)

  return (
    <div className={`space-y-3 ${className}`}>
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Lightbulb className="w-4 h-4 text-amber-400" />
          <span className="text-xs font-semibold text-slate-300 uppercase tracking-wider">{title}</span>
        </div>
        <div className="flex items-center gap-2">
          {/* Confidence badge */}
          <div className="flex items-center gap-1.5 px-2 py-1 rounded-md bg-slate-700/50">
            <span className="text-[10px] text-slate-400">Confidence</span>
            <div className="h-1.5 w-12 bg-slate-600 rounded-full overflow-hidden">
              <div
                className={`h-full rounded-full transition-all ${
                  confidence >= 0.8 ? 'bg-emerald-500' : confidence >= 0.5 ? 'bg-yellow-500' : 'bg-red-500'
                }`}
                style={{ width: `${confidence * 100}%` }} />
            </div>
            <span className={`text-[10px] font-bold ${
              confidence >= 0.8 ? 'text-emerald-400' : confidence >= 0.5 ? 'text-yellow-400' : 'text-red-400'
            }`}>
              {(confidence * 100).toFixed(0)}%
            </span>
          </div>
        </div>
      </div>

      {/* Evidence grid */}
      <div className="grid grid-cols-1 gap-2">
        {evidence.map((item, idx) => {
          const config = TYPE_CONFIG[item.type] || TYPE_CONFIG.report
          const Icon = config.icon
          const isExpanded = expanded === `${idx}`

          return (
            <div
              key={idx}
              className={`group rounded-lg border ${
                isExpanded
                  ? `${config.border} ${config.bg}`
                  : 'border-slate-700/30 hover:border-slate-600/50'
              } transition-all cursor-pointer`}
              onClick={() => setExpanded(isExpanded ? null : `${idx}`)}>
              <div className="flex items-start gap-3 p-3">
                {/* Type icon */}
                <div className={`p-1.5 rounded-lg ${config.bg} shrink-0 ${config.color}`}>
                  <Icon className="w-3.5 h-3.5" />
                </div>

                {/* Content */}
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-0.5">
                    <span className={`text-[10px] font-semibold uppercase tracking-wider ${config.color}`}>
                      {item.type.replace(/_/g, ' ')}
                    </span>
                    {item.severity && (
                      <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${SEVERITY_STYLES[item.severity]}`}>
                        {item.severity}
                      </span>
                    )}
                    {item.confidence !== undefined && (
                      <span className="text-[9px] text-slate-500">{(item.confidence * 100).toFixed(0)}% conf</span>
                    )}
                  </div>
                  <p className="text-sm font-medium text-slate-200 truncate">{item.label}</p>
                  <p className="text-xs text-slate-400 truncate">{item.source}</p>
                </div>

                {/* Expand indicator */}
                <div className={`shrink-0 transition-transform ${isExpanded ? 'rotate-90' : ''}`}>
                  <ChevronRight className="w-4 h-4 text-slate-600" />
                </div>
              </div>

              {/* Expanded detail */}
              {isExpanded && (
                <div className="px-3 pb-3 pt-0">
                  <div className="ml-10 pl-3 border-l-2 border-slate-700/50">
                    <p className="text-xs text-slate-300 mb-2">{item.value}</p>
                    {item.detail && (
                      <p className="text-[11px] text-slate-400 leading-relaxed">{item.detail}</p>
                    )}
                    {/* Action buttons */}
                    <div className="flex items-center gap-2 mt-2">
                      <button
                        onClick={(e) => { e.stopPropagation() }}
                        className="flex items-center gap-1 px-2 py-1 rounded bg-slate-700/50 text-[10px] text-blue-400 hover:text-blue-300 transition-colors">
                        <ExternalLink className="w-3 h-3" /> View Details
                      </button>
                      <button
                        onClick={(e) => { e.stopPropagation() }}
                        className="flex items-center gap-1 px-2 py-1 rounded bg-slate-700/50 text-[10px] text-slate-400 hover:text-slate-300 transition-colors">
                        <CheckCircle className="w-3 h-3" /> Corroborate
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )
        })}
      </div>

      {/* Reasoning section */}
      {reasoning && (
        <div className="border-t border-slate-700/30 pt-2">
          <button
            onClick={() => setShowReasoning(!showReasoning)}
            className="flex items-center gap-2 w-full text-left">
            <Lightbulb className={`w-3.5 h-3.5 transition-colors ${showReasoning ? 'text-amber-400' : 'text-slate-600'}`} />
            <span className="text-xs font-medium text-slate-400">
              {showReasoning ? 'Hide AI Reasoning' : 'Show AI Reasoning'}
            </span>
            <ChevronDown className={`w-3 h-3 text-slate-600 ml-auto transition-transform ${showReasoning ? 'rotate-180' : ''}`} />
          </button>
          {showReasoning && (
            <div className="mt-2 ml-5 p-3 rounded-lg bg-slate-800/50 border border-slate-700/30">
              <p className="text-xs text-slate-300 leading-relaxed">{reasoning}</p>
              <div className="flex items-center gap-2 mt-2">
                <span className="px-2 py-0.5 rounded bg-blue-500/10 text-[9px] text-blue-400 font-semibold">
                  AI Generated
                </span>
                <span className="text-[9px] text-slate-600">Based on available evidence</span>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Evidence count summary */}
      <div className="flex items-center gap-2 text-[10px] text-slate-600">
        <span>{evidence.length} evidence sources</span>
        <span className="w-1 h-1 rounded-full bg-slate-700" />
        <span>
          {evidence.filter(e => (e.confidence || 0) >= 0.7).length} high confidence
        </span>
        <span className="w-1 h-1 rounded-full bg-slate-700" />
        <span>
          {evidence.filter(e => e.severity === 'critical' || e.severity === 'high').length} critical
        </span>
      </div>
    </div>
  )
}

/** Converts an SOCAssistantResponse into EvidencePanel props */
export function evidenceFromAssistantResponse(
  response: { evidence_cited?: string[]; structured_data?: Record<string, any> | null; confidence?: number; content?: string },
): { evidence: EvidenceItem[]; confidence: number; reasoning?: string } {
  const evidence: EvidenceItem[] = []
  const structured = response.structured_data || {}
  const confidence = response.confidence ?? 0.5

  // Build evidence from structured data
  if (structured.ioc_matches && Array.isArray(structured.ioc_matches)) {
    for (const ioc of structured.ioc_matches.slice(0, 10)) {
      evidence.push({
        source: ioc.source || 'IOC Database',
        type: 'ioc',
        label: ioc.value || ioc.ioc_value || 'Unknown IOC',
        value: `Type: ${ioc.ioc_type || ioc.type || 'unknown'} | Confidence: ${((ioc.confidence ?? 0.5) * 100).toFixed(0)}%`,
        confidence: ioc.confidence ?? 0.5,
        severity: ioc.severity || 'medium',
        detail: ioc.description || ioc.context || '',
      })
    }
  }

  if (structured.related_alerts && Array.isArray(structured.related_alerts)) {
    for (const alert of structured.related_alerts.slice(0, 5)) {
      evidence.push({
        source: alert.source || 'Alert Engine',
        type: 'alert',
        label: alert.title || alert.name || 'Related Alert',
        value: alert.description || `Priority: ${alert.priority || 'unknown'}`,
        severity: alert.severity || alert.priority || 'medium',
        confidence: alert.confidence ?? 0.5,
      })
    }
  }

  if (structured.related_cases && Array.isArray(structured.related_cases)) {
    for (const c of structured.related_cases.slice(0, 5)) {
      evidence.push({
        source: `Case #${c.id?.slice(0, 8) || 'unknown'}`,
        type: 'case',
        label: c.title || c.name || 'Related Case',
        value: c.description || `Status: ${c.status || 'open'}`,
        severity: c.priority === 'critical' ? 'critical' : c.priority === 'high' ? 'high' : 'medium',
        confidence: 0.7,
      })
    }
  }

  if (structured.threat_intel && typeof structured.threat_intel === 'object') {
    const ti = structured.threat_intel
    evidence.push({
      source: ti.source || 'Threat Intelligence Feed',
      type: 'threat_intel',
      label: ti.actor || ti.threat_actor || 'Threat Actor',
      value: `Campaigns: ${(ti.campaigns || ti.related_campaigns || []).join(', ') || 'Unknown'}`,
      severity: ti.severity || 'medium',
      confidence: ti.confidence ?? 0.5,
    })
  }

  if (structured.domain_analysis && typeof structured.domain_analysis === 'object') {
    const da = structured.domain_analysis
    evidence.push({
      source: 'Domain Analysis',
      type: 'domain_analysis',
      label: da.domain || 'Analyzed Domain',
      value: `Risk: ${da.risk_score ?? da.score ?? 'N/A'} | Verdict: ${da.verdict || da.risk_level || 'unknown'}`,
      severity: da.risk_level || (da.risk_score && da.risk_score > 70 ? 'high' : 'medium'),
      confidence: da.confidence ?? 0.5,
      detail: da.reasoning || da.explanation || '',
    })
  }

  if (structured.timeline_events && Array.isArray(structured.timeline_events)) {
    for (const ev of structured.timeline_events.slice(0, 5)) {
      evidence.push({
        source: ev.source || 'Intelligence Timeline',
        type: 'timeline',
        label: ev.title || ev.event_type || 'Timeline Event',
        value: ev.description || `Severity: ${ev.severity || 'info'}`,
        severity: ev.severity || 'info',
        confidence: 0.6,
        detail: ev.detail || '',
      })
    }
  }

  // Fall back to evidence_cited if no structured evidence built
  if (evidence.length === 0 && response.evidence_cited) {
    for (const cited of response.evidence_cited) {
      evidence.push({
        source: cited,
        type: 'report',
        label: cited.length > 80 ? cited.slice(0, 80) + '...' : cited,
        value: cited,
        confidence: 0.5,
        severity: 'info',
      })
    }
  }

  // Extract reasoning from structured_data
  const reasoning = structured.reasoning || structured.explanation || undefined

  return { evidence, confidence, reasoning }
}
