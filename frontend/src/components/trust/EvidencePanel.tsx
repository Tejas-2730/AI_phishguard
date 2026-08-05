import { motion } from 'framer-motion'
import {
  CheckCircle2, XCircle, AlertCircle, HelpCircle,
  Shield, ShieldCheck, ShieldAlert, Eye, ShoppingBag,
  Landmark, HeartHandshake, Globe, Activity, Brain,
  ExternalLink
} from 'lucide-react'
import type { EvidenceItem, TrustCategoryResult, TrustEvaluation } from '@/types'

interface EvidencePanelProps {
  evaluation?: TrustEvaluation | null
  evidence?: EvidenceItem[] | null
  evidenceConfidence?: string | null
}

const categoryIcons: Record<string, typeof Shield> = {
  technical: Shield,
  business: Landmark,
  shopping: ShoppingBag,
  community: HeartHandshake,
  privacy: Eye,
  popularity: Globe,
  threat_intelligence: ShieldAlert,
  ai_prediction: Brain,
}

const categoryColors: Record<string, string> = {
  technical: 'from-blue-500 to-indigo-500',
  business: 'from-emerald-500 to-teal-500',
  shopping: 'from-pink-500 to-rose-500',
  community: 'from-purple-500 to-violet-500',
  privacy: 'from-amber-500 to-orange-500',
  popularity: 'from-cyan-500 to-blue-500',
  threat_intelligence: 'from-red-500 to-orange-500',
  ai_prediction: 'from-indigo-500 to-purple-500',
}

const severityConfig = {
  positive: { icon: CheckCircle2, color: 'text-emerald-400', bg: 'bg-emerald-500/10 border-emerald-500/20', label: 'Positive' },
  negative: { icon: XCircle, color: 'text-red-400', bg: 'bg-red-500/10 border-red-500/20', label: 'Warning' },
  neutral: { icon: AlertCircle, color: 'text-blue-400', bg: 'bg-blue-500/10 border-blue-500/20', label: 'Info' },
  unavailable: { icon: HelpCircle, color: 'text-slate-400', bg: 'bg-slate-500/10 border-slate-500/20', label: 'Unavailable' },
}

function EvidenceBadge({ severity }: { severity: string }) {
  const cfg = severityConfig[severity as keyof typeof severityConfig] || severityConfig.neutral
  const Icon = cfg.icon
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-lg border text-[9px] font-black uppercase tracking-widest ${cfg.bg} ${cfg.color}`}>
      <Icon className="w-3 h-3" />
      {cfg.label}
    </span>
  )
}

function EvidenceCard({ item, index }: { item: EvidenceItem; index: number }) {
  const cfg = severityConfig[item.severity] || severityConfig.neutral
  const Icon = cfg.icon

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: index * 0.03 }}
      className={`border rounded-xl p-4 space-y-2 ${cfg.bg}`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-2.5 flex-1 min-w-0">
          <Icon className={`w-4 h-4 shrink-0 mt-0.5 ${cfg.color}`} />
          <div className="space-y-1 min-w-0">
            <p className="text-xs font-semibold text-white leading-relaxed">{item.description}</p>
            {item.recommendation && (
              <p className="text-[10px] font-medium text-slate-400 italic">
                💡 {item.recommendation}
              </p>
            )}
          </div>
        </div>
        <EvidenceBadge severity={item.severity} />
      </div>

      <div className="flex flex-wrap items-center gap-3 text-[9px] font-bold text-slate-500 uppercase tracking-wider pt-1">
        <span className="flex items-center gap-1">
          Source:
          <span className="text-slate-300 font-black">{item.source.replace(/_/g, ' ')}</span>
        </span>
        <span className="flex items-center gap-1">
          Category:
          <span className="text-slate-300 font-black">{item.category.replace(/_/g, ' ')}</span>
        </span>
        <span className="flex items-center gap-1">
          Confidence:
          <span className={`font-black ${item.confidence >= 0.8 ? 'text-emerald-400' : item.confidence >= 0.5 ? 'text-amber-400' : 'text-slate-400'}`}>
            {Math.round(item.confidence * 100)}%
          </span>
        </span>
      </div>
    </motion.div>
  )
}

function TrustCategoryCard({ category }: { category: TrustCategoryResult }) {
  const Icon = categoryIcons[category.category] || Activity
  const gradient = categoryColors[category.category] || 'from-slate-500 to-slate-600'

  const confidenceColor = category.confidence === 'high' ? 'text-emerald-400' 
    : category.confidence === 'medium' ? 'text-amber-400' 
    : 'text-red-400'

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.97 }}
      animate={{ opacity: 1, scale: 1 }}
      className="border border-slate-800 bg-slate-950/60 rounded-2xl p-5 space-y-4 hover:border-slate-700 transition"
    >
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className={`p-2 rounded-xl bg-gradient-to-br ${gradient} bg-opacity-10`}>
            <Icon className="w-4 h-4 text-white" />
          </div>
          <div>
            <span className="text-xs font-black text-white uppercase tracking-wider">
              {category.category.replace(/_/g, ' ')}
            </span>
            <span className={`text-[9px] font-black uppercase tracking-widest block ${confidenceColor}`}>
              {category.confidence} confidence
            </span>
          </div>
        </div>
        <div className="text-right">
          <span className="text-xl font-black text-white">{category.score}</span>
          <span className="text-[9px] font-black text-slate-500 uppercase tracking-widest block">/ 100</span>
        </div>
      </div>

      {/* Contribution bar */}
      <div className="space-y-1">
        <div className="flex justify-between text-[9px] font-bold text-slate-500">
          <span>Weight: {(category.weight * 100).toFixed(0)}%</span>
          <span>Contribution: {category.contribution.toFixed(1)}</span>
        </div>
        <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden">
          <motion.div
            initial={{ width: 0 }}
            animate={{ width: `${category.score}%` }}
            transition={{ duration: 0.8, ease: 'easeOut' }}
            className={`h-full bg-gradient-to-r ${gradient} rounded-full`}
          />
        </div>
      </div>

      {/* Reasoning */}
      <p className="text-[10px] font-semibold text-slate-400 leading-relaxed">
        {category.reasoning}
      </p>

      {/* Evidence items for this category */}
      {category.evidence && category.evidence.length > 0 && (
        <div className="space-y-2 pt-2 border-t border-slate-800">
          <span className="text-[9px] font-black uppercase tracking-widest text-slate-500">
            Evidence ({category.evidence_count})
          </span>
          <div className="space-y-1.5">
            {category.evidence.map((ev, i) => (
              <EvidenceCard key={i} item={ev} index={i} />
            ))}
          </div>
        </div>
      )}
    </motion.div>
  )
}

export default function EvidencePanel({ evaluation, evidence, evidenceConfidence }: EvidencePanelProps) {
  if (!evaluation && (!evidence || evidence.length === 0)) {
    return (
      <div className="card border border-slate-900 bg-slate-950 p-8 text-center">
        <HelpCircle className="w-8 h-8 text-slate-600 mx-auto mb-3" />
        <p className="text-xs font-semibold text-slate-500">No evidence data available for this analysis.</p>
      </div>
    )
  }

  // Use either the full evaluation or just the evidence list
  const displayEvidence = evaluation?.evidence || evidence || []
  const displayCategories = evaluation?.categories || []
  const confidence = evaluation?.evidence_confidence || evidenceConfidence || 'low'
  const trustScore = evaluation?.overall_trust_score
  const riskScore = evaluation?.overall_risk_score

  return (
    <div className="space-y-6">
      {/* Summary Header */}
      <div className="card border border-slate-900 bg-slate-950 p-6 rounded-2xl space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
            <Shield className="w-4.5 h-4.5 text-blue-450" />
            Evidence-Driven Trust Evaluation
          </h3>
          <span className={`text-[10px] font-black uppercase tracking-widest px-3 py-1 rounded-lg border ${
            confidence === 'high' ? 'text-emerald-400 border-emerald-500/20 bg-emerald-500/5'
            : confidence === 'medium' ? 'text-amber-400 border-amber-500/20 bg-amber-500/5'
            : 'text-slate-400 border-slate-500/20 bg-slate-500/5'
          }`}>
            {confidence} confidence
          </span>
        </div>

        <p className="text-[9px] font-bold text-slate-500 uppercase tracking-wider">
          Every score is backed by verifiable evidence. Never fabricated.
        </p>

        {trustScore !== undefined && (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-2">
            <div className="border border-slate-800 rounded-xl p-3.5 text-center">
              <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">Trust Score</span>
              <span className="text-lg font-black text-white">{trustScore}</span>
            </div>
            <div className="border border-slate-800 rounded-xl p-3.5 text-center">
              <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">Risk Score</span>
              <span className="text-lg font-black text-white">{riskScore}</span>
            </div>
            <div className="border border-slate-800 rounded-xl p-3.5 text-center">
              <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">Privacy Grade</span>
              <span className="text-lg font-black text-white">{evaluation?.privacy_grade || 'N/A'}</span>
            </div>
            <div className="border border-slate-800 rounded-xl p-3.5 text-center">
              <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">Security Grade</span>
              <span className="text-lg font-black text-white">{evaluation?.security_grade || 'N/A'}</span>
            </div>
          </div>
        )}

        {evaluation?.executive_summary && (
          <div className="border border-slate-800 bg-slate-900/40 rounded-xl p-4">
            <span className="text-[9px] font-black uppercase tracking-widest text-blue-450 flex items-center gap-1.5 mb-1.5">
              <Activity className="w-3 h-3" />
              Executive Summary
            </span>
            <p className="text-xs font-semibold text-slate-300 leading-relaxed">{evaluation.executive_summary}</p>
          </div>
        )}
      </div>

      {/* Multi-Layer Category Cards */}
      {displayCategories.length > 0 && (
        <div>
          <div className="flex items-center justify-between mb-4">
            <h4 className="text-xs font-black uppercase tracking-wider text-slate-400">
              Multi-Layer Trust Categories
            </h4>
            <span className="text-[9px] font-bold text-slate-500">
              {displayCategories.length} categories · {displayEvidence.length} evidence items total
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {displayCategories.map((cat, i) => (
              <TrustCategoryCard key={i} category={cat} />
            ))}
          </div>
        </div>
      )}

      {/* All Evidence Flat List */}
      {displayEvidence.length > 0 && (
        <div className="card border border-slate-900 bg-slate-950 p-6 rounded-2xl space-y-4">
          <h4 className="text-xs font-black uppercase tracking-wider text-slate-400 flex items-center gap-2">
            <ExternalLink className="w-4 h-4 text-blue-450" />
            All Evidence Items ({displayEvidence.length})
          </h4>
          <div className="space-y-2">
            {displayEvidence.map((item, i) => (
              <EvidenceCard key={i} item={item} index={i} />
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
