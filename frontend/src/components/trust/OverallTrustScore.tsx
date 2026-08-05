import { motion } from 'framer-motion'
import { ShieldCheck, ShieldAlert, Sparkles, Download, FileText, AlertTriangle, Tag } from 'lucide-react'
import { RiskGauge } from '@/components/ui/risk-gauge'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'

interface BrandImpersonation {
  impersonation_detected: boolean
  target_brand: string
  similarity_percent: number
  reason: string
}

interface OverallTrustScoreProps {
  score: number
  riskScore: number
  confidence: number
  verdict: string
  summary: string
  url: string
  category: string
  brandImpersonation?: BrandImpersonation | null
  onDownload: (format: 'pdf' | 'csv' | 'json') => void
}

export default function OverallTrustScore({
  score,
  riskScore,
  confidence,
  verdict,
  summary,
  url,
  category,
  brandImpersonation,
  onDownload,
}: OverallTrustScoreProps) {
  const safe = score >= 80
  const moderate = score >= 60
  const gaugeLevel = score >= 80 ? 'low' : score >= 60 ? 'medium' : score >= 40 ? 'high' : 'critical'
  const verdictTone = safe ? 'success' : score >= 40 ? 'warning' : 'danger'
  const Icon = safe ? ShieldCheck : ShieldAlert
  const hasImpersonation = brandImpersonation?.impersonation_detected

  return (
    <div className="space-y-6">
      {/* Brand Impersonation Alert Banner */}
      {hasImpersonation && (
        <motion.div
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          className="border border-danger-500/25 bg-danger-500/5 p-4.5 rounded-2xl flex gap-3.5 items-start text-left"
        >
          <AlertTriangle className="w-5.5 h-5.5 text-danger-500 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <span className="text-xs font-black text-white uppercase tracking-wider block">
              POSSIBLE BRAND IMPERSONATION DETECTED ({brandImpersonation.similarity_percent}% Similarity)
            </span>
            <p className="text-xs text-text-secondary leading-relaxed font-medium">
              {brandImpersonation.reason} The target brand is <strong className="text-text-primary">{brandImpersonation.target_brand}</strong>.
            </p>
          </div>
        </motion.div>
      )}

      <motion.div
        initial={{ opacity: 0, y: 14 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, ease: 'easeOut' }}
        className="glass-card p-6 sm:p-8 grid grid-cols-1 md:grid-cols-[1.2fr_1fr_1.3fr] gap-8 items-stretch relative overflow-hidden"
      >
        {/* Background glow flares */}
        <div className="absolute -top-12 -left-12 w-48 h-48 rounded-full bg-primary-500/5 blur-3xl pointer-events-none" />
        <div className="absolute -bottom-12 -right-12 w-48 h-48 rounded-full bg-ai-500/5 blur-3xl pointer-events-none" />

        {/* Column 1: Core Verdict */}
        <div className="flex flex-col justify-between space-y-6 md:border-r md:border-border/50 md:pr-8 text-left">
          <div className="space-y-3">
            <p className="text-[10px] font-bold uppercase tracking-[0.18em] text-text-muted">Scan Target Verdict</p>

            <div className="truncate font-mono text-xs font-medium text-text-secondary max-w-full" title={url}>
              {url}
            </div>

            <div className="flex flex-wrap gap-2 items-center">
              <Badge variant={verdictTone} dot className="px-3 py-1.5 text-xs normal-case tracking-wide">
                <Icon className="w-4 h-4 mr-1" />
                {verdict}
              </Badge>
              <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full border border-border/60 bg-surface-elevated text-[11px] font-semibold text-text-secondary uppercase tracking-wider">
                <Tag className="w-3.5 h-3.5 text-primary-400" />
                {category}
              </span>
            </div>
          </div>

          {/* Export */}
          <div className="space-y-2.5">
            <span className="text-[9px] font-bold uppercase tracking-widest text-text-muted block">Export Scan Diagnostics</span>
            <div className="flex flex-wrap gap-2">
              <button
                onClick={() => onDownload('pdf')}
                className="flex items-center gap-1.5 rounded-lg border border-border/60 bg-surface-elevated/60 hover:bg-surface-elevated hover:border-primary-500/40 text-text-secondary hover:text-text-primary px-3 py-2 text-[10px] font-bold uppercase tracking-wider cursor-pointer transition"
              >
                <FileText className="h-3 w-3" /> PDF
              </button>
              <button
                onClick={() => onDownload('csv')}
                className="flex items-center gap-1.5 rounded-lg border border-border/60 bg-surface-elevated/60 hover:bg-surface-elevated hover:border-primary-500/40 text-text-secondary hover:text-text-primary px-3 py-2 text-[10px] font-bold uppercase tracking-wider cursor-pointer transition"
              >
                <Download className="h-3 w-3" /> CSV
              </button>
              <button
                onClick={() => onDownload('json')}
                className="flex items-center gap-1.5 rounded-lg border border-border/60 bg-surface-elevated/60 hover:bg-surface-elevated hover:border-primary-500/40 text-text-secondary hover:text-text-primary px-3 py-2 text-[10px] font-bold uppercase tracking-wider cursor-pointer transition"
              >
                <Download className="h-3 w-3" /> JSON
              </button>
            </div>
          </div>
        </div>

        {/* Column 2: RiskGauge */}
        <div className="flex flex-col items-center justify-center py-4 md:border-r md:border-border/50 md:px-6">
          <span className="text-[10px] font-bold uppercase tracking-[0.18em] text-text-muted mb-3">Overall Trust Score</span>
          <RiskGauge
            score={score}
            size={190}
            strokeWidth={12}
            level={gaugeLevel}
            label="Trust Score"
            sublabel={safe ? 'Verified' : moderate ? 'Moderate' : 'High Risk'}
          />
        </div>

        {/* Column 3: AI Advisor */}
        <div className="flex flex-col justify-between space-y-4 md:pl-8 text-left">
          <div>
            <span className="text-[10px] font-bold uppercase tracking-[0.18em] text-text-muted flex items-center gap-1.5">
              <Sparkles className="w-3.5 h-3.5 text-ai-400" />
              AI Executive Advisor
            </span>
            <div className="mt-3.5 text-text-secondary text-xs font-medium leading-relaxed border border-border/50 bg-surface-elevated/40 p-4 rounded-2xl relative">
              <div className="absolute top-2 right-2 w-1.5 h-1.5 rounded-full bg-ai-500 animate-pulse-glow" />
              {summary}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3.5 border-t border-border/40 pt-4">
            <div>
              <span className="text-[9px] font-bold uppercase tracking-widest text-text-muted block">Risk Score</span>
              <span className={cn('text-sm font-extrabold tabular-nums', riskScore >= 70 ? 'text-danger-400' : riskScore >= 40 ? 'text-warning-400' : 'text-success-400')}>
                {riskScore} / 100
              </span>
            </div>
            <div>
              <span className="text-[9px] font-bold uppercase tracking-widest text-text-muted block">ML Confidence</span>
              <span className="text-sm font-extrabold text-text-primary tabular-nums">
                {confidence < 1 ? (confidence * 100).toFixed(1) : confidence.toFixed(1)}%
              </span>
            </div>
          </div>
        </div>
      </motion.div>
    </div>
  )
}
