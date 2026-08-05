import { useCallback, useEffect, useState } from 'react'
import { ShieldCheck, ShieldAlert, TriangleAlert, FileText, Download, ExternalLink, RefreshCw, BarChart3 } from 'lucide-react'
import { motion, animate } from 'framer-motion'
import { socService } from '@/services/socService'
import type { SOCRiskBreakdown } from '@/types/soc'
import { cn } from '@/lib/utils'

type Props = {
  score: number
  confidence: number
  verdict: string | null
  url: string
  onDownload: (format: 'pdf' | 'csv' | 'json') => void
  /** When provided, fetches the real risk breakdown from the risk engine API. */
  analysisId?: string
}

const LEVEL_STYLES: Record<string, string> = {
  CRITICAL: 'bg-red-500/10 text-red-400 border-red-500/30',
  HIGH: 'bg-orange-500/10 text-orange-400 border-orange-500/30',
  MEDIUM: 'bg-amber-500/10 text-amber-400 border-amber-500/30',
  LOW: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
}

export default function OverallRiskScore({ score, confidence, verdict, url, onDownload, analysisId }: Props) {
  const [animatedScore, setAnimatedScore] = useState(0)
  const [breakdown, setBreakdown] = useState<SOCRiskBreakdown | null>(null)
  const [breakdownLoading, setBreakdownLoading] = useState(false)
  const [breakdownError, setBreakdownError] = useState<string | null>(null)

  useEffect(() => {
    const controls = animate(0, score, {
      duration: 1.2,
      ease: 'easeOut',
      onUpdate: (value) => setAnimatedScore(Math.round(value))
    })
    return () => controls.stop()
  }, [score])

  const loadBreakdown = useCallback(async (analysisIdOverride?: string) => {
    const aid = analysisIdOverride ?? analysisId
    if (!aid) return
    setBreakdownLoading(true)
    setBreakdownError(null)
    try {
      const data = await socService.getRiskBreakdown(aid)
      setBreakdown(data)
    } catch (err: any) {
      setBreakdownError(err?.response?.data?.detail || err?.message || 'Failed to load risk breakdown')
    } finally {
      setBreakdownLoading(false)
    }
  }, [analysisId])

  useEffect(() => {
    if (analysisId) loadBreakdown()
  }, [analysisId, loadBreakdown])

  const finalVerdict = verdict?.toLowerCase() || 'unknown'
  const isSafe = finalVerdict === 'legitimate'
  const isWarning = finalVerdict === 'suspicious'
  const isDanger = finalVerdict === 'phishing'
  // The backend stores confidence as a 0–1 fraction; display it as a percent.
  const confidencePct = confidence < 1 ? Math.round(confidence * 100) : Math.round(confidence)

  let strokeColor = 'stroke-emerald-500'
  let strokeGlow = 'rgba(16, 185, 129, 0.25)'
  let bandText = 'Low Risk'
  let verdictLabel = 'Safe Website'
  let badgeColor = 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
  let bgGradient = 'from-emerald-500/10 to-teal-500/5'

  if (isDanger || score > 70) {
    strokeColor = 'stroke-red-500'
    strokeGlow = 'rgba(239, 68, 68, 0.25)'
    bandText = 'Critical'
    verdictLabel = 'Dangerous Website'
    badgeColor = 'bg-red-500/10 text-red-400 border-red-500/20'
    bgGradient = 'from-red-500/10 to-rose-500/5'
  } else if (isWarning || score > 20) {
    strokeColor = 'stroke-amber-500'
    strokeGlow = 'rgba(245, 158, 11, 0.25)'
    bandText = 'Moderate'
    verdictLabel = 'Suspicious Website'
    badgeColor = 'bg-amber-500/10 text-amber-400 border-amber-500/20'
    bgGradient = 'from-amber-500/10 to-orange-500/5'
  }

  // Circular gauge calculations
  const size = 160
  const strokeWidth = 14
  const radius = (size - strokeWidth) / 2
  const circumference = radius * 2 * Math.PI
  const offset = circumference - (animatedScore / 100) * circumference

  const level = breakdown?.level ?? 'LOW'
  const contributions: { label: string; value: number | null | undefined; color: string }[] = [
    { label: 'ML Model', value: breakdown?.ml_contribution, color: '#3B82F6' },
    { label: 'Threat Intel', value: breakdown?.ti_contribution, color: '#EF4444' },
    { label: 'Heuristics', value: breakdown?.heuristic_contribution, color: '#F59E0B' },
  ]

  return (
    <motion.div
      initial={{ opacity: 0, y: 15 }}
      animate={{ opacity: 1, y: 0 }}
      className="lg:col-span-3 grid grid-cols-1 md:grid-cols-3 gap-6 rounded-3xl border border-slate-800 bg-slate-950 p-6 sm:p-8 relative overflow-hidden"
    >
      <div className={`absolute inset-0 bg-gradient-to-br ${bgGradient} pointer-events-none opacity-40`} />

      {/* Column 1: Main Verdict Banner */}
      <div className="flex flex-col justify-between space-y-6 md:border-r md:border-slate-900 md:pr-6">
        <div className="space-y-4">
          <span className="text-[10px] font-black uppercase tracking-widest text-slate-500">Verdict Verdict</span>

          <div className="flex items-center gap-4">
            <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-2xl bg-white/5 border border-white/10 backdrop-blur-md">
              {isSafe ? (
                <ShieldCheck className="h-7 w-7 text-emerald-450" />
              ) : isWarning ? (
                <TriangleAlert className="h-7 w-7 text-amber-450 animate-pulse" />
              ) : (
                <ShieldAlert className="h-7 w-7 text-red-450 animate-pulse" />
              )}
            </div>
            <div>
              <span className={`badge ${badgeColor}`}>{bandText} threat</span>
              <h2 className="text-xl font-black text-white mt-1.5 uppercase leading-none">{verdictLabel}</h2>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="text-[11px] font-bold text-slate-550 uppercase tracking-wide">Target URL Address</div>
            <div className="text-sm font-semibold text-slate-300 break-all flex items-center gap-2">
              <span className="truncate max-w-[200px]" title={url}>{url}</span>
              <a href={url} target="_blank" rel="noopener noreferrer" className="text-slate-550 hover:text-blue-400 transition-colors">
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
          </div>
        </div>

        {/* Action button downloads */}
        <div className="flex flex-wrap gap-2 pt-2">
          <button
            onClick={() => onDownload('pdf')}
            className="flex items-center gap-2 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white rounded-xl py-2.5 px-4 text-xs font-black tracking-wide cursor-pointer transition shadow-lg shadow-indigo-650/15"
          >
            <FileText className="h-3.5 w-3.5" />
            PDF Report
          </button>
          <button
            onClick={() => onDownload('csv')}
            className="flex items-center gap-2 border border-slate-800 bg-slate-900/60 hover:bg-slate-800 hover:border-slate-700 text-slate-300 rounded-xl py-2.5 px-4 text-xs font-black tracking-wide cursor-pointer transition"
          >
            <Download className="h-3.5 w-3.5" />
            CSV
          </button>
          <button
            onClick={() => onDownload('json')}
            className="flex items-center gap-2 border border-slate-800 bg-slate-900/60 hover:bg-slate-800 hover:border-slate-700 text-slate-300 rounded-xl py-2.5 px-4 text-xs font-black tracking-wide cursor-pointer transition"
          >
            <Download className="h-3.5 w-3.5" />
            JSON
          </button>
        </div>
      </div>

      {/* Column 2: Animated Circular Risk Gauge */}
      <div className="flex flex-col items-center justify-center py-4 md:border-r md:border-slate-900 md:px-6">
        <span className="text-[10px] font-black uppercase tracking-widest text-slate-500 mb-4">Overall Risk Score</span>

        <div className="relative flex items-center justify-center" style={{ width: size, height: size }}>
          <svg className="h-full w-full -rotate-90 transform" viewBox={`0 0 ${size} ${size}`}>
            <circle
              className="text-slate-800/60 stroke-current"
              strokeWidth={strokeWidth}
              fill="transparent"
              r={radius}
              cx={size / 2}
              cy={size / 2}
            />
            <motion.circle
              className={`${strokeColor} stroke-current`}
              strokeWidth={strokeWidth}
              strokeDasharray={circumference}
              strokeDashoffset={offset}
              strokeLinecap="round"
              fill="transparent"
              r={radius}
              cx={size / 2}
              cy={size / 2}
              style={{ filter: `drop-shadow(0 0 8px ${strokeGlow})` }}
              transition={{ duration: 1.2, ease: 'easeOut' }}
            />
          </svg>
          <div className="absolute flex flex-col items-center justify-center">
            <span className="text-4xl font-black tracking-tight text-white leading-none">{animatedScore}</span>
            <span className="text-[10px] font-bold uppercase tracking-widest text-slate-500 mt-1">out of 100</span>
          </div>
        </div>

        {analysisId && (
          <div className="mt-4 flex items-center gap-2">
            <span className="text-[9px] font-black uppercase tracking-widest text-slate-500">Risk Level</span>
            <span className={`inline-flex items-center rounded-lg border px-2.5 py-1 text-[10px] font-black uppercase tracking-wider ${LEVEL_STYLES[level] ?? LEVEL_STYLES.LOW}`}>
              {breakdownLoading ? '…' : level}
            </span>
          </div>
        )}
      </div>

      {/* Column 3: AI Recommendation & Confidence details */}
      <div className="flex flex-col justify-between space-y-4 md:pl-6 text-left">
        <div>
          <span className="text-[10px] font-black uppercase tracking-widest text-slate-500">AI Confidence & Advice</span>

          <div className="mt-3 bg-slate-900/60 rounded-xl p-4 border border-slate-800/40">
            <div className="flex justify-between items-center text-xs font-bold text-slate-400 mb-1.5">
              <span>Confidence Level</span>
              <span className="text-white font-extrabold">{confidencePct}%</span>
            </div>
            {/* Horizontal slider bar */}
            <div className="h-2 w-full bg-slate-800 rounded-full overflow-hidden">
              <motion.div
                initial={{ width: 0 }}
                animate={{ width: `${confidencePct}%` }}
                className="h-full bg-gradient-to-r from-blue-500 to-indigo-600 rounded-full"
                transition={{ duration: 1 }}
              />
            </div>
          </div>
        </div>

        <div className="space-y-1">
          <div className="text-[11px] font-bold text-slate-550 uppercase tracking-wide">Official Recommendation</div>
          <p className="text-xs font-semibold leading-relaxed text-slate-350">
            {isSafe ? (
              'This URL appears legitimate. You can continue browsing normally. Remember to double-check spelling and SSL icons.'
            ) : isWarning ? (
              'Connection looks suspicious. Proceed with extreme caution. Avoid entering secure login credentials.'
            ) : (
              'Phishing attempt highly likely. Do NOT input credentials or financial details. Exit the page immediately.'
            )}
          </p>
        </div>
      </div>

      {/* Risk Breakdown strip (real data from /analysis/{id}/risk-breakdown) */}
      {analysisId && (
        <div className="md:col-span-3 border-t border-slate-900 pt-5">
          <div className="flex items-center justify-between mb-3">
            <span className="text-[10px] font-black uppercase tracking-widest text-slate-500 flex items-center gap-1.5">
              <BarChart3 className="h-3.5 w-3.5 text-blue-450" />
              Risk Score Breakdown
            </span>
            {analysisId && (
              <button
                onClick={() => loadBreakdown()}
                disabled={breakdownLoading}
                className="flex items-center gap-1 text-[10px] font-black uppercase tracking-wider text-slate-500 hover:text-blue-400 cursor-pointer transition disabled:opacity-50"
              >
                <RefreshCw className={cn('h-3 w-3', breakdownLoading && 'animate-spin')} />
                Refresh
              </button>
            )}
          </div>

          {breakdownLoading && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {[0, 1, 2].map(i => (
                <div key={i} className="h-12 rounded-xl bg-slate-900/60 border border-slate-800/40 animate-pulse" />
              ))}
            </div>
          )}

          {breakdownError && (
            <div className="border border-red-500/20 bg-red-500/5 rounded-xl p-4 flex items-center gap-3 text-xs text-red-300">
              <TriangleAlert className="h-4 w-4 text-red-400 shrink-0" />
              <span>{breakdownError}</span>
              <button onClick={() => loadBreakdown()} className="ml-auto text-red-300 hover:text-white font-bold cursor-pointer">
                Retry
              </button>
            </div>
          )}

          {!breakdownLoading && !breakdownError && breakdown && (
            <>
              {/* Contribution bars */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-4">
                {contributions.map(({ label, value, color }) => (
                  <div key={label} className="rounded-xl border border-slate-800/60 bg-slate-900/40 p-3">
                    <div className="flex items-center justify-between mb-1.5">
                      <span className="text-[10px] font-bold uppercase tracking-wider text-slate-500">{label}</span>
                      <span className="text-xs font-black text-white">{value ?? 0} pts</span>
                    </div>
                    <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                      <div className="h-full rounded-full" style={{ width: `${Math.min(100, (value ?? 0) / 50 * 100)}%`, background: color }} />
                    </div>
                  </div>
                ))}
              </div>

              {/* Factors */}
              {breakdown.factors?.length ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                  {breakdown.factors.map((f, i) => (
                    <div
                      key={`${f.name}-${i}`}
                      className={cn(
                        'flex items-center justify-between rounded-xl border px-3.5 py-2.5 text-xs',
                        f.impact > 0
                          ? 'border-red-500/15 bg-red-500/5'
                          : f.impact < 0
                            ? 'border-emerald-500/15 bg-emerald-500/5'
                            : 'border-slate-800/60 bg-slate-900/40'
                      )}
                    >
                      <span className="font-semibold text-slate-300 truncate mr-3">{f.name}</span>
                      <span className={cn('font-black font-mono shrink-0', f.impact > 0 ? 'text-red-400' : f.impact < 0 ? 'text-emerald-400' : 'text-slate-500')}>
                        {f.impact > 0 ? `+${f.impact}` : f.impact} pts
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="rounded-xl border border-slate-800/60 bg-slate-900/30 p-4 text-center text-xs text-slate-500">
                  No risk factors were flagged in this analysis.
                </div>
              )}
            </>
          )}
        </div>
      )}
    </motion.div>
  )
}
