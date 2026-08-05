import { Info, AlertCircle } from 'lucide-react'

interface RiskScoreExplanationProps {
  score: number
  reasons: string[]
}

interface RiskFactorItem {
  label: string
  pts: number
}

/**
 * Parse one raw reason string into a scored factor.
 * Only reasons with an explicit "+N" / "-N" / "N" point prefix are kept —
 * anything else (plain notes, "Clean ..." sentences) is not a scored factor
 * and is dropped rather than shown with a fabricated 0-pt row.
 */
function parseFactor(raw: string): RiskFactorItem | null {
  const match = raw.trim().match(/^([+-]?\d+(?:\.\d+)?)\s+(.+)$/)
  if (!match) return null
  const pts = parseFloat(match[1])
  const label = match[2].trim()
  if (!label || !Number.isFinite(pts)) return null
  return { label, pts }
}

export default function RiskScoreExplanation({ score, reasons }: RiskScoreExplanationProps) {

  // Only render factors that came from the real analysis — never invent
  // static fallback rows. Reasons may be strings ("+25 Hidden WHOIS") or
  // structured objects {reason, score, description}; only strings parse.
  const items: RiskFactorItem[] = (reasons && reasons.length)
    ? reasons
        .filter((r): r is string => typeof r === 'string')
        .map(parseFactor)
        .filter((f): f is RiskFactorItem => f !== null)
    : []

  const totalPoints = items.reduce((sum, item) => sum + item.pts, 0)

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 space-y-6 text-left">
      
      <div className="flex items-center justify-between border-b border-slate-900 pb-4">
        <div>
          <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
            <Info className="w-4.5 h-4.5 text-blue-450" />
            Threat Risk score breakdown
          </h3>
          <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Exact point additions composing the overall threat score</p>
        </div>
        {items.length > 0 && (
          <div className="text-right flex items-baseline gap-1">
            <span className="text-base font-black text-white">{totalPoints || score}</span>
            <span className="text-[9px] font-black text-slate-500 uppercase tracking-widest">Points Total</span>
          </div>
        )}
      </div>

      {items.length > 0 ? (
        <div className="space-y-3.5">
          {items.map((item, idx) => (
            <div
              key={`${item.label}-${idx}`}
              className={`flex items-center justify-between border rounded-xl p-4 ${
                item.pts > 0
                  ? 'border-red-500/10 bg-red-500/5 text-red-300'
                  : item.pts < 0
                    ? 'border-emerald-500/10 bg-emerald-500/5 text-emerald-300'
                    : 'border-slate-900 bg-slate-950/40 text-slate-450'
              }`}
            >
              <span className="text-xs font-semibold">{item.label}</span>
              <span className="text-xs font-black font-mono">
                {item.pts > 0 ? `+${item.pts}` : item.pts} pts
              </span>
            </div>
          ))}
        </div>
      ) : (
        <div className="border border-slate-900 bg-slate-950/40 rounded-xl p-6 flex items-center gap-3 text-slate-450">
          <AlertCircle className="w-4.5 h-4.5 text-slate-500 shrink-0" />
          <p className="text-xs font-semibold">
            No scored risk factors were flagged by the risk engine for this analysis. See the Overall Risk Score card above for the full breakdown.
          </p>
        </div>
      )}

    </div>
  )
}
