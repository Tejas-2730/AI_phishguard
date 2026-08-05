import { Activity, ShieldAlert, Cpu, Network, ShieldCheck, CheckCircle2, Loader2 } from 'lucide-react'
import { motion } from 'framer-motion'

type Props = {
  loadingStageIdx: number
  onCancel: () => void
}

const STIMELINE = [
  { label: 'Initializing AI Engine...', key: 'init', desc: 'Pre-heating classifiers and loading weights' },
  { label: 'DNS Records Audit', key: 'dns', desc: 'Fetching A, AAAA, MX, and NS resource entries' },
  { label: 'WHOIS Registration Scan', key: 'whois', desc: 'Analyzing domain lifecycle and creation metrics' },
  { label: 'SSL/TLS Certificate Check', key: 'ssl', desc: 'Validating certificate authority chain and cipher age' },
  { label: 'ML Consensus Evaluation', key: 'ml', desc: 'Stacked Random Forest, XGBoost & DNN classification' },
  { label: 'Threat Intel Lookup', key: 'intel', desc: 'Scanning VirusTotal, GSB, and IP databases' },
  { label: 'SHAP Explainability Calculation', key: 'shap', desc: 'Extracting feature influence attributions' },
]

export default function ScanningTimeline({ loadingStageIdx, onCancel }: Props) {
  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.95 }}
      animate={{ opacity: 1, scale: 1 }}
      exit={{ opacity: 0, scale: 0.95 }}
      className="card max-w-xl mx-auto p-8 border border-slate-800 bg-slate-950/80 backdrop-blur-xl shadow-2xl relative"
    >
      <div className="absolute inset-0 bg-gradient-to-b from-blue-500/5 to-transparent pointer-events-none rounded-3xl" />
      
      <div className="relative text-center mb-8 space-y-2">
        <Loader2 className="mx-auto h-9 w-9 text-blue-500 animate-spin" />
        <h3 className="text-xl font-black text-white tracking-tight">Active Security Assessment</h3>
        <p className="text-xs text-slate-400 font-semibold leading-relaxed">
          PhishGuard is conducting automated security diagnostics on the requested target.
        </p>
      </div>

      {/* Timeline entries list */}
      <div className="relative pl-6 space-y-6 before:absolute before:left-2 before:top-2 before:bottom-2 before:w-[2px] before:bg-slate-800/80 before:rounded-full">
        {STIMELINE.map((step, idx) => {
          const isCompleted = idx < loadingStageIdx
          const isCurrent = idx === loadingStageIdx
          const isWaiting = idx > loadingStageIdx

          return (
            <motion.div
              key={step.key}
              initial={{ opacity: 0, x: -10 }}
              animate={{ opacity: 1, x: 0 }}
              transition={{ delay: idx * 0.05 }}
              className="relative flex items-start gap-4 text-left group"
            >
              {/* Dot Icon indicator */}
              <div className="absolute -left-[23px] mt-1 flex items-center justify-center">
                {isCompleted ? (
                  <div className="h-3.5 w-3.5 rounded-full bg-emerald-500 border-2 border-slate-950 flex items-center justify-center shadow-[0_0_8px_rgba(16,185,129,0.3)]">
                    <span className="text-[7px] text-white font-black">✓</span>
                  </div>
                ) : isCurrent ? (
                  <div className="h-3.5 w-3.5 rounded-full bg-blue-500 border-2 border-slate-950 flex items-center justify-center">
                    <span className="h-1.5 w-1.5 rounded-full bg-white animate-ping" />
                  </div>
                ) : (
                  <div className="h-3.5 w-3.5 rounded-full bg-slate-800 border-2 border-slate-950" />
                )}
              </div>

              {/* Step info details */}
              <div className="flex-1 min-w-0">
                <span
                  className={`text-xs font-black tracking-tight ${
                    isCurrent
                      ? 'text-blue-400'
                      : isCompleted
                      ? 'text-slate-400 font-bold'
                      : 'text-slate-600'
                  }`}
                >
                  {step.label}
                </span>
                {isCurrent && (
                  <motion.p
                    initial={{ height: 0, opacity: 0 }}
                    animate={{ height: 'auto', opacity: 1 }}
                    className="text-[11px] text-slate-500 font-semibold mt-0.5"
                  >
                    {step.desc}
                  </motion.p>
                )}
              </div>

              {/* Status text badge */}
              <div className="shrink-0 text-[10px] font-black uppercase tracking-wider">
                {isCompleted ? (
                  <span className="text-emerald-450">Done</span>
                ) : isCurrent ? (
                  <span className="text-blue-400 animate-pulse">Running</span>
                ) : (
                  <span className="text-slate-700">Pending</span>
                )}
              </div>
            </motion.div>
          )
        })}
      </div>

      {/* Action panel button */}
      <div className="mt-8 pt-6 border-t border-slate-900 flex justify-center">
        <button
          onClick={onCancel}
          className="btn-secondary h-11 px-6 rounded-xl text-xs font-black tracking-wide border-slate-800 hover:border-slate-700 cursor-pointer"
        >
          Cancel Assessment
        </button>
      </div>
    </motion.div>
  )
}
