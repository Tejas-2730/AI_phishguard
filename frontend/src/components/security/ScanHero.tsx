import { useState, useEffect } from 'react'
import { Globe2, Search, ShieldCheck, Sparkles, ArrowRight } from 'lucide-react'
import { motion, AnimatePresence } from 'framer-motion'

type Props = {
  url: string
  loading: boolean
  error?: string | null
  onUrlChange: (value: string) => void
  onAnalyze: () => void
}

const PLACEHOLDERS = [
  'security-paypal-login.com',
  'youtube.com',
  'chase-verify-banking.net',
  'google.com',
  'netflix-account-update.co'
]

export default function ScanHero({ url, loading, error, onUrlChange, onAnalyze }: Props) {
  const [placeholderIndex, setPlaceholderIndex] = useState(0)

  useEffect(() => {
    const interval = setInterval(() => {
      setPlaceholderIndex(prev => (prev + 1) % PLACEHOLDERS.length)
    }, 3000)
    return () => clearInterval(interval)
  }, [])

  return (
    <motion.section
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5 }}
      className="relative overflow-hidden rounded-[32px] border border-slate-900 bg-slate-950/70 p-8 sm:p-12 text-white shadow-2xl backdrop-blur-xl transition-all duration-300 hover:border-slate-800 hover:shadow-glow-blue"
    >
      {/* Background neon radial glows */}
      <div className="absolute inset-0 pointer-events-none bg-[radial-gradient(circle_at_10%_10%,rgba(59,130,246,0.18),transparent_40%),radial-gradient(circle_at_90%_90%,rgba(139,92,246,0.12),transparent_40%)]" />

      <div className="relative max-w-4xl mx-auto space-y-6">
        <div className="inline-flex items-center gap-2 rounded-full border border-blue-500/30 bg-blue-500/10 px-4 py-1.5 text-xs font-bold text-blue-300 backdrop-blur-md">
          <Sparkles className="h-3.5 w-3.5 text-blue-400 animate-pulse" />
          AI Security Command Center
        </div>

        <div className="space-y-4">
          <h1 className="text-4xl sm:text-[48px] font-black tracking-tight leading-none text-white">
            Analyze website integrity. <br />
            <span className="bg-gradient-to-r from-blue-400 via-indigo-400 to-purple-400 bg-clip-text text-transparent">
              Detect threats in real-time.
            </span>
          </h1>
          <p className="max-w-2xl text-slate-400 text-sm sm:text-base leading-relaxed font-medium">
            PhishGuard queries global DNS servers, inspects active SSL configurations, audits domain registrations, and leverages stacked ML models to instantly flag phishing risks.
          </p>
        </div>

        {/* URL Input Form Container */}
        <div className="relative mt-8 rounded-2xl border border-slate-800 bg-slate-950/40 p-2 focus-within:border-blue-500/80 focus-within:ring-4 focus-within:ring-blue-500/10 focus-within:shadow-glow-blue transition-all duration-300">
          <div className="flex flex-col gap-2.5 sm:flex-row">
            <div className="relative flex-1">
              <Globe2 className="absolute left-4 top-1/2 h-5 w-5 -translate-y-1/2 text-slate-500" />
              
              <input
                value={url}
                onChange={e => onUrlChange(e.target.value)}
                onKeyDown={e => e.key === 'Enter' && onAnalyze()}
                className="h-12 w-full rounded-xl border-none bg-transparent py-3 pl-12 pr-4 text-sm font-semibold text-white outline-none focus:outline-none placeholder-transparent"
                aria-label="Website URL"
                id="url-input"
              />

              {/* Animated Placeholder Text */}
              {url === '' && (
                <div className="absolute left-12 top-1/2 -translate-y-1/2 pointer-events-none text-slate-500 text-sm font-semibold flex items-center gap-1">
                  <span>e.g. </span>
                  <AnimatePresence mode="wait">
                    <motion.span
                      key={placeholderIndex}
                      initial={{ opacity: 0, y: 10 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -10 }}
                      transition={{ duration: 0.3 }}
                      className="text-blue-400/80 font-mono"
                    >
                      {PLACEHOLDERS[placeholderIndex]}
                    </motion.span>
                  </AnimatePresence>
                </div>
              )}
            </div>

            <button
              onClick={onAnalyze}
              disabled={loading}
              className="btn-primary h-12 px-8 rounded-xl font-black text-xs tracking-wider uppercase shadow-md active:scale-95 disabled:scale-100 flex items-center justify-center gap-2 cursor-pointer sm:min-w-44"
            >
              {loading ? (
                <>
                  <span className="h-4 w-4 animate-spin rounded-full border-2 border-white border-t-transparent" />
                  Analyzing Site...
                </>
              ) : (
                <>
                  Analyze URL
                  <ArrowRight className="h-4 w-4" />
                </>
              )}
            </button>
          </div>
        </div>

        {error && (
          <motion.p
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            className="rounded-xl border border-red-500/20 bg-red-500/10 px-5 py-3.5 text-xs sm:text-sm font-bold text-red-300 leading-normal"
          >
            {error}
          </motion.p>
        )}

        <div className="flex items-center gap-2 text-xs text-slate-500">
          <ShieldCheck className="h-4 w-4 text-emerald-450" />
          Scan results are passive and do not affect target servers or compromise privacy.
        </div>
      </div>
    </motion.section>
  )
}
