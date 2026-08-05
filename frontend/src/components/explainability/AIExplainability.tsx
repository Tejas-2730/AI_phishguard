import { BrainCircuit, HelpCircle, Check, AlertOctagon, ArrowUpRight, ArrowDownRight } from 'lucide-react'
import type { SHAPFeature, SHAPFeatureNew } from '@/types'
import { motion } from 'framer-motion'

type Feature = SHAPFeature | SHAPFeatureNew

type Props = {
  features: Feature[]
  loading?: boolean
  error?: string | null
}

const isNewFormat = (item: Feature): item is SHAPFeatureNew => 'impact' in item

interface SHAPDetail {
  friendlyName: string
  normalValue: string
  reasonPositive: string
  reasonNegative: string
  baseContribution: number // base percentage mapping
}

const SHAP_UPGRADE_MAP: Record<string, SHAPDetail> = {
  ssl_is_valid: {
    friendlyName: 'SSL Valid',
    normalValue: 'Valid certificate found',
    reasonPositive: 'Valid security certificate details verified.',
    reasonNegative: 'Security certificate is missing or invalid.',
    baseContribution: 28
  },
  domain_age_days: {
    friendlyName: 'Domain Age',
    normalValue: '> 3 years',
    reasonPositive: 'Long active domain registration history.',
    reasonNegative: 'Recently registered address (disposable domain risk).',
    baseContribution: 18
  },
  url_entropy: {
    friendlyName: 'Entropy',
    normalValue: '< 4.0 bits',
    reasonPositive: 'Simple readable string structure.',
    reasonNegative: 'Suspicious randomness (auto-generated URL pattern).',
    baseContribution: 15
  },
  subdomain_count: {
    friendlyName: 'Subdomains',
    normalValue: '< 2 nested',
    reasonPositive: 'Standard single subdomain structure.',
    reasonNegative: 'Multiple nested subdomains detected.',
    baseContribution: 12
  },
  url_length: {
    friendlyName: 'URL Length',
    normalValue: '< 75 chars',
    reasonPositive: 'URL length is short and concise.',
    reasonNegative: 'Very long URL structure (often used to obscure phishing).',
    baseContribution: 10
  },
  has_https: {
    friendlyName: 'HTTPS Protocol',
    normalValue: 'HTTPS Enabled',
    reasonPositive: 'Secure HTTPS encryption protocol active.',
    reasonNegative: 'Missing HTTPS security layer.',
    baseContribution: 8
  },
  vt_malicious_count: {
    friendlyName: 'VirusTotal Threat',
    normalValue: '0 engines flagged',
    reasonPositive: 'Clean threat score across global scanners.',
    reasonNegative: 'Domain flagged on VirusTotal blacklist.',
    baseContribution: 6
  }
}

export default function AIExplainability({ features, loading, error }: Props) {
  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center p-16 space-y-4 border border-slate-800 bg-slate-950/50 rounded-3xl">
        <div className="h-8 w-8 animate-spin rounded-full border-4 border-blue-500 border-t-transparent" />
        <p className="text-sm text-slate-500 font-semibold animate-pulse">Running SHAP feature attribution models...</p>
      </div>
    )
  }

  if (error) {
    return (
      <div className="rounded-3xl border border-red-500/10 bg-red-500/5 p-8 text-center">
        <BrainCircuit className="mx-auto h-10 w-10 mb-3 text-red-500/60" />
        <p className="text-sm font-bold text-red-400">{error}</p>
        <p className="mt-1.5 text-xs text-slate-550">Please retry your request or check host diagnostics.</p>
      </div>
    )
  }

  const normalized = features
    .map(item => {
      if (isNewFormat(item)) {
        return {
          name: item.feature,
          value: item.value,
          impact: item.impact,
          risk: item.direction === 'risk',
        }
      } else {
        return {
          name: item.feature_name,
          value: item.feature_value,
          impact: item.shap_value,
          risk: item.shap_value > 0,
        }
      }
    })
    .sort((a, b) => Math.abs(b.impact) - Math.abs(a.impact))

  if (normalized.length === 0) {
    return (
      <div className="rounded-3xl border border-dashed border-slate-800 bg-slate-950 p-12 text-center select-none">
        <BrainCircuit className="mx-auto h-10 w-10 text-slate-650 mb-3" />
        <p className="text-sm font-bold text-slate-400">SHAP explainability vectors not loaded</p>
        <p className="text-xs text-slate-550 mt-1">Please submit a target scan above.</p>
      </div>
    )
  }

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 space-y-6">
      
      <div className="border-b border-slate-900 pb-4">
        <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
          <BrainCircuit className="h-4.5 w-4.5 text-blue-450" />
          Explainable AI (SHAP) Matrix
        </h3>
        <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Features contributions attributions in local model weights shifts</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {normalized.map((item, idx) => {
          const matched = SHAP_UPGRADE_MAP[item.name]
          const label = matched ? matched.friendlyName : item.name.replace(/_/g, ' ').toUpperCase()
          const normalVal = matched ? matched.normalValue : 'N/A'
          const contribution = matched ? matched.baseContribution : Math.round(Math.min(10, Math.abs(item.impact) * 20))
          const isGood = !item.risk
          const impactLabel = isGood ? 'Positive' : 'Negative'
          const reason = matched 
            ? (isGood ? matched.reasonPositive : matched.reasonNegative)
            : `Feature influence shift: ${item.impact.toFixed(3)}.`

          // Format value string
          let displayVal = String(item.value ?? 'N/A')
          if (item.name === 'domain_age_days' && typeof item.value === 'number') {
            displayVal = `${Math.round(item.value / 365)} years old`
          } else if (item.name === 'ssl_is_valid') {
            displayVal = item.value ? 'Valid Cert' : 'Invalid Cert'
          }

          return (
            <motion.div
              key={item.name}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.3, delay: idx * 0.04 }}
              className={`border rounded-2xl p-4.5 space-y-4 hover:bg-slate-955 transition flex flex-col justify-between ${
                isGood ? 'border-emerald-500/10' : 'border-red-500/10'
              }`}
            >
              <div className="space-y-3.5">
                <div className="flex items-center justify-between">
                  <div className="space-y-0.5">
                    <span className="text-xs font-black text-white">{label}</span>
                    <span className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block">
                      Current: <span className="text-slate-350">{displayVal}</span> &nbsp;•&nbsp; Normal: {normalVal}
                    </span>
                  </div>

                  <div className="text-right">
                    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-xl text-[9px] font-black uppercase tracking-widest ${
                      isGood ? 'bg-emerald-500/5 text-emerald-450 border border-emerald-500/10' : 'bg-red-500/5 text-red-400 border border-red-500/10'
                    }`}>
                      {isGood ? <ArrowUpRight className="w-3 h-3" /> : <ArrowDownRight className="w-3 h-3" />}
                      {contribution}% {impactLabel}
                    </span>
                  </div>
                </div>

                {/* Animated Horizontal bar (Section 12) */}
                <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden">
                  <motion.div
                    initial={{ width: 0 }}
                    animate={{ width: `${contribution * 3}%` }}
                    className={`h-full rounded-full ${isGood ? 'bg-emerald-500' : 'bg-red-500'}`}
                    transition={{ duration: 0.8 }}
                  />
                </div>

                <p className="text-[11px] leading-relaxed text-slate-450 font-semibold">{reason}</p>
              </div>

              <div className="pt-3.5 border-t border-slate-900/60 flex items-center justify-between text-[9px] font-black uppercase tracking-wider text-slate-550">
                <span>IMPACT FACTOR</span>
                <span>SHAP: {item.impact > 0 ? '+' : ''}{item.impact.toFixed(3)}</span>
              </div>
            </motion.div>
          )
        })}
      </div>

    </div>
  )
}
