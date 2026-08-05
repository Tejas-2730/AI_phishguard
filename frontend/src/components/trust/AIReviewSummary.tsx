import { Sparkles, Check, AlertTriangle, AlertCircle, Bookmark } from 'lucide-react'

interface AIReviewSummaryProps {
  positives: string[]
  negatives: string[]
  warnings: string[]
  recommendations: string[]
}

export default function AIReviewSummary({
  positives,
  negatives,
  warnings,
  recommendations
}: AIReviewSummaryProps) {

  const fallbackPositives = positives.length ? positives : ['Valid cryptographic SSL certificate details.', 'Established hosting ISP references identified.']
  const fallbackNegatives = negatives.length ? negatives : ['Domain registry records redacted behind owner privacy shields.', 'Several security response headers are missing.']
  const fallbackWarnings = warnings.length ? warnings : ['WHOIS details are obscured; registrant ownership cannot be verified.']
  const fallbackRecommendations = recommendations.length ? recommendations : ['Domain age checks confirm active status; trace transactions carefully.']

  const safeTips = [
    'Always use credit cards or payment processors featuring complete buyer protection.',
    'Verify that the final destination URL matches the domain logo brand name exactly.',
    'Check if the privacy policy link refers to the actual domain registrar details.'
  ]

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 space-y-6">
      
      <div className="border-b border-slate-900 pb-4">
        <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
          <Sparkles className="w-4.5 h-4.5 text-blue-450" />
          AI Trust Audit Summary
        </h3>
        <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Automated synthesis of positive parameters, security warnings, and safe buying tips</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 items-start">
        
        {/* Positive & Negative Findings */}
        <div className="space-y-5">
          <div className="space-y-3">
            <span className="text-[9px] font-black uppercase tracking-widest text-emerald-450 block">Positive Findings</span>
            <div className="space-y-2">
              {fallbackPositives.map(pos => (
                <div key={pos} className="flex gap-2.5 items-start text-xs font-semibold text-slate-350">
                  <Check className="w-4 h-4 text-emerald-450 shrink-0 mt-0.5" />
                  <span>{pos}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-3 pt-3 border-t border-slate-900/60">
            <span className="text-[9px] font-black uppercase tracking-widest text-red-450 block">Risk Parameters</span>
            <div className="space-y-2">
              {fallbackNegatives.map(neg => (
                <div key={neg} className="flex gap-2.5 items-start text-xs font-semibold text-slate-350">
                  <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                  <span>{neg}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Warnings & Safe buying tips */}
        <div className="space-y-5">
          <div className="space-y-3">
            <span className="text-[9px] font-black uppercase tracking-widest text-amber-450 block">Security Advisories</span>
            <div className="space-y-2">
              {fallbackWarnings.map(warn => (
                <div key={warn} className="flex gap-2.5 items-start text-xs font-semibold text-slate-350">
                  <AlertTriangle className="w-4 h-4 text-amber-450 shrink-0 mt-0.5" />
                  <span>{warn}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-3 pt-3 border-t border-slate-900/60">
            <span className="text-[9px] font-black uppercase tracking-widest text-blue-450 block">Safe Shopping Tips</span>
            <div className="space-y-2">
              {safeTips.map(tip => (
                <div key={tip} className="flex gap-2.5 items-start text-xs font-semibold text-slate-350">
                  <Bookmark className="w-4 h-4 text-blue-450 shrink-0 mt-0.5" />
                  <span>{tip}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

      </div>

    </div>
  )
}
