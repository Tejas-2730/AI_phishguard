import { Eye, ShieldAlert, Sparkles, CheckCircle2, ShieldX } from 'lucide-react'

interface PrivacyAnalysisProps {
  score: number
  privacyPolicy: boolean
  cookiePolicy: boolean
  trackersCount: number
  adsCount: number
  thirdPartyRequests: number
  privacyGrade: string
}

export default function PrivacyAnalysis({
  score,
  privacyPolicy,
  cookiePolicy,
  trackersCount,
  adsCount,
  thirdPartyRequests,
  privacyGrade
}: PrivacyAnalysisProps) {

  const details = [
    { label: 'Privacy Statement Policy', status: privacyPolicy ? 'Disclosed' : 'Missing', isPositive: privacyPolicy },
    { label: 'Cookie Policy Statement', status: cookiePolicy ? 'Disclosed' : 'Missing', isPositive: cookiePolicy },
    { label: 'Identified Tracking Scripts', status: trackersCount > 0 ? `${trackersCount} Trackers` : 'No Trackers Found', isPositive: trackersCount === 0 },
    { label: 'Advertising Nodes', status: adsCount > 0 ? `${adsCount} Ads Detected` : 'No Ads Detected', isPositive: adsCount === 0 }
  ]

  // Color mapping for Privacy Grade
  let gradeColor = 'text-red-500 border-red-500/20 bg-red-500/5'
  if (privacyGrade === 'A' || privacyGrade === 'B') {
    gradeColor = 'text-emerald-450 border-emerald-500/20 bg-emerald-500/5'
  } else if (privacyGrade === 'C' || privacyGrade === 'D') {
    gradeColor = 'text-amber-400 border-amber-500/20 bg-amber-500/5'
  }

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 grid grid-cols-1 lg:grid-cols-3 gap-8 items-start text-left">
      
      {/* Column 1: Core Score Gauge */}
      <div className="space-y-4 lg:border-r lg:border-slate-900 lg:pr-8 h-full flex flex-col justify-between">
        <div>
          <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
            <Eye className="w-4.5 h-4.5 text-blue-450" />
            Privacy Integrity
          </h3>
          <p className="text-[10px] text-slate-500 font-bold uppercase mt-0.5 tracking-wider">Tracking cookie disclosures & compliance scans</p>
        </div>

        <div className="py-4 flex items-center gap-6">
          <div className="space-y-0.5">
            <span className="text-3xl font-black text-white">{score}</span>
            <span className="text-[9px] font-black text-slate-500 uppercase tracking-widest block">Privacy Rating Score</span>
          </div>

          {/* Privacy Grade Letter Badge (Section 9/20) */}
          <div className={`h-16 w-16 rounded-2xl border flex items-center justify-center text-3xl font-black ${gradeColor}`}>
            {privacyGrade}
          </div>
        </div>

        {score >= 80 ? (
          <div className="flex gap-2 text-xs font-semibold text-emerald-400 bg-emerald-500/5 border border-emerald-500/10 p-3.5 rounded-2xl">
            <CheckCircle2 className="w-4 h-4 text-emerald-450 shrink-0 mt-0.5" />
            <span>High privacy standard: Minimal trackers identified, legal compliance active.</span>
          </div>
        ) : (
          <div className="flex gap-2 text-xs font-semibold text-red-300 bg-red-500/5 border border-red-500/10 p-3.5 rounded-2xl">
            <ShieldX className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <span>Risk identified: Insufficient privacy statements or trackers identified.</span>
          </div>
        )}
      </div>

      {/* Column 2: Specific Metrics Checks */}
      <div className="lg:col-span-2 space-y-6">
        <div className="border-b border-slate-900 pb-4">
          <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">Telemetry Indicators</span>
          <h4 className="text-xs font-extrabold text-white mt-0.5">Disclosures and Third-Party Resource Queries</h4>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          {details.map(item => (
            <div
              key={item.label}
              className={`border rounded-xl p-4 flex items-center justify-between ${
                item.isPositive
                  ? 'border-slate-800 bg-slate-950/40 text-slate-300'
                  : 'border-red-500/15 bg-red-500/5 text-red-300'
              }`}
            >
              <div className="space-y-0.5">
                <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">{item.label}</span>
                <span className="text-xs font-extrabold text-white">{item.status}</span>
              </div>
            </div>
          ))}
        </div>

        {/* Third party request meter */}
        <div className="border border-slate-900 bg-slate-950/40 p-4.5 rounded-2xl space-y-3">
          <div className="flex justify-between items-center text-xs font-bold text-slate-400">
            <span>Third-Party Network Requests</span>
            <span className="text-white font-extrabold">{thirdPartyRequests} Queries</span>
          </div>
          <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden">
            <div
              className={`h-full rounded-full ${thirdPartyRequests > 10 ? 'bg-red-500' : 'bg-blue-600'}`}
              style={{ width: `${Math.min(100, (thirdPartyRequests / 20) * 100)}%` }}
            />
          </div>
        </div>
      </div>

    </div>
  )
}
