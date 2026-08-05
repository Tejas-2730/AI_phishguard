import { HeartHandshake, Star, MessageSquare } from 'lucide-react'

interface CustomerReputationProps {
  score: number
  google: { score: number; total: number }
  trustpilot: { score: number; total: number }
  redditSentiment: number
}

export default function CustomerReputation({
  score,
  google,
  trustpilot,
  redditSentiment
}: CustomerReputationProps) {

  // Format sentiment label
  let sentimentText = 'Neutral Discussion'
  let sentimentColor = 'text-yellow-400 border-yellow-500/10 bg-yellow-500/5'
  if (redditSentiment >= 0.4) {
    sentimentText = 'Highly Positive'
    sentimentColor = 'text-emerald-450 border-emerald-500/10 bg-emerald-500/5'
  } else if (redditSentiment < 0) {
    sentimentText = 'Negative Backlash'
    sentimentColor = 'text-red-400 border-red-500/10 bg-red-500/5'
  }

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 space-y-6">
      
      <div className="flex items-center justify-between border-b border-slate-900 pb-4">
        <div>
          <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
            <HeartHandshake className="w-4.5 h-4.5 text-blue-450" />
            Public Customer Sentiment Index
          </h3>
          <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Aggregated reviews summaries from trusted channels</p>
        </div>
        <div className="text-right">
          <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">Sentiment Score</span>
          <span className="text-base font-black text-white">{score} / 100</span>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-5">
        
        {/* Google Reviews */}
        <div className="border border-slate-900 bg-slate-950/40 p-4.5 rounded-2xl space-y-3.5 hover:bg-slate-955 transition">
          <div className="flex items-center justify-between">
            <span className="text-[9px] font-black uppercase tracking-widest text-slate-500">Google Reviews</span>
            <Star className="w-4 h-4 text-amber-450 fill-amber-450" />
          </div>
          <div className="space-y-1">
            <span className="text-2xl font-black text-white">{google.score.toFixed(1)}</span>
            <span className="text-[9px] font-black text-slate-500 uppercase tracking-widest block">based on {google.total} submissions</span>
          </div>
        </div>

        {/* Trustpilot */}
        <div className="border border-slate-900 bg-slate-950/40 p-4.5 rounded-2xl space-y-3.5 hover:bg-slate-955 transition">
          <div className="flex items-center justify-between">
            <span className="text-[9px] font-black uppercase tracking-widest text-slate-500">Trustpilot Ratings</span>
            <Star className="w-4 h-4 text-emerald-400 fill-emerald-450" />
          </div>
          <div className="space-y-1">
            <span className="text-2xl font-black text-white">{trustpilot.score.toFixed(1)}</span>
            <span className="text-[9px] font-black text-slate-500 uppercase tracking-widest block">based on {trustpilot.total} reviews</span>
          </div>
        </div>

        {/* Reddit Sentiment */}
        <div className="border border-slate-900 bg-slate-950/40 p-4.5 rounded-2xl space-y-3.5 hover:bg-slate-955 transition">
          <div className="flex items-center justify-between">
            <span className="text-[9px] font-black uppercase tracking-widest text-slate-500">Reddit Sentiment</span>
            <MessageSquare className="w-4 h-4 text-orange-450" />
          </div>
          <div className="space-y-1.5">
            <span className={`inline-flex px-2.5 py-1 text-[9px] font-black uppercase tracking-widest border rounded-lg ${sentimentColor}`}>
              {sentimentText}
            </span>
            <span className="text-[9px] font-black text-slate-500 uppercase tracking-widest block">Score: {redditSentiment >= 0 ? '+' : ''}{redditSentiment}</span>
          </div>
        </div>

      </div>

    </div>
  )
}
