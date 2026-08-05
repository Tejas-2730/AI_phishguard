import { motion } from 'framer-motion'
import { ShieldCheck, Landmark, ShoppingBag, Eye, HeartHandshake, EyeOff } from 'lucide-react'

interface TrustBreakdownProps {
  security: number
  business: number
  shopping: number
  privacy: number
  reputation: number
}

export default function TrustBreakdown({
  security,
  business,
  shopping,
  privacy,
  reputation
}: TrustBreakdownProps) {

  // Transparency is computed based on privacy & business disclosure completeness
  const transparency = Math.round((privacy + business) / 2)

  const items = [
    { label: 'Security Score', value: security, icon: ShieldCheck, color: 'from-emerald-500 to-teal-500', bg: 'bg-emerald-500/10' },
    { label: 'Business Verification', value: business, icon: Landmark, color: 'from-blue-500 to-indigo-500', bg: 'bg-blue-500/10' },
    { label: 'Shopping Safety', value: shopping, icon: ShoppingBag, color: 'from-pink-500 to-rose-500', bg: 'bg-pink-500/10' },
    { label: 'Privacy Analysis', value: privacy, icon: Eye, color: 'from-amber-500 to-orange-500', bg: 'bg-amber-500/10' },
    { label: 'Customer Reputation', value: reputation, icon: HeartHandshake, color: 'from-purple-500 to-indigo-650', bg: 'bg-purple-500/10' },
    { label: 'Transparency Index', value: transparency, icon: EyeOff, color: 'from-cyan-500 to-blue-500', bg: 'bg-cyan-500/10' }
  ]

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 space-y-6">
      <div className="border-b border-slate-900 pb-4">
        <h3 className="text-sm font-black uppercase tracking-wider text-slate-350">Trust Category Breakdown</h3>
        <p className="text-[10px] text-slate-500 font-bold uppercase mt-0.5 tracking-wider">Independent domain health scores (0–100)</p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6">
        {items.map(item => {
          const Icon = item.icon
          return (
            <div key={item.label} className="border border-slate-900 bg-slate-950/40 p-4.5 rounded-2xl space-y-3.5 hover:bg-slate-950 transition">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-black uppercase tracking-widest text-slate-500">{item.label}</span>
                <div className={`p-2 rounded-xl border border-white/5 ${item.bg}`}>
                  <Icon className="w-4 h-4 text-slate-300" />
                </div>
              </div>

              <div className="flex items-baseline gap-1">
                <span className="text-xl font-black text-white">{item.value}</span>
                <span className="text-[9px] font-black text-slate-500 uppercase tracking-widest">/ 100</span>
              </div>

              {/* Progress Bar Container */}
              <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden">
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${item.value}%` }}
                  transition={{ duration: 1, ease: 'easeOut' }}
                  className={`h-full bg-gradient-to-r ${item.color} rounded-full`}
                />
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
