import { motion } from 'framer-motion'
import { Calendar, ShieldCheck, History, RefreshCw } from 'lucide-react'

interface TrustTimelineProps {
  createdDate?: string | null
  sslValidFrom?: string | null
  lastScan?: string | null
  currentScan?: string | null
}

export default function TrustTimeline({
  createdDate,
  sslValidFrom,
  lastScan,
  currentScan
}: TrustTimelineProps) {
  
  const formatDate = (dStr?: string | null) => {
    if (!dStr || dStr === 'Unknown') return 'Unavailable'
    try {
      const d = new Date(dStr)
      return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
    } catch {
      return dStr
    }
  }

  const milestones = [
    { title: 'Domain Registered', date: formatDate(createdDate), icon: Calendar, desc: 'Original domain acquisition milestone.' },
    { title: 'SSL Certificate Issued', date: formatDate(sslValidFrom), icon: ShieldCheck, desc: 'Cryptographic identity anchors established.' },
    { title: 'Previous Activity Scan', date: formatDate(lastScan), icon: History, desc: 'Earlier baseline trust assessment record.' },
    { title: 'Current Diagnostic Check', date: formatDate(currentScan), icon: RefreshCw, desc: 'Realtime website safety verification run.' }
  ]

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 space-y-6 text-left">
      <div>
        <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
          <History className="w-4.5 h-4.5 text-blue-450" />
          Domain trust timeline
        </h3>
        <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Key chronological registry events and scans</p>
      </div>

      <div className="relative pl-6 border-l border-slate-900 space-y-6">
        {milestones.map((ms, idx) => {
          const Icon = ms.icon
          return (
            <motion.div
              key={ms.title}
              initial={{ opacity: 0, x: -10 }}
              animate={{ opacity: 1, x: 0 }}
              transition={{ delay: idx * 0.15 }}
              className="relative space-y-1"
            >
              {/* Timeline marker node */}
              <div className="absolute -left-10 top-0.5 h-8 w-8 rounded-full border border-slate-900 bg-slate-950 flex items-center justify-center text-blue-450">
                <Icon className="w-4 h-4" />
              </div>
              
              <div className="flex flex-wrap items-baseline gap-2.5">
                <span className="text-xs font-black text-white">{ms.title}</span>
                <span className="text-[10px] font-extrabold text-blue-450 uppercase tracking-wider">{ms.date}</span>
              </div>
              <p className="text-[11px] font-semibold text-slate-450">{ms.desc}</p>
            </motion.div>
          )
        })}
      </div>
    </div>
  )
}
