import { Globe2, MapPin, CalendarDays, Network, Server, ShieldCheck, ShieldAlert, Award } from 'lucide-react'
import type { AnalysisResult } from '@/types'
import { motion } from 'framer-motion'

type Props = {
  result: AnalysisResult
}

type CardItemProps = {
  icon: typeof Globe2
  label: string
  value: string
  colorClass: string
  glowClass?: string
  index: number
}

function IntelCard({ icon: Icon, label, value, colorClass, glowClass, index }: CardItemProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 15 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, delay: index * 0.05 }}
      whileHover={{ y: -4, transition: { duration: 0.2 } }}
      className="card relative flex flex-col justify-between border-slate-800/80 bg-slate-950 p-5 overflow-hidden group cursor-default"
    >
      <div className={`absolute top-0 right-0 w-24 h-24 bg-gradient-to-bl from-slate-900 to-transparent rounded-bl-full pointer-events-none opacity-20 group-hover:opacity-40 transition-opacity`} />
      
      <div className="flex items-start justify-between">
        <span className="text-[10px] font-black uppercase tracking-widest text-slate-500">{label}</span>
        <div className={`rounded-xl p-2 bg-slate-900 border border-slate-800 group-hover:border-slate-700 transition-colors ${colorClass} ${glowClass}`}>
          <Icon className="h-4.5 w-4.5" />
        </div>
      </div>
      
      <div className="mt-5">
        <p className="truncate text-base sm:text-lg font-extrabold text-white" title={value}>
          {value}
        </p>
      </div>
    </motion.div>
  )
}

export default function WebsiteIntelligence({ result }: { result: AnalysisResult }) {
  const age = result.whois?.domain_age_days
  const ageString = age === null || age === undefined
    ? 'Unavailable'
    : age >= 365
    ? `${Math.floor(age / 365)} Years`
    : `${age} Days`

  const httpsEnabled = result.website_information?.https_enabled ?? false
  const sslValid = result.ssl_certificate?.certificate_valid ?? false

  const cardsData = [
    {
      icon: Globe2,
      label: 'Domain Address',
      value: result.website_information?.domain || result.url || 'Unavailable',
      colorClass: 'text-blue-400',
    },
    {
      icon: Network,
      label: 'IP Address',
      value: result.ip_information?.ipv4?.[0] || 'Unavailable',
      colorClass: 'text-indigo-400',
    },
    {
      icon: ShieldCheck,
      label: 'SSL Protection',
      value: sslValid ? 'Valid Certificate' : 'Invalid / Missing',
      colorClass: sslValid ? 'text-emerald-400' : 'text-red-400',
      glowClass: sslValid ? 'shadow-glow-success/10' : 'shadow-glow-danger/10',
    },
    {
      icon: MapPin,
      label: 'Hosting Country',
      value: result.geographic_location?.country || 'Unavailable',
      colorClass: 'text-purple-400',
    },
    {
      icon: CalendarDays,
      label: 'Domain Age',
      value: ageString,
      colorClass: 'text-pink-400',
    },
    {
      icon: Award,
      label: 'Domain Registrar',
      value: result.whois?.registrar || 'Unavailable',
      colorClass: 'text-amber-400',
    },
  ]

  return (
    <section className="space-y-4">
      <div className="flex items-center gap-2">
        <Globe2 className="h-5 w-5 text-indigo-400" />
        <h3 className="text-xl font-black text-white tracking-tight">Website intelligence</h3>
      </div>
      
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {cardsData.map((card, idx) => (
          <IntelCard
            key={card.label}
            icon={card.icon}
            label={card.label}
            value={card.value}
            colorClass={card.colorClass}
            glowClass={card.glowClass}
            index={idx}
          />
        ))}
      </div>
    </section>
  )
}
