import { Award, ShieldCheck, Heart, UserCheck, Star, Clock } from 'lucide-react'

interface TrustBadgesProps {
  overallScore: number
  whoisDays: number
  shoppingScore: number
  privacyScore: number
  companyExists: boolean
}

export default function TrustBadges({
  overallScore,
  whoisDays,
  shoppingScore,
  privacyScore,
  companyExists
}: TrustBadgesProps) {

  const badges = [
    {
      name: 'Verified Business',
      active: companyExists,
      desc: 'Active registry incorporation references identified.',
      icon: UserCheck,
      color: 'text-emerald-450 border-emerald-500/10 bg-emerald-500/5'
    },
    {
      name: 'Secure Checkout',
      active: shoppingScore >= 70,
      desc: 'Consumer security protection checkout gateways found.',
      icon: ShieldCheck,
      color: 'text-emerald-450 border-emerald-500/10 bg-emerald-500/5'
    },
    {
      name: 'Privacy Friendly',
      active: privacyScore >= 75,
      desc: 'Minimum tracking load cookies and policies compliance.',
      icon: Heart,
      color: 'text-emerald-450 border-emerald-500/10 bg-emerald-500/5'
    },
    {
      name: 'Long Established',
      active: whoisDays >= 730,
      desc: 'Domain tenure registered for more than 2 years.',
      icon: Clock,
      color: 'text-emerald-450 border-emerald-500/10 bg-emerald-500/5'
    },
    {
      name: 'Community Trusted',
      active: overallScore >= 80,
      desc: 'Excellent reputation and positive sentiment feedback.',
      icon: Star,
      color: 'text-emerald-450 border-emerald-500/10 bg-emerald-500/5'
    }
  ]

  const activeBadges = badges.filter(b => b.active)

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 space-y-6 text-left">
      <div>
        <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
          <Award className="w-4.5 h-4.5 text-blue-450" />
          Website trust badges
        </h3>
        <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Earned verification standard seals</p>
      </div>

      {activeBadges.length > 0 ? (
        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4">
          {activeBadges.map(badge => {
            const Icon = badge.icon
            return (
              <div key={badge.name} className={`border rounded-2xl p-4.5 space-y-3 ${badge.color}`}>
                <div className="flex items-center gap-2">
                  <Icon className="w-5 h-5" />
                  <span className="text-xs font-black uppercase tracking-wider">{badge.name}</span>
                </div>
                <p className="text-[10.5px] font-semibold opacity-85 leading-relaxed">{badge.desc}</p>
              </div>
            )
          })}
        </div>
      ) : (
        <div className="border border-slate-900 bg-slate-950/40 p-6 rounded-2xl text-center text-xs font-semibold text-slate-500">
          No verification badges earned for this domain profile.
        </div>
      )}
    </div>
  )
}
