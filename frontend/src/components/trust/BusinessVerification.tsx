import { Landmark, Mail, Phone, MapPin, FileCheck, ShieldAlert, BadgeCheck } from 'lucide-react'

interface BusinessVerificationProps {
  score: number
  companyExists: boolean
  email: string | null
  phone: string | null
  address: string | null
  domainAgeDays: number
  ownerHidden: boolean
  registrarRep: string
  country: string
  hosting: string
}

export default function BusinessVerification({
  score,
  companyExists,
  email,
  phone,
  address,
  domainAgeDays,
  ownerHidden,
  registrarRep,
  country,
  hosting
}: BusinessVerificationProps) {

  const details = [
    { label: 'Company Registry Exists', value: companyExists ? 'Verified Address/Phone Found' : 'No Official Match Found', icon: Landmark, isPositive: companyExists },
    { label: 'Business Contact Email', value: email || 'Not Publicly Listed', icon: Mail, isPositive: !!email },
    { label: 'Business Phone Number', value: phone || 'Not Publicly Listed', icon: Phone, isPositive: !!phone },
    { label: 'Business Physical Address', value: address || 'Not Publicly Listed', icon: MapPin, isPositive: !!address },
    { label: 'Registrar Reputation', value: `${registrarRep.toUpperCase()} REPUTATION`, icon: FileCheck, isPositive: registrarRep === 'high' },
    { label: 'WHOIS Privacy Guard', value: ownerHidden ? 'Details Hidden (Redacted)' : 'Publicly Disclosed', icon: ShieldAlert, isPositive: !ownerHidden },
    { label: 'Hosting Provider', value: hosting, icon: FileCheck, isPositive: true },
    { label: 'Geographic Location', value: country, icon: FileCheck, isPositive: true }
  ]

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 space-y-6">
      <div className="flex items-center justify-between border-b border-slate-900 pb-4">
        <div>
          <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
            <BadgeCheck className="w-4.5 h-4.5 text-blue-450" />
            Corporate Identity & Registry Lookup
          </h3>
          <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Business registration disclosures and domain history age</p>
        </div>
        <div className="text-right">
          <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">Identity Score</span>
          <span className="text-base font-black text-white">{score} / 100</span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {details.map(item => {
          const Icon = item.icon
          return (
            <div key={item.label} className="flex gap-4 border border-slate-900 bg-slate-950/40 p-4.5 rounded-2xl items-start hover:bg-slate-950 transition">
              <div className="p-2.5 rounded-xl border border-white/5 bg-slate-900 text-slate-400">
                <Icon className="w-4 h-4" />
              </div>
              <div className="space-y-1 truncate max-w-full">
                <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">{item.label}</span>
                <span className={`text-xs font-semibold leading-relaxed truncate block ${item.isPositive ? 'text-white' : 'text-slate-450'}`} title={item.value}>
                  {item.value}
                </span>
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
