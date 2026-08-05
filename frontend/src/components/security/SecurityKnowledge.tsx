import { useState } from 'react'
import { BookOpen, ChevronDown, ChevronUp, Lock, Globe, Server, ShieldCheck } from 'lucide-react'

export default function SecurityKnowledge() {
  const [openIdx, setOpenIdx] = useState<number | null>(0)

  const items = [
    {
      title: 'HTTPS (SSL/TLS Security)',
      desc: 'Encrypts the connection between your browser and the website server. This ensures that third parties cannot intercept your passwords or credit card transactions.',
      why: 'Why it matters: If a website lack HTTPS (just HTTP), any information you send can be stolen in transit. Always check for the lock icon.',
      icon: Lock
    },
    {
      title: 'WHOIS Domain Registration',
      desc: 'An official directory containing owner details, creation dates, expiration schedules, and contact profiles of any website domain name.',
      why: 'Why it matters: Scammers often register new domains and hide their identity. A domain registered less than 90 days ago or with generic owner locks is higher risk.',
      icon: Globe
    },
    {
      title: 'DNS (Domain Name System)',
      desc: 'The directory system that translates human-readable addresses (e.g. google.com) into machine-readable IP addresses.',
      why: 'Why it matters: Hijacked DNS records can route your connection to copycat websites without your knowledge. Checking DNS record integrity blocks spoofing.',
      icon: Server
    },
    {
      title: 'HTTP Security Headers',
      desc: 'Policy instructions sent by the website server telling your browser to enforce strict protection actions (e.g. HSTS, Content Security Policy).',
      why: 'Why it matters: Security headers protect your browser from cross-site scripting (XSS) injections and frame-jacking overlays.',
      icon: ShieldCheck
    }
  ]

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 space-y-6 text-left">
      <div>
        <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
          <BookOpen className="w-4.5 h-4.5 text-blue-450" />
          Security Knowledge Center
        </h3>
        <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">A simple non-technical guide to website diagnostics</p>
      </div>

      <div className="space-y-3.5">
        {items.map((item, idx) => {
          const Icon = item.icon
          const isOpen = openIdx === idx
          return (
            <div
              key={item.title}
              className="border border-slate-900 bg-slate-950/40 rounded-2xl overflow-hidden transition"
            >
              <button
                onClick={() => setOpenIdx(isOpen ? null : idx)}
                className="w-full flex items-center justify-between p-4.5 hover:bg-slate-900/40 transition cursor-pointer text-left"
              >
                <div className="flex items-center gap-3">
                  <Icon className="w-5 h-5 text-blue-450" />
                  <span className="text-xs font-black uppercase tracking-wider text-white">{item.title}</span>
                </div>
                {isOpen ? <ChevronUp className="w-4 h-4 text-slate-400" /> : <ChevronDown className="w-4 h-4 text-slate-400" />}
              </button>

              {isOpen && (
                <div className="p-4.5 pt-0 border-t border-slate-900/60 bg-slate-950 space-y-3">
                  <p className="text-[11.5px] font-semibold text-slate-300 leading-relaxed">{item.desc}</p>
                  <p className="text-[11px] font-bold text-blue-450 leading-relaxed">{item.why}</p>
                </div>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}
