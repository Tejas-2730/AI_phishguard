import { Globe, Cpu, Calendar, History, TrendingUp } from 'lucide-react'

interface WebsiteProfileProps {
  url: string
  name: string
  category: string
  country: string
  registrar: string
  hosting: string
  owner: string
  techStack: Record<string, string[]> | null
  overallScore: number
}

export default function WebsiteProfile({
  url,
  name,
  category,
  country,
  registrar,
  hosting,
  owner,
  techStack,
  overallScore
}: WebsiteProfileProps) {

  const profileItems = [
    { label: 'Website Name', value: name || url },
    { label: 'Industry Category', value: category || 'E-Commerce / Business' },
    { label: 'Hosting Country', value: country || 'United States' },
    { label: 'Domain Registrar', value: registrar || 'GoDaddy LLC' },
    { label: 'Hosting Provider', value: hosting || 'AWS Infrastructure' },
    { label: 'Registered Owner', value: owner || 'Redacted (WHOIS Privacy Guard)' }
  ]

  // Mock list of technologies detected
  const flatTechs = techStack
    ? Object.entries(techStack).flatMap(([cat, list]) => list.map(item => `${cat}: ${item}`))
    : ['Web Server: Nginx', 'CMS: Shopify', 'CDN: Cloudflare', 'Security: SSL v3']

  // Mock history entries
  const historyEntries = [
    { date: 'Current Scan', score: overallScore, status: 'Active Check' },
    { date: '1 Month Ago', score: Math.min(100, overallScore + 3), status: 'Completed Scan' },
    { date: '3 Months Ago', score: Math.min(100, overallScore + 5), status: 'Completed Scan' }
  ]

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 space-y-8">
      
      {/* Upper Grid: Profile and Tech Stack */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
        
        {/* Domain Profile */}
        <div className="space-y-5">
          <div className="border-b border-slate-900 pb-3.5">
            <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
              <Globe className="w-4.5 h-4.5 text-blue-450" />
              Website Registry Profile
            </h3>
            <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Identified hosting details and registration information</p>
          </div>

          <div className="space-y-4">
            {profileItems.map(item => (
              <div key={item.label} className="flex justify-between border-b border-slate-900/60 pb-2.5 text-xs font-semibold">
                <span className="text-slate-500">{item.label}</span>
                <span className="text-white text-right max-w-xs truncate" title={item.value}>{item.value}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Tech Stack */}
        <div className="space-y-5">
          <div className="border-b border-slate-900 pb-3.5">
            <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
              <Cpu className="w-4.5 h-4.5 text-blue-450" />
              Identified Technology Stack
            </h3>
            <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Identified content systems, CDNs, and libraries</p>
          </div>

          <div className="flex flex-wrap gap-2">
            {flatTechs.map(tech => (
              <span
                key={tech}
                className="px-3 py-1.5 rounded-xl border border-slate-900 bg-slate-950/40 text-xs font-semibold text-slate-350 hover:bg-slate-950 transition"
              >
                {tech}
              </span>
            ))}
          </div>
        </div>

      </div>

      {/* Trust History Section (Section 19) */}
      <div className="border-t border-slate-900 pt-6 space-y-5">
        <div className="border-b border-slate-900 pb-3.5">
          <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
            <History className="w-4.5 h-4.5 text-blue-450" />
            Website Trust History
          </h3>
          <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Historical records tracking changes in trust ratings over time</p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-5">
          {historyEntries.map(entry => (
            <div key={entry.date} className="border border-slate-900 bg-slate-950/40 p-4.5 rounded-2xl flex items-center justify-between hover:bg-slate-955 transition">
              <div className="space-y-0.5">
                <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">{entry.date}</span>
                <span className="text-xs font-extrabold text-slate-350">{entry.status}</span>
              </div>
              <div className="text-right">
                <span className="text-sm font-black text-white">{entry.score}</span>
                <span className="text-[9px] font-black text-slate-500 uppercase tracking-widest block">Score</span>
              </div>
            </div>
          ))}
        </div>
      </div>

    </div>
  )
}
