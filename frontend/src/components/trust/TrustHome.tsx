import { useState } from 'react'
import { ShieldCheck, Search, Flame, Globe2, AlertTriangle, ArrowRight, Activity, Percent } from 'lucide-react'
import { motion } from 'framer-motion'

interface TrustHomeProps {
  onAnalyze: (url: string) => void
  loading: boolean
}

export default function TrustHome({ onAnalyze, loading }: TrustHomeProps) {
  const [inputUrl, setInputUrl] = useState('')

  const examples = [
    { url: 'https://paypal-security-update.com', label: 'Suspicious Paypal Clone', type: 'danger' },
    { url: 'https://amazon.com', label: 'Amazon Store', type: 'safe' },
    { url: 'https://netflix-billing-renew.com', label: 'Phishing Check', type: 'warning' },
    { url: 'https://github.com', label: 'GitHub Workspace', type: 'safe' }
  ]

  const popular = ['stripe.com', 'ebay-verif-payment.xyz', 'facebook-login-help.net']

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (inputUrl.trim()) {
      onAnalyze(inputUrl.trim())
    }
  }

  return (
    <div className="space-y-16 max-w-6xl mx-auto py-8 select-none">
      
      {/* Hero Header Section */}
      <div className="text-center space-y-6 max-w-3xl mx-auto pt-6">
        <motion.div
          initial={{ opacity: 0, scale: 0.95 }}
          animate={{ opacity: 1, scale: 1 }}
          className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-blue-500/10 border border-blue-500/20 text-xs font-black text-blue-400 uppercase tracking-widest"
        >
          <ShieldCheck className="w-3.5 h-3.5" />
          PhishGuard AI Trust Core
        </motion.div>
        
        <h1 className="text-4xl sm:text-5xl lg:text-[54px] font-black text-white tracking-tight leading-tight">
          Check if Any Website is <span className="bg-clip-text text-transparent bg-gradient-to-r from-blue-400 via-indigo-400 to-purple-400">Safe Before You Trust It</span>
        </h1>
        
        <p className="text-slate-400 text-sm sm:text-base font-bold tracking-wider uppercase">
          Trust Before You Click. &nbsp;•&nbsp; Trust Before You Buy.
        </p>
      </div>

      {/* URL search field */}
      <motion.div
        initial={{ opacity: 0, y: 15 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.1 }}
        className="max-w-2xl mx-auto"
      >
        <form onSubmit={handleSubmit} className="relative group">
          <div className="absolute -inset-0.5 bg-gradient-to-r from-blue-500 to-indigo-650 rounded-2xl blur opacity-30 group-hover:opacity-45 transition duration-300" />
          <div className="relative flex items-center bg-slate-950/90 border border-slate-800 rounded-2xl p-2.5 shadow-xl backdrop-blur-xl focus-within:border-blue-500/80 focus-within:ring-4 focus-within:ring-blue-500/10 focus-within:shadow-glow-blue transition-all duration-300">
            <Search className="w-5 h-5 text-slate-500 ml-3.5 shrink-0" />
            <input
              type="text"
              value={inputUrl}
              onChange={e => setInputUrl(e.target.value)}
              placeholder="Enter a website address or store URL e.g. domain.com..."
              className="w-full bg-transparent border-none text-white placeholder-slate-500 text-sm pl-3 focus:outline-none focus:ring-0"
              disabled={loading}
            />
            <button
              type="submit"
              disabled={loading || !inputUrl.trim()}
              className="btn-primary py-2.5 px-6 rounded-xl text-xs font-black uppercase tracking-wider cursor-pointer shrink-0 disabled:opacity-40"
            >
              {loading ? 'Analyzing...' : 'Inspect Site'}
            </button>
          </div>
        </form>

        {/* Examples Links */}
        <div className="mt-5 flex flex-wrap gap-2 justify-center items-center">
          <span className="text-[10px] font-black uppercase tracking-wider text-slate-500 mr-1.5">Examples:</span>
          {examples.map(ex => (
            <button
              key={ex.url}
              onClick={() => { setInputUrl(ex.url); onAnalyze(ex.url); }}
              className={`px-3 py-1.5 rounded-lg border text-[10px] font-black uppercase tracking-wider transition-colors cursor-pointer ${
                ex.type === 'safe'
                  ? 'border-emerald-500/20 bg-emerald-500/5 text-emerald-450 hover:bg-emerald-500/10'
                  : ex.type === 'danger'
                  ? 'border-red-500/20 bg-red-500/5 text-red-400 hover:bg-red-500/10'
                  : 'border-amber-500/20 bg-amber-500/5 text-amber-400 hover:bg-amber-500/10'
              }`}
            >
              {ex.label}
            </button>
          ))}
        </div>
      </motion.div>

      {/* Popular scans row */}
      <div className="flex items-center justify-center gap-3.5 text-xs font-semibold text-slate-500 border-y border-slate-900/60 py-4 max-w-xl mx-auto">
        <span className="flex items-center gap-1.5 uppercase text-[9px] font-black tracking-widest text-slate-600">
          <Flame className="w-3.5 h-3.5 text-orange-400" />
          Popular Scans
        </span>
        {popular.map(p => (
          <button
            key={p}
            onClick={() => { setInputUrl(p); onAnalyze(p); }}
            className="hover:text-white transition-colors cursor-pointer font-mono"
          >
            {p}
          </button>
        ))}
      </div>

      {/* Trust statistics grids */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5 pt-4">
        {[
          { title: 'Millions of URLs Scanned', value: '14.8M', sub: '+12% this week', icon: Globe2, color: 'text-blue-400 bg-blue-500/5 border-blue-500/10' },
          { title: 'Threats Detected', value: '2.4M', sub: 'Blacklisted & Phishing', icon: AlertTriangle, color: 'text-red-400 bg-red-500/5 border-red-500/10' },
          { title: 'Trusted Websites', value: '12.4M', sub: 'Verified secure', icon: ShieldCheck, color: 'text-emerald-400 bg-emerald-500/5 border-emerald-500/10' },
          { title: 'Average Trust Score', value: '78.5 / 100', sub: 'Global index mean', icon: Activity, color: 'text-purple-400 bg-purple-500/5 border-purple-500/10' }
        ].map((stat, i) => {
          const Icon = stat.icon
          return (
            <motion.div
              key={stat.title}
              initial={{ opacity: 0, y: 15 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: 0.2 + i * 0.05 }}
              className={`card border p-6 flex flex-col justify-between space-y-4 rounded-2xl ${stat.color}`}
            >
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-black uppercase tracking-widest text-slate-500">{stat.title}</span>
                <Icon className="w-4.5 h-4.5" />
              </div>
              <div>
                <div className="text-2xl font-black text-white tracking-tight">{stat.value}</div>
                <div className="text-[10px] font-bold text-slate-500 mt-1 uppercase tracking-wider">{stat.sub}</div>
              </div>
            </motion.div>
          )
        })}
      </div>
    </div>
  )
}
