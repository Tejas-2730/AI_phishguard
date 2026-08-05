import { ShieldAlert, CheckCircle2, ShieldCheck, Database, Info } from 'lucide-react'
import type { ThreatIntelSummary } from '@/types'
import { motion } from 'framer-motion'

type Props = {
  threatIntel?: ThreatIntelSummary | null
}

export default function ThreatIntelligence({ threatIntel }: Props) {
  if (!threatIntel) {
    return (
      <div className="card p-6 border border-slate-800 bg-slate-950 text-slate-500 text-sm">
        Threat intelligence data is unavailable.
      </div>
    )
  }

  // VirusTotal status check
  const vtMalicious = threatIntel.virustotal_malicious ?? 0
  const vtStatus = vtMalicious > 0 ? 'DANGER' : 'CLEAN'
  const vtBadgeColor = vtMalicious > 0 ? 'badge-danger' : 'badge-success'

  // Google Safe Browsing
  const gsbUnsafe = threatIntel.gsb_unsafe ?? false
  const gsbStatus = gsbUnsafe ? 'BLOCKED' : 'CLEAN'
  const gsbBadgeColor = gsbUnsafe ? 'badge-danger' : 'badge-success'

  // AbuseIPDB
  const abuseConfidence = threatIntel.abuseipdb_confidence ?? 0
  const abuseStatus = abuseConfidence > 30 ? 'SUSPICIOUS' : 'CLEAN'
  const abuseBadgeColor = abuseConfidence > 50 ? 'badge-danger' : abuseConfidence > 10 ? 'badge-warning' : 'badge-success'

  // URLHaus / PhishTank
  const matchesBlacklist = (threatIntel.phishtank_match ?? false) || (threatIntel.openphish_match ?? false)
  const blacklistStatus = matchesBlacklist ? 'BLACKLISTED' : 'CLEAN'
  const blacklistBadgeColor = matchesBlacklist ? 'badge-danger' : 'badge-success'

  const feeds = [
    {
      name: 'VirusTotal Intelligence',
      status: vtStatus,
      badgeColor: vtBadgeColor,
      details: vtMalicious > 0 ? `${vtMalicious} vendor classifications flagged threat` : 'Clean score across all scanned security vendors',
    },
    {
      name: 'Google Safe Browsing',
      status: gsbStatus,
      badgeColor: gsbBadgeColor,
      details: gsbUnsafe ? `Flagged: ${threatIntel.gsb_threat_type || 'Malware/Phishing'}` : 'Clear from Google blacklist indices',
    },
    {
      name: 'AbuseIPDB Reputation',
      status: abuseStatus,
      badgeColor: abuseBadgeColor,
      details: `Abuse confidence level: ${abuseConfidence}% reputation score`,
    },
    {
      name: 'URLHaus / PhishTank',
      status: blacklistStatus,
      badgeColor: blacklistBadgeColor,
      details: matchesBlacklist ? 'Flagged in active phishing catalog database feeds' : 'Not resolved inside open phishing directories',
    },
  ]

  return (
    <section className="space-y-4">
      <div className="flex items-center gap-2">
        <Database className="h-5 w-5 text-purple-400" />
        <h3 className="text-xl font-black text-white tracking-tight">Threat Intelligence Feeds</h3>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {feeds.map((feed, idx) => (
          <motion.div
            key={feed.name}
            initial={{ opacity: 0, scale: 0.98 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.3, delay: idx * 0.05 }}
            className="card flex flex-col justify-between border-slate-800/80 bg-slate-950 p-5 hover:border-slate-700/60"
          >
            <div className="flex items-start justify-between">
              <span className="text-sm font-extrabold text-white">{feed.name}</span>
              <span className={feed.badgeColor}>{feed.status}</span>
            </div>

            <div className="mt-4 flex items-start gap-2.5 text-xs text-slate-400">
              <Info className="h-4 w-4 shrink-0 text-slate-500 mt-0.5" />
              <p className="font-semibold leading-relaxed text-slate-400">{feed.details}</p>
            </div>
          </motion.div>
        ))}
      </div>
    </section>
  )
}
