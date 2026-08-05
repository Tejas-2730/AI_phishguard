import { useEffect, useState } from 'react'
import { History, Search, ExternalLink } from 'lucide-react'
import { dashboardService } from '@/services'
import { motion } from 'framer-motion'
import { Card } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { cn } from '@/lib/utils'

type RecentScan = {
  analysis_id: string
  url: string
  final_verdict: string
  risk_score: number
  submitted_at: string
}

export default function HistoryPage() {
  const [scans, setScans] = useState<RecentScan[]>([])
  const [loading, setLoading] = useState(true)
  const [searchTerm, setSearchTerm] = useState('')

  useEffect(() => {
    dashboardService.getStats()
      .then(stats => setScans(stats.recent_scans ?? []))
      .catch(() => setScans([]))
      .finally(() => setLoading(false))
  }, [])

  const filtered = scans.filter(s =>
    s.url.toLowerCase().includes(searchTerm.toLowerCase())
  )

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6"
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-text-primary flex items-center gap-3">
            <History className="w-6 h-6 text-primary-400" />
            Scan History
          </h1>
          <p className="text-sm text-text-muted mt-1">Audit log of all processed URL analysis requests</p>
        </div>
        <div className="w-full sm:w-64">
          <Input
            icon={<Search className="w-4 h-4" />}
            placeholder="Search URLs..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
          />
        </div>
      </div>

      <Card>
        {loading ? (
          <div className="py-20 flex flex-col items-center justify-center gap-3">
            <div className="w-6 h-6 rounded-full border-2 border-primary-500 border-t-transparent animate-spin" />
            <p className="text-sm text-text-muted">Loading history...</p>
          </div>
        ) : filtered.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>URL</th>
                  <th>Verdict</th>
                  <th>Risk Score</th>
                  <th className="text-right">Date</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map(scan => (
                  <tr key={scan.analysis_id}>
                    <td className="max-w-xs">
                      <span className="font-mono text-xs truncate block" title={scan.url}>
                        {scan.url}
                      </span>
                    </td>
                    <td>
                      <Badge variant={scan.final_verdict === 'phishing' ? 'danger' : 'success'} dot>
                        {scan.final_verdict === 'phishing' ? 'Phishing' : 'Legitimate'}
                      </Badge>
                    </td>
                    <td>
                      <span className={cn(
                        'text-xs font-medium tabular-nums',
                        (scan.risk_score ?? 0) >= 70 ? 'text-danger-500' :
                        (scan.risk_score ?? 0) >= 30 ? 'text-warning-500' : 'text-success-500'
                      )}>
                        {scan.risk_score ?? '—'}
                      </span>
                    </td>
                    <td className="text-right text-xs text-text-muted">
                      {new Date(scan.submitted_at).toLocaleDateString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="text-center py-16 text-text-muted">
            <div className="inline-flex items-center justify-center w-12 h-12 rounded-xl bg-surface-card/40 mb-4">
              <History className="w-6 h-6" />
            </div>
            <p className="text-sm font-medium text-text-primary mb-1">No scan history found</p>
            <p className="text-xs">Submit a URL for analysis to populate your history</p>
          </div>
        )}
      </Card>
    </motion.div>
  )
}
