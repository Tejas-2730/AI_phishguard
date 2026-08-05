import { useState } from 'react'
import { Search, Send, Clock, AlertTriangle, Filter, Wand2, Save, ShieldQuestion, Database } from 'lucide-react'
import { motion } from 'framer-motion'
import { PageHeader } from '@/components/ui/page-header'
import { Card } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { EmptyState } from '@/components/ui/empty-state'
import { socService } from '@/services/socService'
import type { SOCHuntQuery, SOCHuntResult } from '@/types/soc'

export default function ThreatHuntingPage() {
  const [query, setQuery] = useState('')
  const [parsed, setParsed] = useState<SOCHuntQuery | null>(null)
  const [result, setResult] = useState<SOCHuntResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  const executeHunt = async (q: string) => {
    setLoading(true)
    setError(null)
    setSaved(false)
    try {
      const huntQuery: SOCHuntQuery = {
        raw_query: q,
        query_type: parsed?.query_type ?? 'domain',
        filters: parsed?.filters ?? {},
        boolean_expression: parsed?.boolean_expression ?? '',
        time_filter_hours: parsed?.time_filter_hours ?? 168,
        page: 1,
        page_size: 20,
      }
      const res = await socService.executeHunt(huntQuery)
      setResult(res)
    } catch (e: any) {
      setError(e?.response?.data?.detail || e?.message || 'Hunt failed')
    } finally {
      setLoading(false)
    }
  }

  const parseQuery = async () => {
    if (!query.trim()) return
    setError(null)
    try {
      const q = await socService.parseHuntQuery(query.trim())
      setParsed(q)
    } catch (e: any) {
      setError(e?.response?.data?.detail || 'Could not parse query')
    }
  }

  const saveHunt = async () => {
    if (!query.trim()) return
    try {
      await socService.saveHunt(
        `Hunt: ${query.trim().slice(0, 60)}`,
        `Saved hunt for "${query.trim()}"`,
        parsed ?? { raw_query: query.trim(), query_type: 'domain', filters: {}, boolean_expression: '', time_filter_hours: 168, page: 1, page_size: 20 },
        'analyst',
        ['hunting'],
      )
      setSaved(true)
      setTimeout(() => setSaved(false), 2000)
    } catch (e: any) {
      setError(e?.response?.data?.detail || 'Failed to save hunt')
    }
  }

  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
      <PageHeader
        eyebrow="Threat Hunting"
        title="Threat Hunting"
        subtitle="Proactively search the IOC database and scan history for suspicious indicators."
        icon={<ShieldQuestion className="w-5 h-5" />}
      />

      <Tabs defaultValue="search">
        <TabsList>
          <TabsTrigger value="search">Search</TabsTrigger>
          <TabsTrigger value="guide">Query Guide</TabsTrigger>
        </TabsList>

        <TabsContent value="search" className="space-y-4">
          <Card className="p-6">
            <div className="flex flex-col sm:flex-row gap-3 mb-3">
              <div className="flex-1">
                <Input
                  icon={<Search className="w-4 h-4" />}
                  placeholder="Search domain, IP, hash, URL, or use natural language (e.g. 'high severity phishing domains in last 24h')..."
                  value={query}
                  onChange={e => setQuery(e.target.value)}
                  onKeyDown={e => { if (e.key === 'Enter') executeHunt(query) }}
                />
              </div>
              <Button variant="outline" className="gap-2" onClick={parseQuery} disabled={!query.trim()} title="Parse natural language">
                <Wand2 className="w-4 h-4" /> Parse
              </Button>
              <Button className="gap-2" onClick={() => executeHunt(query)} disabled={!query.trim() || loading}>
                <Send className="w-4 h-4" /> {loading ? 'Hunting…' : 'Hunt'}
              </Button>
              <Button variant="ghost" className="gap-2" onClick={saveHunt} disabled={!query.trim()}>
                <Save className="w-4 h-4" /> {saved ? 'Saved ✓' : 'Save'}
              </Button>
            </div>

            {parsed && (
              <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted mb-4 p-3 rounded-xl bg-primary-500/5 border border-primary-500/20">
                <Filter className="w-3.5 h-3.5" />
                <span>Parsed:</span>
                <Badge variant="neutral">type: {parsed.query_type || 'auto'}</Badge>
                <Badge variant="neutral">window: {parsed.time_filter_hours ?? 168}h</Badge>
                {Object.entries(parsed.filters || {}).slice(0, 4).map(([k, v]) => (
                  <Badge key={k} variant="neutral">{k}: {String(v)}</Badge>
                ))}
              </div>
            )}

            {error && (
              <div className="p-3 rounded-xl border border-danger-500/30 bg-danger-500/5 text-danger-300 text-sm flex items-center gap-2 mb-3">
                <AlertTriangle className="w-4 h-4 shrink-0" /> {error}
              </div>
            )}

            {!result && !loading ? (
              <EmptyState
                icon={Search}
                title="Enter a query to begin hunting"
                description="Hunt across scanned domains, IOCs, and threat intelligence for suspicious activity."
              />
            ) : null}

            {result && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center gap-3 text-xs">
                  <Badge variant={result.found > 0 ? 'warning' : 'success'}>{result.found} result{result.found === 1 ? '' : 's'}</Badge>
                  <Badge variant="neutral">{result.execution_time_ms} ms</Badge>
                  {result.notes && <span className="text-text-muted">{result.notes}</span>}
                </div>
                {result.results?.length ? (
                  <div className="overflow-x-auto rounded-xl border border-border/40">
                    <table className="data-table">
                      <thead>
                        <tr><th>Domain / Entity</th><th>Type</th><th>Verdict</th><th>Risk</th><th>Last Seen</th></tr>
                      </thead>
                      <tbody>
                        {result.results.map((r: any, i: number) => (
                          <tr key={i}>
                            <td className="font-mono text-xs">{r.domain || r.entity_name || r.url || r.value || '—'}</td>
                            <td className="text-xs">{r.entity_type || r.ioc_type || r.type || '—'}</td>
                            <td className="text-xs">{r.final_verdict || r.verdict || r.status || '—'}</td>
                            <td className="text-xs">{r.risk_score ?? r.confidence ?? '—'}</td>
                            <td className="text-xs text-text-muted">{r.last_seen ? new Date(r.last_seen).toLocaleString() : (r.submitted_at ? new Date(r.submitted_at).toLocaleString() : '—')}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="text-sm text-text-muted py-4 text-center">No matching indicators found.</p>
                )}
              </div>
            )}
          </Card>
        </TabsContent>

        <TabsContent value="guide">
          <Card className="p-6 space-y-4">
            <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2"><Database className="w-4 h-4 text-primary-400" /> What you can search</h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
              {[
                ['Domains', 'example.com, suspicious-domain.xyz'],
                ['IP addresses', '192.168.1.100 or CIDR ranges'],
                ['File hashes', 'SHA-256 / MD5 hashes'],
                ['URLs', 'https://paypal.com.secure-login.xyz/…'],
                ['Emails', 'attacker@example.com'],
                ['Natural language', 'high severity phishing in last 24h'],
              ].map(([k, v]) => (
                <div key={k} className="p-3 rounded-xl bg-white/[0.03] border border-border/40">
                  <p className="text-xs font-medium text-text-primary mb-1">{k}</p>
                  <p className="text-xs font-mono text-text-muted">{v}</p>
                </div>
              ))}
            </div>
            <p className="text-xs text-text-muted flex items-center gap-2"><Clock className="w-3.5 h-3.5" /> Use the <b>Parse</b> button to convert natural-language queries into structured hunt filters automatically.</p>
          </Card>
        </TabsContent>
      </Tabs>
    </motion.div>
  )
}
