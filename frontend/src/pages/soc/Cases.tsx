import { useCallback, useEffect, useState } from 'react'
import { FileText, Plus, Search, User, Tag, ChevronRight, RefreshCw, ShieldAlert, ListChecks, Paperclip, X, CheckCircle2, Clock } from 'lucide-react'
import { motion } from 'framer-motion'
import { PageHeader } from '@/components/ui/page-header'
import { Card } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { SecurityCard } from '@/components/ui/security-card'
import { socService } from '@/services/socService'
import type { SOCCase } from '@/types/soc'
import { cn } from '@/lib/utils'

const priorityColors: Record<string, string> = { critical: 'danger', high: 'warning', medium: 'info', low: 'success' }
const statusColors: Record<string, string> = { open: 'danger', in_progress: 'warning', review: 'info', closed: 'success', cancelled: 'neutral' }

export default function CasesPage() {
  const [cases, setCases] = useState<{ items: SOCCase[]; total: number } | null>(null)
  const [stats, setStats] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [status, setStatus] = useState('all')
  const [priority, setPriority] = useState('all')
  const [createOpen, setCreateOpen] = useState(false)
  const [selected, setSelected] = useState<SOCCase | null>(null)
  const [saving, setSaving] = useState(false)

  const load = useCallback(() => {
    setLoading(true)
    setError(null)
    Promise.all([
      socService.searchCases({
        status: status === 'all' ? undefined : status,
        priority: priority === 'all' ? undefined : priority,
        search: search || undefined,
        page: 1,
        page_size: 50,
      }),
      socService.getCaseStats(),
    ])
      .then(([caseData, statData]) => {
        setCases({ items: Array.isArray(caseData) ? caseData : (caseData as any).items ?? [], total: (caseData as any).total ?? (Array.isArray(caseData) ? caseData.length : 0) })
        setStats(statData)
      })
      .catch((err: any) => setError(err?.response?.data?.detail || err?.message || 'Failed to load cases'))
      .finally(() => setLoading(false))
  }, [status, priority, search])

  useEffect(() => {
    const t = setTimeout(load, 300)
    return () => clearTimeout(t)
  }, [load])

  const createCase = async (title: string, description: string, prio: string) => {
    setSaving(true)
    try {
      await socService.createCase({ title, description, priority: prio })
      setCreateOpen(false)
      load()
    } catch (e: any) {
      setError(e?.response?.data?.detail || 'Failed to create case')
    } finally {
      setSaving(false)
    }
  }

  const changeStatus = async (caseId: string, newStatus: string) => {
    try {
      await socService.changeCaseStatus(caseId, newStatus)
      setSelected(null)
      load()
    } catch (e: any) {
      setError(e?.response?.data?.detail || 'Failed to update status')
    }
  }

  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
      <PageHeader
        eyebrow="SOC Operations"
        title="Incident Cases"
        subtitle="Incident case management, assignment, and tracking."
        icon={<FileText className="w-5 h-5" />}
        actions={
          <div className="flex items-center gap-2">
            <Input icon={<Search className="w-4 h-4" />} placeholder="Search cases..." value={search} onChange={e => setSearch(e.target.value)} className="w-44 sm:w-52" />
            <Select value={status} onValueChange={setStatus}>
              <SelectTrigger className="w-32"><SelectValue placeholder="Status" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Statuses</SelectItem>
                <SelectItem value="open">Open</SelectItem>
                <SelectItem value="in_progress">In Progress</SelectItem>
                <SelectItem value="review">Review</SelectItem>
                <SelectItem value="closed">Closed</SelectItem>
                <SelectItem value="cancelled">Cancelled</SelectItem>
              </SelectContent>
            </Select>
            <Select value={priority} onValueChange={setPriority}>
              <SelectTrigger className="w-28"><SelectValue placeholder="Priority" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="low">Low</SelectItem>
              </SelectContent>
            </Select>
            <Button className="gap-2" onClick={() => setCreateOpen(true)}><Plus className="w-4 h-4" /> New Case</Button>
            <Button variant="outline" size="icon-sm" onClick={load} disabled={loading} aria-label="Refresh"><RefreshCw className={cn('w-4 h-4', loading && 'animate-spin')} /></Button>
          </div>
        }
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <SecurityCard title="Total Cases" value={stats?.total ?? 0} icon={<FileText className="w-5 h-5" />} loading={loading} animateValue />
        <SecurityCard title="Open" value={stats?.by_status?.open ?? 0} icon={<Clock className="w-5 h-5" />} tone="danger" loading={loading} animateValue />
        <SecurityCard title="In Progress" value={stats?.by_status?.in_progress ?? 0} icon={<ListChecks className="w-5 h-5" />} tone="warning" loading={loading} animateValue />
        <SecurityCard title="Open Tasks" value={stats?.open_tasks ?? 0} icon={<CheckCircle2 className="w-5 h-5" />} tone="success" loading={loading} animateValue />
      </div>

      {error && (
        <div className="p-4 rounded-xl border border-danger-500/30 bg-danger-500/5 text-danger-300 text-sm flex items-center gap-3">
          <ShieldAlert className="w-5 h-5 shrink-0" />
          <span>{error}</span>
          <Button variant="ghost" size="sm" onClick={load} className="ml-auto">Retry</Button>
        </div>
      )}

      {loading && !cases ? (
        <div className="space-y-3">{[...Array(4)].map((_, i) => <div key={i} className="skeleton h-20 rounded-xl" />)}</div>
      ) : !cases?.items?.length ? (
        <EmptyState
          icon={search || status !== 'all' || priority !== 'all' ? Search : FileText}
          title={search || status !== 'all' || priority !== 'all' ? 'No matching cases' : 'No cases yet'}
          description={search || status !== 'all' || priority !== 'all'
            ? 'No cases match your filters.'
            : 'Create your first incident case to start tracking investigations.'}
          action={search || status !== 'all' || priority !== 'all' ? undefined : { label: 'New Case', onClick: () => setCreateOpen(true) }}
        />
      ) : (
        <div className="space-y-3">
          {cases.items.map(c => (
            <Card key={c.id} hover className="p-4 flex items-center justify-between group cursor-pointer" onClick={() => setSelected(c)}>
              <div className="flex items-center gap-4 min-w-0">
                <div className="flex items-center justify-center w-10 h-10 rounded-xl bg-primary-500/10 shrink-0">
                  <FileText className="w-5 h-5 text-primary-400" />
                </div>
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-sm font-medium text-text-primary truncate">{c.title}</span>
                    <Badge variant={priorityColors[c.priority] as any}>{c.priority}</Badge>
                    <Badge variant={statusColors[c.status] as any} dot>{c.status.replace('_', ' ')}</Badge>
                  </div>
                  <div className="flex items-center gap-3 mt-1 text-xs text-text-muted flex-wrap">
                    <span className="flex items-center gap-1"><User className="w-3 h-3" />{c.owner || 'Unassigned'}</span>
                    <span>{new Date(c.created_at).toLocaleDateString()}</span>
                    <span>{c.ioc_count ?? 0} IOCs</span>
                    <span className="flex items-center gap-1"><Paperclip className="w-3 h-3" />{c.evidence_count ?? 0}</span>
                    {c.tags?.map(t => (
                      <span key={t} className="flex items-center gap-1 text-primary-400"><Tag className="w-3 h-3" />{t}</span>
                    ))}
                  </div>
                </div>
              </div>
              <ChevronRight className="w-4 h-4 text-text-muted opacity-0 group-hover:opacity-100 transition-opacity shrink-0" />
            </Card>
          ))}
          <p className="text-xs text-text-muted text-center">{cases.total} case(s)</p>
        </div>
      )}

      {/* Create case dialog */}
      <CreateCaseDialog open={createOpen} onClose={() => setCreateOpen(false)} saving={saving} onSubmit={createCase} />

      {/* Case detail drawer */}
      {selected && (
        <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex justify-end" onClick={() => setSelected(null)}>
          <motion.div
            initial={{ x: '100%' }} animate={{ x: 0 }} exit={{ x: '100%' }}
            transition={{ type: 'spring', damping: 28, stiffness: 260 }}
            className="w-full max-w-lg bg-surface-secondary border-l border-border p-6 space-y-5 overflow-y-auto"
            onClick={e => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2 mb-2">
                  <Badge variant={priorityColors[selected.priority] as any}>{selected.priority}</Badge>
                  <Badge variant={statusColors[selected.status] as any} dot>{selected.status.replace('_', ' ')}</Badge>
                </div>
                <h2 className="text-lg font-bold text-text-primary leading-tight">{selected.title}</h2>
                <p className="text-xs text-text-muted mt-1">{selected.id}</p>
              </div>
              <Button variant="ghost" size="icon-sm" onClick={() => setSelected(null)} aria-label="Close"><X className="w-4 h-4" /></Button>
            </div>

            <p className="text-sm text-text-secondary leading-relaxed">{selected.description || 'No description.'}</p>

            <div className="grid grid-cols-2 gap-3 text-sm">
              <div className="p-3 rounded-xl bg-white/[0.03] border border-border/40">
                <p className="text-xs text-text-muted mb-1">Owner</p>
                <p className="font-semibold text-text-primary">{selected.owner || 'Unassigned'}</p>
              </div>
              <div className="p-3 rounded-xl bg-white/[0.03] border border-border/40">
                <p className="text-xs text-text-muted mb-1">Analysts</p>
                <p className="font-semibold text-text-primary text-xs">{selected.analysts?.length ? selected.analysts.join(', ') : '—'}</p>
              </div>
              {selected.domains?.length ? (
                <div className="col-span-2 p-3 rounded-xl bg-white/[0.03] border border-border/40">
                  <p className="text-xs text-text-muted mb-1">Domains</p>
                  <div className="flex flex-wrap gap-1.5">{selected.domains.map(d => <span key={d} className="font-mono text-xs text-primary-400 bg-primary-500/10 rounded-md px-2 py-0.5">{d}</span>)}</div>
                </div>
              ) : null}
            </div>

            {selected.resolution && (
              <div className="p-3 rounded-xl bg-success-500/5 border border-success-500/20">
                <p className="text-xs font-semibold text-success-400 uppercase tracking-wider mb-1">Resolution</p>
                <p className="text-sm text-text-secondary">{selected.resolution}</p>
              </div>
            )}

            <div className="flex flex-wrap gap-2 pt-2 border-t border-border/30">
              {selected.status !== 'closed' && selected.status !== 'cancelled' && (
                <>
                  {selected.status === 'open' && (
                    <Button size="sm" className="gap-2" onClick={() => changeStatus(selected.id, 'in_progress')}><Clock className="w-4 h-4" /> Start</Button>
                  )}
                  <Button size="sm" variant="success" className="gap-2" onClick={() => changeStatus(selected.id, 'closed')}><CheckCircle2 className="w-4 h-4" /> Close Case</Button>
                  <Button size="sm" variant="outline" onClick={() => changeStatus(selected.id, 'cancelled')}>Cancel</Button>
                </>
              )}
            </div>
          </motion.div>
        </div>
      )}
    </motion.div>
  )
}

function CreateCaseDialog({ open, onClose, saving, onSubmit }: {
  open: boolean
  onClose: () => void
  saving: boolean
  onSubmit: (title: string, description: string, priority: string) => void
}) {
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [priority, setPriority] = useState('medium')

  return (
    <Dialog open={open} onOpenChange={o => !o && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>New Incident Case</DialogTitle>
          <DialogDescription>Create a case to track an investigation, associated domains, and evidence.</DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <Input placeholder="Case title (e.g. Phishing campaign — PayPal)" value={title} onChange={e => setTitle(e.target.value)} />
          <textarea
            className="w-full min-h-[90px] rounded-xl border border-border bg-surface-card/40 px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:ring-2 focus:ring-primary-500/40"
            placeholder="Description"
            value={description}
            onChange={e => setDescription(e.target.value)}
          />
          <Select value={priority} onValueChange={setPriority}>
            <SelectTrigger className="w-full"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="critical">Critical</SelectItem>
              <SelectItem value="high">High</SelectItem>
              <SelectItem value="medium">Medium</SelectItem>
              <SelectItem value="low">Low</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>Cancel</Button>
          <Button disabled={!title.trim() || saving} onClick={() => onSubmit(title.trim(), description.trim(), priority)}>
            {saving ? 'Creating…' : 'Create Case'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
