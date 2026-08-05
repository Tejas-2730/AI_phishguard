import { useState } from 'react'
import { FileText, Download, Calendar, FileJson, FileSpreadsheet, FileBarChart, Loader2, CheckCircle2, AlertTriangle, ScanSearch } from 'lucide-react'
import { motion } from 'framer-motion'
import { PageHeader } from '@/components/ui/page-header'
import { Card } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { downloadBlob, socService } from '@/services/socService'

interface ReportDef {
  id: string
  title: string
  description: string
  kind: 'soc' | 'executive' | 'threat' | 'risk-assessment' | 'compliance'
  formats: Array<'pdf' | 'xlsx' | 'csv'>
  periodLabel: string
}

const REPORTS: ReportDef[] = [
  { id: 'soc', title: 'SOC Operational Report', description: 'Cases, alerts, IOCs, risk register and charts over a lookback window.', kind: 'soc', formats: ['pdf', 'xlsx', 'csv'], periodLabel: '168h (1 week)' },
  { id: 'executive', title: 'Executive Security Report', description: 'Board-level KPI summary with verdict and risk-band charts.', kind: 'executive', formats: ['pdf', 'xlsx'], periodLabel: '720h (30 days)' },
  { id: 'threat', title: 'Threat Intelligence Report', description: 'Weekly or monthly threat landscape with the top risk register.', kind: 'threat', formats: ['pdf'], periodLabel: 'weekly / monthly' },
  { id: 'risk', title: 'Domain Risk Assessment', description: 'Portfolio risk distribution and the detailed risk register.', kind: 'risk-assessment', formats: ['pdf'], periodLabel: '168h (1 week)' },
  { id: 'compliance', title: 'Security & Compliance Report', description: 'Audit posture, RBAC, MFA, and security-controls review.', kind: 'compliance', formats: ['pdf'], periodLabel: '720h (30 days)' },
]

export default function ReportsPage() {
  const [active, setActive] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const [analysisId, setAnalysisId] = useState('')
  const [analysisFormat, setAnalysisFormat] = useState<'pdf' | 'csv' | 'json' | 'xlsx'>('pdf')
  const [analysisBusy, setAnalysisBusy] = useState(false)

  const generate = async (def: ReportDef, format: string, params: Record<string, any> = {}) => {
    setActive(def.id)
    setError(null)
    setOk(null)
    try {
      const blob = await socService.downloadReport(def.kind, format as any, params)
      const ext = format === 'xlsx' ? 'xlsx' : format === 'csv' ? 'csv' : 'pdf'
      downloadBlob(blob, `phishguard_${def.kind}_report.${ext}`)
      setOk(`${def.title} generated (${format.toUpperCase()})`)
    } catch (e: any) {
      setError(e?.response?.data?.detail || e?.message || 'Report generation failed')
    } finally {
      setActive(null)
    }
  }

  const generateAnalysis = async () => {
    if (!analysisId.trim()) return
    setAnalysisBusy(true)
    setError(null)
    setOk(null)
    try {
      const blob = await socService.downloadAnalysisReport(analysisId.trim(), analysisFormat)
      downloadBlob(blob, `phishguard_report_${analysisId.trim()}.${analysisFormat === 'json' ? 'json' : analysisFormat}`)
      setOk('Analysis report downloaded')
    } catch (e: any) {
      setError(e?.response?.data?.detail || e?.message || 'Analysis report failed')
    } finally {
      setAnalysisBusy(false)
    }
  }

  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
      <PageHeader
        eyebrow="Reporting"
        title="Security Reports"
        subtitle="Generate professional PDF, Excel, and CSV reports with charts, statistics, and recommendations."
        icon={<FileText className="w-5 h-5" />}
      />

      {error && (
        <div className="p-4 rounded-xl border border-danger-500/30 bg-danger-500/5 text-danger-300 text-sm flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 shrink-0" /> <span>{error}</span>
        </div>
      )}
      {ok && (
        <div className="p-4 rounded-xl border border-success-500/30 bg-success-500/5 text-success-300 text-sm flex items-center gap-3">
          <CheckCircle2 className="w-5 h-5 shrink-0" /> <span>{ok}</span>
        </div>
      )}

      <Tabs defaultValue="enterprise">
        <TabsList>
          <TabsTrigger value="enterprise">Enterprise Reports</TabsTrigger>
          <TabsTrigger value="analysis">Per-Analysis</TabsTrigger>
        </TabsList>

        <TabsContent value="enterprise" className="space-y-3">
          {REPORTS.map(report => (
            <Card key={report.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4 group">
              <div className="flex items-start gap-4 min-w-0">
                <div className="w-10 h-10 rounded-xl bg-primary-500/10 flex items-center justify-center shrink-0">
                  <FileBarChart className="w-5 h-5 text-primary-400" />
                </div>
                <div>
                  <h3 className="text-sm font-medium text-text-primary">{report.title}</h3>
                  <p className="text-sm text-text-muted mt-0.5">{report.description}</p>
                  <div className="flex items-center gap-3 mt-1.5 text-xs text-text-muted">
                    <span className="flex items-center gap-1"><Calendar className="w-3 h-3" />{report.periodLabel}</span>
                    <Badge variant="neutral">{report.kind}</Badge>
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {report.formats.map(fmt => (
                  <Button
                    key={fmt}
                    variant="outline"
                    size="sm"
                    className="gap-2"
                    disabled={active === report.id}
                    onClick={() => generate(report, fmt, report.kind === 'threat' ? { granularity: 'weekly' } : {})}
                  >
                    {active === report.id ? <Loader2 className="w-4 h-4 animate-spin" /> :
                      fmt === 'xlsx' ? <FileSpreadsheet className="w-4 h-4" /> : fmt === 'csv' ? <FileText className="w-4 h-4" /> : <Download className="w-4 h-4" />}
                    {fmt.toUpperCase()}
                  </Button>
                ))}
              </div>
            </Card>
          ))}
        </TabsContent>

        <TabsContent value="analysis">
          <Card className="p-6 space-y-4">
            <div className="flex flex-col sm:flex-row gap-3">
              <div className="flex-1">
                <Input
                  icon={<ScanSearch className="w-4 h-4" />}
                  placeholder="Analysis ID (UUID)"
                  value={analysisId}
                  onChange={e => setAnalysisId(e.target.value)}
                />
              </div>
              <Select value={analysisFormat} onValueChange={setAnalysisFormat as any}>
                <SelectTrigger className="w-36"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="pdf">PDF</SelectItem>
                  <SelectItem value="csv">CSV</SelectItem>
                  <SelectItem value="json">JSON</SelectItem>
                  <SelectItem value="xlsx">Excel</SelectItem>
                </SelectContent>
              </Select>
              <Button className="gap-2" disabled={!analysisId.trim() || analysisBusy} onClick={generateAnalysis}>
                {analysisBusy ? <Loader2 className="w-4 h-4 animate-spin" /> : <FileJson className="w-4 h-4" />}
                Generate
              </Button>
            </div>
            <p className="text-xs text-text-muted">Forensic report for a completed scan: verdict, risk score, model predictions, threat intelligence, and SHAP feature explanations.</p>
          </Card>
        </TabsContent>
      </Tabs>
    </motion.div>
  )
}
