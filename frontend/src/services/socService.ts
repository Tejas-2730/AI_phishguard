import api from './api'
import type {
  SOCIOC, SOCIOCAddRequest, SOCIOCStats, SOCCorrelationResult,
  SOCAlert, SOCAlertCounts,
  SOCCase, SOCCaseStats, SOCHuntQuery, SOCHuntResult,
  SOCDashboard, SOCTimelineEvent,
  SOCGraphExplorerRequest, SOCGraphExplorerResult,
  SOCPlaybook, SOCPlaybookExecution,
  SOCAssistantRequest, SOCAssistantResponse,
  SOCStats, SOCSecurityReport, SOCAuditEntry,
  SOCKnowledgeGraph, SOCAlertList, SOCThreatCategories,
  SOCGeographyPoint, SOCActivityFeedItem, SOCRiskBreakdown,
  SOCSecurityAssistantRequest, SOCSecurityAssistantResponse,
  SOCWebsiteAdvisorRequest, SOCWebsiteAdvisorResponse,
} from '@/types/soc'

// NOTE: the axios instance in ./api already sets baseURL to
// `${VITE_API_URL ?? http://127.0.0.1:8000}/api/v1`, so all paths below
// are relative to `/api/v1` (e.g. `/soc/dashboard` → `/api/v1/soc/dashboard`).

export const socService = {
  // ── Dashboard ────────────────────────────────────────────────────
  async getDashboard(periodHours: number = 24): Promise<SOCDashboard> {
    const res = await api.get<SOCDashboard>('/soc/dashboard', { params: { period_hours: periodHours } })
    return res.data
  },

  async getStats(): Promise<SOCStats> {
    const res = await api.get<SOCStats>('/soc/stats')
    return res.data
  },

  // ── IOC Management ───────────────────────────────────────────────
  async addIoc(data: SOCIOCAddRequest): Promise<SOCIOC> {
    const res = await api.post<SOCIOC>('/soc/iocs', data)
    return res.data
  },

  async searchIocs(params: {
    query?: string, ioc_type?: string, severity?: string,
    min_confidence?: number, page?: number, page_size?: number,
  }): Promise<SOCIOC[]> {
    const res = await api.get<SOCIOC[]>('/soc/iocs', { params })
    return res.data
  },

  async getIoc(id: string): Promise<SOCIOC> {
    const res = await api.get<SOCIOC>(`/soc/iocs/${id}`)
    return res.data
  },

  async deleteIoc(id: string): Promise<void> {
    await api.delete(`/soc/iocs/${id}`)
  },

  async getIocStats(): Promise<SOCIOCStats> {
    const res = await api.get<SOCIOCStats>('/soc/iocs/stats')
    return res.data
  },

  async correlateIocs(domain: string, collectorResults?: Record<string, any>): Promise<SOCCorrelationResult> {
    const res = await api.post<SOCCorrelationResult>('/soc/iocs/correlate', { domain, collector_results: collectorResults || {} })
    return res.data
  },

  // ── Alerts ───────────────────────────────────────────────────────
  async searchAlerts(params: {
    severity?: string, status?: string, search?: string,
    page?: number, page_size?: number,
  }): Promise<SOCAlertList> {
    const res = await api.get<SOCAlertList>('/soc/alerts', { params })
    return res.data
  },

  async getAlert(id: string): Promise<SOCAlert> {
    const res = await api.get<SOCAlert>(`/soc/alerts/${id}`)
    return res.data
  },

  async updateAlert(id: string, data: Partial<{
    title: string, description: string, severity: string,
    priority: string, status: string, confidence: number,
    recommended_action: string, resolved_by: string, resolution_notes: string,
  }>): Promise<SOCAlert> {
    const res = await api.patch<SOCAlert>(`/soc/alerts/${id}`, data)
    return res.data
  },

  async acknowledgeAlert(alertId: string, analyst: string): Promise<SOCAlert> {
    return this.updateAlert(alertId, { status: 'acknowledged', resolved_by: analyst })
  },

  async resolveAlert(alertId: string, analyst: string, notes?: string): Promise<SOCAlert> {
    return this.updateAlert(alertId, { status: 'resolved', resolved_by: analyst, resolution_notes: notes || '' })
  },

  async getAlertCounts(): Promise<SOCAlertCounts> {
    const res = await api.get<SOCAlertCounts>('/soc/alerts/counts')
    return res.data
  },

  // ── Knowledge Graph ──────────────────────────────────────────────
  async getKnowledgeGraph(limit?: number): Promise<SOCKnowledgeGraph> {
    const res = await api.get<SOCKnowledgeGraph>('/soc/graph', { params: { limit } })
    return res.data
  },

  // ── Threat Categories / Geography / Activity ─────────────────────
  async getThreatCategories(): Promise<SOCThreatCategories> {
    const res = await api.get<SOCThreatCategories>('/soc/threat-categories')
    return res.data
  },

  async getGeography(limit?: number): Promise<SOCGeographyPoint[]> {
    const res = await api.get<SOCGeographyPoint[]>('/soc/geography', { params: { limit } })
    return res.data
  },

  async getActivityFeed(limit?: number): Promise<SOCActivityFeedItem[]> {
    const res = await api.get<SOCActivityFeedItem[]>('/soc/activity-feed', { params: { limit } })
    return res.data
  },

  // ── Risk Breakdown ───────────────────────────────────────────────
  async getRiskBreakdown(analysisId: string): Promise<SOCRiskBreakdown> {
    const res = await api.get<SOCRiskBreakdown>(`/analysis/${analysisId}/risk-breakdown`)
    return res.data
  },

  // ── AI Assistant ─────────────────────────────────────────────────
  async askSecurityAssistant(request: SOCSecurityAssistantRequest): Promise<SOCSecurityAssistantResponse> {
    const res = await api.post<SOCSecurityAssistantResponse>('/ai/security-assistant', request)
    return res.data
  },

  async websiteAdvisor(request: SOCWebsiteAdvisorRequest): Promise<SOCWebsiteAdvisorResponse> {
    const res = await api.post<SOCWebsiteAdvisorResponse>('/ai/website-advisor', request)
    return res.data
  },

  // ── Cases ────────────────────────────────────────────────────────
  async createCase(data: {
    title: string, description?: string, priority?: string,
    owner?: string, analysts?: string[], tags?: string[], domains?: string[],
  }): Promise<SOCCase> {
    const res = await api.post<SOCCase>('/soc/cases', data)
    return res.data
  },

  async searchCases(params: {
    status?: string, priority?: string, owner?: string,
    domain?: string, search?: string, page?: number, page_size?: number,
  }): Promise<SOCCase[]> {
    const res = await api.get<SOCCase[]>('/soc/cases', { params })
    return res.data
  },

  async getCase(id: string): Promise<SOCCase> {
    const res = await api.get<SOCCase>(`/soc/cases/${id}`)
    return res.data
  },

  async updateCase(id: string, data: { title?: string, description?: string, priority?: string, status?: string }): Promise<SOCCase> {
    const res = await api.put<SOCCase>(`/soc/cases/${id}`, data)
    return res.data
  },

  async deleteCase(id: string): Promise<void> {
    await api.delete(`/soc/cases/${id}`)
  },

  async changeCaseStatus(caseId: string, newStatus: string, reason?: string): Promise<SOCCase> {
    const res = await api.post<SOCCase>(`/soc/cases/${caseId}/status`, { new_status: newStatus, reason: reason || '' })
    return res.data
  },

  async assignCase(caseId: string, owner: string, analysts?: string[]): Promise<SOCCase> {
    const res = await api.post<SOCCase>(`/soc/cases/${caseId}/assign`, { owner, analysts })
    return res.data
  },

  async addCaseNote(caseId: string, content: string, author?: string, isPrivate?: boolean): Promise<any> {
    const res = await api.post(`/soc/cases/${caseId}/notes`, { content, author: author || '', is_private: isPrivate || false })
    return res.data
  },

  async addCaseTask(caseId: string, title: string, description?: string, assignedTo?: string, priority?: string): Promise<any> {
    const res = await api.post(`/soc/cases/${caseId}/tasks`, { title, description: description || '', assigned_to: assignedTo || '', priority: priority || 'medium' })
    return res.data
  },

  async completeCaseTask(caseId: string, taskId: string): Promise<void> {
    await api.post(`/soc/cases/${caseId}/tasks/${taskId}/complete`)
  },

  async addCaseEvidence(caseId: string, evidenceType: string, value: string, description?: string, source?: string): Promise<any> {
    const res = await api.post(`/soc/cases/${caseId}/evidence`, { evidence_type: evidenceType, value, description: description || '', source: source || '' })
    return res.data
  },

  async getCaseStats(): Promise<SOCCaseStats> {
    const res = await api.get<SOCCaseStats>('/soc/cases/stats')
    return res.data
  },

  // ── Threat Hunting ──────────────────────────────────────────────
  async executeHunt(query: SOCHuntQuery): Promise<SOCHuntResult> {
    const res = await api.post<SOCHuntResult>('/soc/hunt', query)
    return res.data
  },

  async parseHuntQuery(text: string): Promise<SOCHuntQuery> {
    const res = await api.post<SOCHuntQuery>('/soc/hunt/parse', { text })
    return res.data
  },

  async saveHunt(name: string, description: string, query: SOCHuntQuery, createdBy?: string, tags?: string[]): Promise<any> {
    const res = await api.post('/soc/hunt/save', { name, description, query, created_by: createdBy || '', tags: tags || [] })
    return res.data
  },

  // ── Timeline ─────────────────────────────────────────────────────
  async getTimeline(params: {
    event_type?: string, hours_back?: number, min_severity?: string,
    page?: number, page_size?: number,
  }): Promise<SOCTimelineEvent[]> {
    const res = await api.get<SOCTimelineEvent[]>('/soc/timeline', { params })
    return res.data
  },

  async getDomainTimeline(domain: string, hoursBack?: number): Promise<SOCTimelineEvent[]> {
    const res = await api.get<SOCTimelineEvent[]>(`/soc/timeline/${domain}`, { params: { hours_back: hoursBack || 168 } })
    return res.data
  },

  // ── Graph Explorer (SOC legacy) ──────────────────────────────────
  async exploreGraph(request: SOCGraphExplorerRequest): Promise<SOCGraphExplorerResult> {
    const res = await api.post<SOCGraphExplorerResult>('/soc/graph/explore', request)
    return res.data
  },

  // ── Playbooks ────────────────────────────────────────────────────
  async listPlaybooks(trigger?: string): Promise<SOCPlaybook[]> {
    const res = await api.get<SOCPlaybook[]>('/soc/playbooks', { params: { trigger } })
    return res.data
  },

  async executePlaybook(playbookId: string, trigger: string, targetDomain?: string, alertId?: string, caseId?: string): Promise<SOCPlaybookExecution> {
    const res = await api.post<SOCPlaybookExecution>('/soc/playbooks/execute', {
      playbook_id: playbookId, trigger, target_domain: targetDomain || '',
      alert_id: alertId, case_id: caseId, triggered_by: 'analyst',
    })
    return res.data
  },

  // ── AI Assistant (legacy SOC) ────────────────────────────────────
  async askAssistant(request: SOCAssistantRequest): Promise<SOCAssistantResponse> {
    const res = await api.post<SOCAssistantResponse>('/soc/assistant/ask', request)
    return res.data
  },

  // ── Security & Audit ─────────────────────────────────────────────
  async getSecurityReport(): Promise<SOCSecurityReport> {
    const res = await api.get<SOCSecurityReport>('/soc/security')
    return res.data
  },

  async getAuditLog(params?: { limit?: number, action?: string, actor?: string }): Promise<SOCAuditEntry[]> {
    const res = await api.get<SOCAuditEntry[]>('/soc/audit', { params })
    return res.data
  },

  // ── Playback: Process a scan ─────────────────────────────────────
  async processScan(domain: string, collectorResults?: Record<string, any>, verdict?: string, riskScore?: number): Promise<any> {
    const res = await api.post('/soc/scan/process', {
      domain, collector_results: collectorResults || {},
      verdict: verdict || 'unknown', risk_score: riskScore || 0,
    })
    return res.data
  },

  // ── Enterprise reports (Phase 2) ──────────────────────────────────
  /** Download an aggregate report (soc | executive | threat | risk-assessment | compliance). */
  async downloadReport(
    kind: 'soc' | 'executive' | 'threat' | 'risk-assessment' | 'compliance',
    format: 'pdf' | 'xlsx' | 'csv',
    params: Record<string, any> = {},
  ): Promise<Blob> {
    const res = await api.get(`/reports/${kind}`, {
      params: { ...params, format },
      responseType: 'blob',
    })
    return res.data
  },

  /** Download a per-analysis report (pdf | csv | json | xlsx). */
  async downloadAnalysisReport(analysisId: string, format: 'pdf' | 'csv' | 'json' | 'xlsx'): Promise<Blob> {
    const suffix = format === 'pdf' ? '' : `/${format}`
    const res = await api.get(`/reports/${analysisId}${suffix}`, { responseType: 'blob' })
    return res.data
  },
}

/** Trigger a browser download for a Blob returned by the API. */
export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}
