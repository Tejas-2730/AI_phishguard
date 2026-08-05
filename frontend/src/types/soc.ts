// ── SOC Types ──────────────────────────────────────────────────────────────

export interface SOCIOC {
  id: string
  ioc_type: string
  value: string
  normalized_value: string
  confidence: number
  severity: string
  source: string
  first_seen: string
  last_seen: string
  times_observed: number
  related_campaigns: string[]
  related_threat_actors: string[]
  evidence_count: number
  tags: string[]
  description: string
  freshness_hours: number
}

export interface SOCIOCAddRequest {
  ioc_type: string
  value: string
  confidence?: number
  severity?: string
  source?: string
  tags?: string[]
  description?: string
}

export interface SOCIOCStats {
  total_count: number
  type_counts: Record<string, number>
  severity_counts: Record<string, number>
  recent_24h: number
}

export interface SOCCorrelationResult {
  domain: string
  match_count: number
  max_severity: string
  correlation_score: number
  shared_infrastructure: string[]
  related_campaigns: string[]
  related_threat_actors: string[]
  new_insights: string[]
}

export interface SOCAlert {
  id: string
  title: string
  description: string
  priority: string
  severity: string
  source: string
  confidence: number
  domain: string
  ioc_count: number
  campaign_count: number
  actor_count: number
  evidence_count: number
  recommended_action: string
  status: string
  created_at: string
  acknowledged_at: string | null
  resolved_at: string | null
  tags: string[]
  age_hours: number
}

export interface SOCAlertCounts {
  total: number
  by_status: Record<string, number>
  by_priority: Record<string, number>
  by_source: Record<string, number>
  unresolved: number
}

export interface SOCCase {
  id: string
  title: string
  description: string
  priority: string
  status: string
  owner: string
  analysts: string[]
  tags: string[]
  domains: string[]
  ioc_count: number
  threat_actors: string[]
  campaigns: string[]
  note_count: number
  evidence_count: number
  created_at: string
  updated_at: string
  closed_at: string | null
  resolution: string
}

export interface SOCCaseStats {
  total: number
  by_status: Record<string, number>
  by_priority: Record<string, number>
  total_tasks: number
  open_tasks: number
  total_evidence: number
  total_iocs: number
}

export interface SOCHuntQuery {
  raw_query: string
  query_type: string
  filters: Record<string, any>
  boolean_expression: string
  time_filter_hours: number | null
  page: number
  page_size: number
}

export interface SOCHuntResult {
  query_id: string
  found: number
  results: any[]
  total_pages: number
  graph: any | null
  execution_time_ms: number
  notes: string
}

export interface SOCDashboard {
  generated_at?: string
  period_hours?: number
  active_cases: number
  open_alerts: number
  total_iocs: number
  campaigns: number
  total_campaigns?: number
  total_threat_actors?: number
  total_infrastructure?: number
  high_risk_domains?: number
  risk_distribution: Record<string, number>
  severity_distribution?: Record<string, number>
  recent_alerts?: number
  recent_cases?: number
  scans_today?: number
  total_scans?: number
  recent_activity?: SOCActivityFeedItem[]
  system_health?: {
    database: string
    ml_service: string
    threat_intelligence: string
  }
}

// ── Phase 2: Knowledge Graph ────────────────────────────────────────────

export interface SOCGraphNode {
  id: string
  label: string
  type: string // domain | ip | hash | email | threat_actor | malware | campaign | certificate
  properties: Record<string, any>
  risk_score?: number | null
  severity?: string | null
}

export interface SOCGraphEdge {
  source: string
  target: string
  relation: string
  properties?: Record<string, any>
}

export interface SOCKnowledgeGraph {
  nodes: SOCGraphNode[]
  edges: SOCGraphEdge[]
  node_count: number
  edge_count: number
}

// ── Phase 2: Alerts (paginated) ─────────────────────────────────────────

export interface SOCAlertList {
  items: SOCAlert[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface SOCThreatCategories {
  phishing: number
  malware: number
  fraud: number
  spam: number
  total: number
}

export interface SOCGeographyPoint {
  country: string
  count: number
  percentage: number
}

export interface SOCActivityFeedItem {
  id: string
  time: string
  event: string
  type: string
  severity: string
  domain: string
}

export interface SOCRiskFactor {
  name: string
  impact: number
  category?: string
}

export interface SOCRiskBreakdown {
  score: number
  level: string
  factors: SOCRiskFactor[]
  ml_contribution?: number | null
  ti_contribution?: number | null
  heuristic_contribution?: number | null
}

// ── Phase 2: AI Assistant ───────────────────────────────────────────────

export interface SOCSecurityAssistantRequest {
  message: string
  analysis_id?: string
}

export interface SOCSecurityAssistantResponse {
  answer: string
  risk_summary: string
  recommendations: string[]
}

export interface SOCWebsiteAdvisorRequest {
  message: string
  analysis_id?: string
}

export interface SOCWebsiteAdvisorResponse {
  message: string
  confidence: number
  recommendation: string
}

export interface SOCTimelineEvent {
  id: string
  timestamp: string
  event_type: string
  title: string
  description: string
  severity: string
  source: string
  domain: string
  entity_type: string
  entity_name: string
}

export interface SOCGraphExplorerRequest {
  graph_type: string
  center_entity_id?: string
  center_entity_type?: string
  depth?: number
  max_nodes?: number
  layout?: string
  filters?: Record<string, any>
  include_evidence?: boolean
}

export interface SOCGraphExplorerResult {
  query_type: string
  nodes: any[]
  edges: any[]
  node_count: number
  edge_count: number
  execution_time_ms: number
  layout: string
  center_node: string | null
}

export interface SOCPlaybook {
  id: string
  name: string
  description: string
  trigger: string
  step_count: number
  tags: string[]
  enabled: boolean
  version: number
}

export interface SOCPlaybookExecution {
  id: string
  playbook_id: string
  trigger: string
  status: string
  target_domain: string
  progress: string
  error_count: number
  started_at: string
  completed_at: string | null
  duration_seconds: number | null
}

export interface SOCAssistantRequest {
  query_type: string
  domain?: string
  collector_results?: Record<string, any>
  ioc_matches?: any[]
  threat_actor_info?: Record<string, any>
  campaign_info?: string[]
}

export interface SOCAssistantResponse {
  response_type: string
  content: string
  structured_data: Record<string, any> | null
  confidence: number
  evidence_cited: string[]
  generated_at: string
}

export interface SOCStats {
  iocs: number
  ioc_types: Record<string, number>
  ioc_severities: Record<string, number>
  cases: any
  alerts: any
  alert_groups: number
  playbooks: number
  timeline_events: number
  audit_entries: number
  assistant_history: number
}

export interface SOCSecurityReport {
  audit_log_integrity: boolean
  audit_log_count: number
  tamper_alerts: string[]
  total_tamper_alerts: number
  action_counts: Record<string, number>
}

export interface SOCAuditEntry {
  id: string
  timestamp: string
  actor: string
  action: string
  target_type: string
  target_id: string
  details: string
  integrity_hash: string
}
