// â”€â”€â”€ Auth â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export interface User {
  id: string
  email: string
  full_name: string | null
  role: 'USER' | 'ADMIN'
  is_active: boolean
  is_verified: boolean
  roles: string[]
  created_at: string
  last_login_at: string | null
}

export interface CurrentUser {
  id: string
  full_name: string | null
  email: string
  role: 'USER' | 'ADMIN'
  roles: string[]
  created_at: string
}

export interface TokenResponse {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
}

export interface AuthResponse extends TokenResponse {
  user: CurrentUser
}

export interface LoginRequest {
  email: string
  password: string
}

export interface RegisterRequest {
  email: string
  password: string
  confirm_password: string
  full_name?: string
}

export interface ProfileUpdateRequest {
  full_name?: string | null
  email?: string | null
}

export interface ChangePasswordRequest {
  current_password: string
  new_password: string
  confirm_password: string
}

// â”€â”€â”€ Analysis â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export interface AnalyzeURLRequest {
  url: string
  include_threat_intel?: boolean
  include_content?: boolean
}

export interface RiskScore {
  score: number
  band: 'safe' | 'low_risk' | 'medium_risk' | 'high_risk'
  band_label: string
  band_color: string
  ml_contribution: number | null
  ti_contribution: number | null
  heuristic_contribution: number | null
  reasons: string[]
}

export interface ModelPrediction {
  model_name: string
  model_version: string
  verdict: string
  confidence: number
  class_probabilities: Record<string, number> | null
  inference_time_ms: number | null
  available?: boolean
  explanation?: string | null
}

export interface SHAPFeature {
  feature_name: string
  shap_value: number
  abs_shap_value: number
  feature_value: number | null
  rank: number
  importance_percent?: number | null
  explanation?: string | null
}

export interface SHAPFeatureNew {
  feature: string
  value: any
  impact: number
  direction: 'safe' | 'risk'
}

export interface WebsiteInformation {
  original_url: string
  protocol: string | null
  domain: string | null
  root_domain: string | null
  subdomain: string | null
  tld: string | null
  port: number | null
  path: string | null
  query_string: string | null
  fragment: string | null
  https_enabled: boolean
}

export interface IPInformation {
  ipv4: string[]
  ipv6: string[]
  reverse_dns: string | null
  hostname: string | null
}

export interface GeographicLocation {
  country: string | null
  country_code: string | null
  region: string | null
  city: string | null
  latitude: number | null
  longitude: number | null
  timezone: string | null
  isp: string | null
  organization: string | null
  asn: string | null
}

export interface WhoisInformation {
  registrar: string | null
  domain_age_days: number | null
  creation_date: string | null
  updated_date: string | null
  expiration_date: string | null
  registrant_country: string | null
}

export interface SSLCertificate {
  certificate_issuer: string | null
  subject: string | null
  issuer_country?: string | null
  issuer_organization?: string | null
  issuer_common_name?: string | null
  subject_country?: string | null
  subject_organization?: string | null
  subject_common_name?: string | null
  valid_from: string | null
  valid_until: string | null
  days_remaining: number | null
  certificate_valid: boolean
  tls_version: string | null
  validation_error: string | null
}

export interface DNSRecords {
  a: string[]
  aaaa: string[]
  mx: string[]
  ns: string[]
  txt: string[]
  cname: string[]
}

export interface HTTPResponseAnalysis {
  status_code: number | null
  final_url: string | null
  redirect_count: number
  response_time_ms: number | null
  content_type: string | null
  server: string | null
  x_powered_by: string | null
  page_title: string | null
}

export interface SecurityIssue {
  code: string
  title: string
  explanation: string
  severity: string
  recommendation: string
}

export interface SecurityHeaderStatus {
  header: string
  present: boolean
  value: string | null
  severity: string
  description: string
  recommendation: string
}

export interface SecurityAnalysis {
  security_score: number
  risk_level: 'Safe' | 'Low' | 'Medium' | 'High' | 'Critical' | string
  grade: string
  security_headers: SecurityHeaderStatus[]
  issues: SecurityIssue[]
  explanations: string[]
}

export interface URLStatistics {
  url_length: number
  hostname_length: number
  path_length: number
  query_length: number
  dot_count: number
  hyphen_count: number
  digit_count: number
  special_character_count: number
  entropy: number
  subdomain_count: number
}

export interface ThreatIntelSummary {
  overall_verdict: string | null
  threat_count: number
  virustotal_malicious: number | null
  virustotal_suspicious: number | null
  virustotal_harmless: number | null
  virustotal_reputation: number | null
  gsb_unsafe: boolean | null
  gsb_threat_type: string | null
  abuseipdb_confidence: number | null
  abuseipdb_country: string | null
  abuseipdb_is_tor: boolean | null
  phishtank_match: boolean | null
  openphish_match: boolean | null
  sources_queried: number
}
export interface TechnologyDetection {
  frameworks: string[]
  technologies: string[]
  servers: string[]
  cdn: string[]
  analytics: string[]
}

export interface FeatureVector {
  url_length?: number
  hostname_length?: number
  has_https?: number
  subdomain_count?: number
  url_entropy?: number
  domain_age_days?: number
  ssl_is_valid?: number
  ssl_cert_age_days?: number
  form_count?: number
  has_login_form?: number
  vt_malicious_count?: number
  gsb_is_unsafe?: number
  abuseipdb_confidence_score?: number
  [key: string]: number | undefined
}

export interface RiskBreakdownItem {
  reason: string
  score: number
  description: string
}

export interface RiskBreakdownItem {
  reason: string
  score: number
  description: string
}

export interface GlobalFeatureImportance {
  feature_name: string
  importance: number
}

export interface ExplanationAvailability {
  available: boolean
  reason?: string | null
}

export interface AnalysisResult {
  analysis_id: string
  url: string
  status: string
  final_verdict: string | null
  confidence_score: number | null
  risk_score: RiskScore | null
  website_information: WebsiteInformation | null
  ip_information: IPInformation | null
  geographic_location: GeographicLocation | null
  whois: WhoisInformation | null
  ssl_certificate: SSLCertificate | null
  dns_records: DNSRecords | null
  http_response: HTTPResponseAnalysis | null
  security_analysis: SecurityAnalysis | null
  url_statistics: URLStatistics | null
  threat_intel: ThreatIntelSummary | null
  technology_detection: TechnologyDetection | null
  model_predictions: ModelPrediction[]
  top_shap_features: SHAPFeature[]
  shap_features?: SHAPFeatureNew[]
  risk_breakdown?: string[] | RiskBreakdownItem[]
  executive_summary?: string | null
  global_feature_importance?: GlobalFeatureImportance[]
  shap?: ExplanationAvailability
  features: FeatureVector | null
  processing_time_ms: number | null
  is_cached: boolean
  submitted_at: string
  completed_at: string | null
  ensemble_method: string | null

  // Website Trust Intelligence
  overall_trust?: number | null
  overallTrust?: number | null
  security_score?: number | null
  securityScore?: number | null
  shopping_score?: number | null
  shoppingScore?: number | null
  privacy_score?: number | null
  privacyScore?: number | null
  business_score?: number | null
  businessScore?: number | null
  community_score?: number | null
  communityScore?: number | null
  review_summary?: any
  reviewSummary?: any
  recommendations?: string[]
  warnings?: string[]
  trust_breakdown?: any
  trustBreakdown?: any
  category?: string
  privacy_grade?: string
  privacyGrade?: string
  brand_impersonation?: any
  brandImpersonation?: any
  buying_recommendation?: string
  buyingRecommendation?: string
  transparency_score?: number
  transparencyScore?: number
  riskBreakdown?: string[]
  technology_stack?: any
  technologyStack?: any
  popularity?: any
  business_profile?: any
  businessProfile?: any

  // AI Website Intelligence Modules
  understanding?: any
  buying_advisor?: any
  fake_store?: any
  scam_patterns?: any
  content_analysis?: any
  contact_verification?: any
  product_analysis?: any
  confidence_engine?: any
  trust_timeline?: any

  // Phase 1: Evidence Engine & Multi-Layer Trust
  evidence?: EvidenceItem[]
  evidence_confidence?: string
  security_grade?: string
  overall_risk_score?: number
  popularity_score?: number
  threat_intel_score?: number
  ai_prediction_score?: number
  trust_evaluation?: TrustEvaluation

  // Phase 3: Reputation Engine Fields
  trust_score?: number
  risk_score_value?: number
  confidence_score_value?: number
  trust_caps?: TrustCap[]
  trust_floors?: TrustFloor[]
  positive_factors?: string[]
  negative_factors?: string[]
  score_breakdown?: string[]
  trust_summary?: string
  shopping_decision?: ShoppingDecision
  enhanced_shopping_recommendation?: string
  known_trusted_domain?: boolean
  known_brand?: string | null
  trust_level?: string
  trust_cap_signals?: Record<string, any>
}

export interface TrustCap {
  condition: string
  capped_from: number
  capped_to: number
  reason: string
  penalty: number
}

export interface TrustFloor {
  condition: string
  floored_from: number
  floored_to: number
  reason: string
  bonus: number
}

export interface ShoppingDecision {
  shopping_recommendation: string
  recommendation_label: string
  is_shopping_site: boolean
  positive_factors: string[]
  negative_factors: string[]
  warnings: string[]
  reasoning: string
  safe_to_buy: boolean
  safe_to_enter_card: boolean
}

export interface EvidenceItem {
  description: string
  severity: 'positive' | 'negative' | 'neutral' | 'unavailable'
  source: string
  category: string
  confidence: number
  timestamp: string
  recommendation?: string | null
  detail?: Record<string, any> | null
}

export interface TrustCategoryResult {
  category: string
  score: number
  confidence: 'high' | 'medium' | 'low' | 'unavailable'
  reasoning: string
  weight: number
  contribution: number
  evidence_count: number
  evidence: EvidenceItem[]
}

export interface TrustEvaluation {
  overall_trust_score: number
  overall_risk_score: number
  evidence_confidence: 'high' | 'medium' | 'low'
  privacy_grade: string
  security_grade: string
  shopping_recommendation: string
  executive_summary: string
  categories: TrustCategoryResult[]
  evidence: EvidenceItem[]
  total_evidence_items: number
}

export interface AnalysisSummary {
  analysis_id: string
  url: string
  final_verdict: string | null
  confidence_score: number | null
  risk_score: number | null
  risk_band: string | null
  submitted_at: string
  processing_time_ms: number | null
}

// â”€â”€â”€ Dashboard â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export interface DashboardStats {
  total_scans: number
  phishing_detected: number
  legitimate_detected: number
  avg_risk_score: number
  scans_today: number
  detection_rate: number
  avg_processing_time_ms?: number
  scans_this_week?: number
  top_phishing_features?: Array<{ feature: string; count: number }>
  recent_scans: Array<{
    analysis_id: string
    url: string
    final_verdict: string
    risk_score: number
    submitted_at: string
  }>
}

export interface TrendPoint {
  date: string
  total: number
  phishing: number
  legitimate: number
}

export interface DashboardTrends {
  daily_trends: TrendPoint[]
  verdict_distribution: Record<string, number>
  risk_band_distribution: Record<string, number>
  top_tlds: Array<{ tld: string; count: number }>
  top_domains: Array<{ domain: string; count: number }>
  top_countries: Array<{ country: string; count: number }>
  threat_types: Array<{ threat_type: string; count: number }>
}

// â”€â”€â”€ Pagination â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export interface PaginatedResponse<T> {
  items: T[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

// â”€â”€â”€ Admin â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export interface AdminUserUpdate {
  is_active?: boolean
  is_verified?: boolean
  role?: string
}

export interface ModelVersion {
  model_name: string
  version: string
  is_active: boolean
  accuracy: number | null
  roc_auc: number | null
  trained_at: string | null
  file_path: string | null
}

export interface SystemHealth {
  status: string
  database: string
  redis: string
  models_loaded: string[]
  version: string
  uptime_seconds: number
}

// â”€â”€â”€ SHAP â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export interface SHAPAnalysis {
  analysis_id: string
  model_name: string
  explanation_type: string
  base_value: number | null
  top_features: SHAPFeature[]
  shap_features: SHAPFeatureNew[]
  plot_url: string | null
  created_at: string | null
}

// â”€â”€â”€ Common â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export type VerdictType = 'phishing' | 'legitimate' | 'suspicious' | 'unknown'

export interface ApiError {
  detail: string
  error_code?: string
}


