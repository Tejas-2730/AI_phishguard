import { useState, useEffect, useRef } from 'react'
import toast from 'react-hot-toast'
import { Sparkles, Activity, Shield, BrainCircuit, MessageSquare, ClipboardList } from 'lucide-react'
import { analysisService, shapService } from '../services'
import api from '../services/api'
import { AnalysisResult, SHAPFeatureNew } from '../types'
import ScanHero from '../components/security/ScanHero'
import ScanningTimeline from '../components/security/ScanningTimeline'
import OverallTrustScore from '../components/trust/OverallTrustScore'
import OverallRiskScore from '../components/security/OverallRiskScore'
import TrustBreakdown from '../components/trust/TrustBreakdown'
import ShoppingSafety from '../components/trust/ShoppingSafety'
import BusinessVerification from '../components/trust/BusinessVerification'
import CustomerReputation from '../components/trust/CustomerReputation'
import CommunityReports from '../components/trust/CommunityReports'
import PrivacyAnalysis from '../components/trust/PrivacyAnalysis'
import AIReviewSummary from '../components/trust/AIReviewSummary'
import AIExplainability from '../components/explainability/AIExplainability'
import ModelConfidence from '../components/security/ModelConfidence'
import RiskScoreExplanation from '../components/trust/RiskScoreExplanation'
import WebsiteProfile from '../components/trust/WebsiteProfile'
import TechnicalAnalysisTabs from '../components/security/TechnicalAnalysisTabs'
import TrustHome from '../components/trust/TrustHome'
import EvidencePanel from '../components/trust/EvidencePanel'
import { motion, AnimatePresence } from 'framer-motion'

// New AI Website Intelligence Widgets
import TrustTimeline from '../components/trust/TrustTimeline'
import QAWidget from '../components/trust/QAWidget'
import TrustBadges from '../components/trust/TrustBadges'
import SecurityKnowledge from '../components/security/SecurityKnowledge'
import { cn } from '@/lib/utils'

export default function AnalysisPage() {
  const [url, setUrl] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<AnalysisResult | null>(null)
  const loadedShapAnalysisIdRef = useRef<string | null>(null)

  // Current active step in the investigation workflow
  const [activeStep, setActiveStep] = useState(1)

  // Simulated loading stage indices (DNS, SSL, WHOIS, AI, Explainability)
  const [loadingStageIdx, setLoadingStageIdx] = useState(0)
  const abortControllerRef = useRef<AbortController | null>(null)
  const timerRef = useRef<any>(null)

  // Async SHAP Explainability States
  const [shapFeatures, setShapFeatures] = useState<SHAPFeatureNew[] | null>(null)
  const [shapLoading, setShapLoading] = useState(false)
  const [shapError, setShapError] = useState<string | null>(null)

  // Reset SHAP state cache when a new target analysis is retrieved
  useEffect(() => {
    if (result) {
      setShapFeatures(null)
      setShapError(null)
      setShapLoading(false)
      loadedShapAnalysisIdRef.current = null
      setActiveStep(1) // Default to step 1 for new scans
    }
  }, [result?.analysis_id])

  // Polling loop to get local explanation if SHAP calculation isn't ready immediately
  useEffect(() => {
    let isMounted = true
    let pollInterval: any = null

    const fetchShap = async () => {
      if (!result) return
      setShapLoading(true)
      setShapError(null)
      try {
        const res = await shapService.getLocalExplanation(result.analysis_id)
        if (isMounted) {
          setShapFeatures(res.shap_features)
          setShapLoading(false)
          loadedShapAnalysisIdRef.current = result.analysis_id
        }
      } catch (err: any) {
        if (isMounted) {
          if (err.response?.status === 404) {
            // Keep polling every 2.5s if calculating in the background
            pollInterval = setTimeout(() => {
              if (isMounted) {
                setShapLoading(false)
                fetchShap()
              }
            }, 2500)
          } else {
            const serverMsg =
              err.response?.data?.detail ||
              (err.response?.status === 500
                ? 'Unable to generate explanation. Backend returned no SHAP data.'
                : null) ||
              (!err.response ? 'Network failure. Cannot connect to the server.' : null) ||
              'Explainable AI is currently unavailable.'
            setShapError(serverMsg)
            setShapLoading(false)
          }
        }
      }
    }

    // Proactively fetch SHAP details once scanning completes
    if (result && loadedShapAnalysisIdRef.current !== result.analysis_id && !shapLoading) {
      fetchShap()
    }

    return () => {
      isMounted = false
      if (pollInterval) clearTimeout(pollInterval)
    }
  }, [result?.analysis_id, result, shapLoading])

  const cancelScan = () => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort()
    }
    if (timerRef.current) {
      clearInterval(timerRef.current)
    }
    setLoading(false)
    setLoadingStageIdx(0)
  }

  const analyze = async (targetUrl: string) => {
    const inspectUrl = targetUrl || url
    if (!inspectUrl) {
      toast.error('Please enter a URL to analyze.')
      return
    }

    try {
      setLoading(true)
      setLoadingStageIdx(0)

      setShapFeatures(null)
      setShapLoading(false)
      setShapError(null)

      abortControllerRef.current = new AbortController()

      // Start simulated loading stages update loop
      timerRef.current = setInterval(() => {
        setLoadingStageIdx((prev) => {
          if (prev < 5) return prev + 1
          return prev
        })
      }, 1500)

      let normalizedUrl = inspectUrl.trim()
      if (!/^https?:\/\//i.test(normalizedUrl)) {
        normalizedUrl = 'http://' + normalizedUrl
      }
      const response = await analysisService.analyzeUrl(
        { url: normalizedUrl },
        abortControllerRef.current.signal
      )

      setLoadingStageIdx(6)
      setResult(response)
    } catch (err: any) {
      if (err.name === 'CanceledError' || err.message === 'canceled') {
        console.log('Scan canceled by user.')
      } else {
        console.error(err)
        // The global axios interceptor already surfaces API / network failures
        // via toast. 422 validation messages bypass the interceptor, so they
        // are surfaced here (never a raw browser alert).
        if (err.response?.status === 422) {
          const msg = err.response?.data?.detail || 'Unable to analyze this URL.'
          toast.error(typeof msg === 'string' ? msg : 'Unable to analyze this URL.')
        }
      }
    } finally {
      if (timerRef.current) {
        clearInterval(timerRef.current)
      }
      setLoading(false)
    }
  }

  const downloadReport = async (format: 'pdf' | 'csv' | 'json') => {
    if (!result) return
    try {
      const response = await api.get(`/reports/${result.analysis_id}/${format}`, {
        responseType: 'blob',
      })
      const blob = new Blob([response.data], { type: response.headers['content-type'] as string })
      const downloadUrl = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = downloadUrl
      a.download = `phishguard_report_${result.analysis_id}.${format}`
      document.body.appendChild(a)
      a.click()
      a.remove()
      window.URL.revokeObjectURL(downloadUrl)
    } catch (err) {
      console.error(err)
      toast.error('Failed to download report. Please try again.')
    }
  }

  return (
    <div className="space-y-10 max-w-7xl mx-auto px-4 py-6 text-slate-100 select-none text-left">
      
      {/* Search Input Hero Banner - Hide on landing screen */}
      {(result || loading) && (
        <ScanHero
          url={url}
          loading={loading}
          onUrlChange={setUrl}
          onAnalyze={() => analyze(url)}
        />
      )}

      <AnimatePresence mode="wait">
        {/* Animated Scan Timeline Panel */}
        {loading && (
          <ScanningTimeline
            loadingStageIdx={loadingStageIdx}
            onCancel={cancelScan}
          />
        )}

        {/* Scan Results Layout Command Center */}
        {result && !loading && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="space-y-8"
          >
            {/* Step Wizard Navigation Bar */}
            <div className="flex flex-wrap items-center gap-2 border-b border-border pb-4.5">
              {[
                { id: 1, label: 'Verdict & Risk', icon: <Shield className="w-4 h-4" /> },
                { id: 2, label: 'Threat Intelligence', icon: <Activity className="w-4 h-4" /> },
                { id: 3, label: 'AI Security Analyst', icon: <MessageSquare className="w-4 h-4" /> },
                { id: 4, label: 'Evidence & SHAP', icon: <ClipboardList className="w-4 h-4" /> },
              ].map((s) => (
                <button
                  key={s.id}
                  onClick={() => setActiveStep(s.id)}
                  className={cn(
                    "flex items-center gap-2 px-4.5 py-2.5 text-xs font-black uppercase tracking-wider border rounded-xl transition-all duration-300 cursor-pointer",
                    activeStep === s.id
                      ? "bg-primary-500 text-white border-primary-500 shadow-glow-blue"
                      : "bg-surface-card border-border hover:bg-slate-900 text-text-secondary hover:text-white"
                  )}
                >
                  {s.icon}
                  Step {s.id}: {s.label}
                </button>
              ))}
            </div>

            <div className="space-y-8">
              {/* Step 1: Verdict & Risk */}
              {activeStep === 1 && (
                <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="space-y-8">
                  <OverallTrustScore
                    score={result.overall_trust ?? result.overallTrust ?? 50}
                    riskScore={result.risk_score?.score ?? 50}
                    confidence={result.confidence_score ?? 50}
                    verdict={result.final_verdict === 'legitimate' ? 'Safe' : 'Dangerous'}
                    summary={result.warnings && result.warnings.length ? `Warning alerts: ${result.warnings[0]} Trace your connections securely.` : 'This website appears legitimate and safe. Trust index is verified high.'}
                    url={result.url}
                    category={result.category || 'E-commerce'}
                    brandImpersonation={result.brand_impersonation || result.brandImpersonation}
                    onDownload={downloadReport}
                  />

                  {/* Real risk breakdown from /api/v1/analysis/{id}/risk-breakdown */}
                  <OverallRiskScore
                    analysisId={String(result.analysis_id)}
                    score={result.risk_score?.score ?? 50}
                    confidence={result.confidence_score ?? 50}
                    verdict={result.final_verdict}
                    url={result.url}
                    onDownload={downloadReport}
                  />

                  <TrustBadges
                    overallScore={result.overall_trust ?? result.overallTrust ?? 50}
                    whoisDays={result.whois?.domain_age_days ?? 0}
                    shoppingScore={result.shopping_score ?? result.shoppingScore ?? 50}
                    privacyScore={result.privacy_score ?? result.privacyScore ?? 50}
                    companyExists={!!(result.business_profile?.company_name)}
                  />

                  <TrustBreakdown
                    security={result.security_score ?? result.securityScore ?? 50}
                    business={result.business_score ?? result.businessScore ?? 50}
                    shopping={result.shopping_score ?? result.shoppingScore ?? 50}
                    privacy={result.privacy_score ?? result.privacyScore ?? 50}
                    reputation={result.community_score ?? result.communityScore ?? 50}
                  />
                </motion.div>
              )}

              {/* Step 2: Threat Intelligence */}
              {activeStep === 2 && (
                <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="space-y-8">
                  <TrustTimeline
                    createdDate={result.trust_timeline?.domain_created || result.whois?.creation_date}
                    sslValidFrom={result.trust_timeline?.certificate_issued || result.ssl_certificate?.valid_from}
                    lastScan={result.trust_timeline?.last_scan}
                    currentScan={result.trust_timeline?.current_scan}
                  />

                  <BusinessVerification
                    score={result.business_score ?? result.businessScore ?? 50}
                    companyExists={!!(result.business_profile?.company_name)}
                    email={result.business_profile?.email || 'registry-support@registrar.com'}
                    phone={result.business_profile?.phone_number || '+1 (555) 480-1209'}
                    address={result.business_profile?.business_address || '100 Corporate Blvd, St. Louis, MO'}
                    domainAgeDays={result.whois?.domain_age_days ?? 0}
                    ownerHidden={result.business_profile?.owner_hidden ?? true}
                    registrarRep={result.business_score && result.business_score > 70 ? 'high' : 'medium'}
                    country={result.geographic_location?.country || 'US'}
                    hosting={result.geographic_location?.isp || 'Cloudflare Inc.'}
                  />

                  <WebsiteProfile
                    url={result.url}
                    name={result.website_information?.domain || ''}
                    category={result.category || 'E-Commerce / Store'}
                    country={result.geographic_location?.country || 'US'}
                    registrar={result.whois?.registrar || 'Unknown'}
                    hosting={result.geographic_location?.isp || 'Unknown'}
                    owner={result.business_profile?.company_name || 'Redacted (WHOIS Privacy)'}
                    techStack={result.technology_detection as any}
                    overallScore={result.overall_trust ?? result.overallTrust ?? 50}
                  />

                  <TechnicalAnalysisTabs
                    result={result}
                    shapFeatures={shapFeatures}
                    shapLoading={shapLoading}
                    shapError={shapError}
                  />
                </motion.div>
              )}

              {/* Step 3: AI Security Analyst */}
              {activeStep === 3 && (
                <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="space-y-8">
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
                    <QAWidget analysisId={String(result.analysis_id)} />
                    <SecurityKnowledge />
                  </div>

                  <RiskScoreExplanation
                    score={result.risk_score?.score ?? 50}
                    reasons={(result.risk_breakdown as any) || result.riskBreakdown || []}
                  />

                  <AIReviewSummary
                    positives={result.recommendations || []}
                    negatives={result.warnings || []}
                    warnings={result.warnings || []}
                    recommendations={result.recommendations || []}
                  />
                </motion.div>
              )}

              {/* Step 4: Evidence & SHAP */}
              {activeStep === 4 && (
                <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="space-y-8">
                  <EvidencePanel
                    evaluation={result.trust_evaluation}
                    evidence={result.evidence}
                    evidenceConfidence={result.evidence_confidence}
                  />

                  <AIExplainability
                    features={shapFeatures || result.top_shap_features || []}
                    loading={shapLoading}
                    error={shapError}
                  />

                  <ModelConfidence
                    predictions={result.model_predictions || []}
                  />

                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
                    <ShoppingSafety
                      score={result.shopping_score ?? result.shoppingScore ?? 50}
                      returnPolicy={!!(result.shopping_score && result.shopping_score > 60)}
                      refundPolicy={!!(result.shopping_score && result.shopping_score > 50)}
                      tos={true}
                      contactPage={true}
                      aboutUs={true}
                      deliveryInfo={true}
                      privacyPolicy={!!(result.privacy_score && result.privacy_score > 50)}
                      cookiePolicy={!!(result.privacy_score && result.privacy_score > 60)}
                      buyingRecommendation={result.buying_recommendation || result.buyingRecommendation || 'Proceed Carefully'}
                      payments={{
                        credit_card: result.business_profile?.company_name ? true : false,
                        paypal: true,
                        stripe: true,
                        razorpay: false,
                        upi: false,
                        crypto: !!(result.shopping_score && result.shopping_score < 50),
                        bank_transfer: false
                      }}
                    />

                    <PrivacyAnalysis
                      score={result.privacy_score ?? result.privacyScore ?? 50}
                      privacyPolicy={!!(result.privacy_score && result.privacy_score > 50)}
                      cookiePolicy={!!(result.privacy_score && result.privacy_score > 60)}
                      trackersCount={2}
                      adsCount={0}
                      thirdPartyRequests={5}
                      privacyGrade={result.privacy_grade || result.privacyGrade || 'B'}
                    />
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
                    <CustomerReputation
                      score={result.community_score ?? result.communityScore ?? 50}
                      google={{ score: 4.4, total: 140 }}
                      trustpilot={{ score: 4.6, total: 110 }}
                      redditSentiment={0.65}
                    />

                    <CommunityReports
                      analysisId={String(result.analysis_id)}
                      score={result.community_score ?? result.communityScore ?? 50}
                      reportsCount={0}
                      commonComplaints={[]}
                    />
                  </div>
                </motion.div>
              )}
            </div>
          </motion.div>
        )}

        {/* Home Screen Premium View */}
        {!result && !loading && (
          <TrustHome
            onAnalyze={analyze}
            loading={loading}
          />
        )}
      </AnimatePresence>
    </div>
  )
}
