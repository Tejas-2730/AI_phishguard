import { useState, type ReactNode } from 'react'
import {
  Activity, BadgeCheck, Search, Server, Cpu, Brain, Sparkles, FileCode,
  ChevronDown, ChevronUp, Lock, Globe2
} from 'lucide-react'
import type { AnalysisResult, SHAPFeatureNew } from '@/types'
import { motion, AnimatePresence } from 'framer-motion'
import JsonViewer from '../JsonViewer'
import AIExplainability from '../explainability/AIExplainability'

type Props = {
  result: AnalysisResult
  shapFeatures: SHAPFeatureNew[] | null
  shapLoading: boolean
  shapError: string | null
}

function DataGrid({ items }: { items: Array<[string, ReactNode]> }) {
  return (
    <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4">
      {items.map(([label, value]) => (
        <div key={label} className="rounded-xl border border-slate-900 bg-slate-950/40 p-4 transition-all hover:bg-slate-950/80">
          <dt className="text-[10px] font-black uppercase tracking-widest text-slate-500">{label}</dt>
          <dd className="mt-1.5 break-words font-semibold text-slate-200 text-xs leading-relaxed">{value}</dd>
        </div>
      ))}
    </dl>
  )
}

function valueOrFallback(value: unknown, fallback = 'Unavailable') {
  if (value === null || value === undefined || value === '') return fallback
  return String(value)
}

function listOrFallback(arr?: string[] | null) {
  if (!arr?.length) return 'Not Found'
  return arr.join(', ')
}

export default function TechnicalAnalysisTabs({ result, shapFeatures, shapLoading, shapError }: Props) {
  const [isExpanded, setIsExpanded] = useState(false)
  const [activeTab, setActiveTab] = useState<'ssl' | 'whois' | 'dns' | 'http' | 'tech' | 'models' | 'shap' | 'json'>('ssl')

  const tabItems = [
    { key: 'ssl', icon: BadgeCheck, label: 'SSL Certificate' },
    { key: 'whois', icon: Search, label: 'WHOIS Record' },
    { key: 'dns', icon: Server, label: 'DNS Mapping' },
    { key: 'http', icon: Activity, label: 'HTTP Headers' },
    { key: 'tech', icon: Cpu, label: 'Tech Stack' },
    { key: 'models', icon: Brain, label: 'AI Models' },
    { key: 'shap', icon: Sparkles, label: 'SHAP Raw' },
    { key: 'json', icon: FileCode, label: 'Raw API JSON' },
  ] as const

  const predictionsList = result.model_predictions || []
  const finalVerdict = result.final_verdict?.toLowerCase() || 'unknown'
  const agreeingModelsCount = predictionsList.filter(m => m.verdict?.toLowerCase() === finalVerdict).length
  const totalModelsCount = predictionsList.length
  const modelAgreementText = totalModelsCount > 0
    ? (agreeingModelsCount === totalModelsCount ? 'Consensus Reached' : `${agreeingModelsCount} of ${totalModelsCount} models agree`)
    : 'N/A'

  return (
    <div className="card border border-slate-800 bg-slate-950 p-6 sm:p-8 rounded-3xl transition-all duration-300">
      
      {/* Toggle Accordion Header */}
      <button
        onClick={() => setIsExpanded(!isExpanded)}
        className="w-full flex items-center justify-between text-left text-white select-none group cursor-pointer focus:outline-none"
        aria-expanded={isExpanded}
      >
        <div className="flex items-center gap-4">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-slate-900 border border-slate-800 group-hover:border-slate-700 transition-colors">
            <Activity className="h-5.5 w-5.5 text-slate-450" />
          </div>
          <div>
            <h3 className="text-lg font-black text-white tracking-tight">Advanced Technical Diagnostics</h3>
            <p className="text-xs text-slate-500 font-semibold leading-relaxed mt-0.5">
              Review low-level parameters, system configs, DNS lookup trees, and neural net model attributions.
            </p>
          </div>
        </div>

        <div className="flex h-8 w-8 items-center justify-center rounded-full bg-slate-900 border border-slate-800 text-slate-450 transition-colors group-hover:text-white">
          {isExpanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
        </div>
      </button>

      {/* Accordion content sliders */}
      <AnimatePresence>
        {isExpanded && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            className="overflow-hidden mt-8 border-t border-slate-900 pt-6"
          >
            {/* Tab Selection */}
            <div className="flex gap-1.5 border-b border-slate-900 pb-3 mb-6 overflow-x-auto scrollbar-none flex-nowrap">
              {tabItems.map(tab => {
                const Icon = tab.icon
                const isActive = activeTab === tab.key
                return (
                  <button
                    key={tab.key}
                    onClick={() => setActiveTab(tab.key)}
                    className={`flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-black uppercase tracking-wider transition-all whitespace-nowrap cursor-pointer focus:outline-none ${
                      isActive
                        ? 'bg-blue-600 text-white shadow-md shadow-blue-500/10'
                        : 'bg-slate-900 text-slate-450 hover:bg-slate-800 hover:text-white border border-slate-800/40'
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                    {tab.label}
                  </button>
                )
              })}
            </div>

            {/* Tab view display panels */}
            <div className="min-h-64 transition-all duration-300">
              
              {/* SSL CERTIFICATE PANEL */}
              {activeTab === 'ssl' && (
                <motion.div initial={{ opacity: 0, y: 5 }} animate={{ opacity: 1, y: 0 }} className="space-y-4 text-left">
                  <div className="flex flex-wrap items-center gap-3 mb-2">
                    <h4 className="text-xs font-black uppercase tracking-wider text-slate-400">Cryptographic Certificate</h4>
                    <span className={`badge ${result.ssl_certificate?.certificate_valid ? 'badge-success' : 'badge-danger'}`}>
                      {result.ssl_certificate?.certificate_valid ? 'Valid Connection' : 'Invalid Certificate'}
                    </span>
                  </div>
                  <DataGrid
                    items={[
                      ['Issuer Name', valueOrFallback(result.ssl_certificate?.certificate_issuer)],
                      ['Subject Identity Common Name', valueOrFallback(result.ssl_certificate?.subject)],
                      ['Registration Issued', valueOrFallback(result.ssl_certificate?.valid_from)],
                      ['Registration Expires', valueOrFallback(result.ssl_certificate?.valid_until)],
                      ['Days Remaining', result.ssl_certificate?.days_remaining !== null && result.ssl_certificate?.days_remaining !== undefined ? `${result.ssl_certificate.days_remaining} Days` : 'N/A'],
                      ['Verification Errors', valueOrFallback(result.ssl_certificate?.validation_error)],
                      ['TLS Version support', valueOrFallback(result.ssl_certificate?.tls_version)],
                    ]}
                  />
                </motion.div>
              )}

              {/* WHOIS REGISTRY PANEL */}
              {activeTab === 'whois' && (
                <motion.div initial={{ opacity: 0, y: 5 }} animate={{ opacity: 1, y: 0 }} className="space-y-4 text-left">
                  <h4 className="text-xs font-black uppercase tracking-wider text-slate-400 mb-2">WHOIS Directory Info</h4>
                  <DataGrid
                    items={[
                      ['Domain Registrar', valueOrFallback(result.whois?.registrar)],
                      ['Age in Days', result.whois?.domain_age_days !== null && result.whois?.domain_age_days !== undefined ? `${result.whois.domain_age_days} Days` : 'N/A'],
                      ['Created Date', valueOrFallback(result.whois?.creation_date)],
                      ['Updated Date', valueOrFallback(result.whois?.updated_date)],
                      ['Expiration Date', valueOrFallback(result.whois?.expiration_date)],
                      ['Registrant Country Code', valueOrFallback(result.whois?.registrant_country)],
                    ]}
                  />
                </motion.div>
              )}

              {/* DNS RESOURCE RECORD PANEL */}
              {activeTab === 'dns' && (
                <motion.div initial={{ opacity: 0, y: 5 }} animate={{ opacity: 1, y: 0 }} className="space-y-4 text-left">
                  <h4 className="text-xs font-black uppercase tracking-wider text-slate-400 mb-2">Resolved DNS Records</h4>
                  <DataGrid
                    items={[
                      ['A Records (IPv4 Host)', listOrFallback(result.dns_records?.a)],
                      ['AAAA Records (IPv6 Host)', listOrFallback(result.dns_records?.aaaa)],
                      ['MX Records (Mail Server)', listOrFallback(result.dns_records?.mx)],
                      ['NS Records (Name Server)', listOrFallback(result.dns_records?.ns)],
                      ['TXT Records (Metadata)', listOrFallback(result.dns_records?.txt)],
                      ['CNAME Records (Aliases)', listOrFallback(result.dns_records?.cname)],
                    ]}
                  />
                </motion.div>
              )}

              {/* HTTP HANDSHAKE PANEL */}
              {activeTab === 'http' && (
                <motion.div initial={{ opacity: 0, y: 5 }} animate={{ opacity: 1, y: 0 }} className="space-y-4 text-left">
                  <h4 className="text-xs font-black uppercase tracking-wider text-slate-400 mb-2">HTTP Exchange telemetry</h4>
                  <DataGrid
                    items={[
                      ['HTTP Status Code', valueOrFallback(result.http_response?.status_code)],
                      ['Final Resolved Location', valueOrFallback(result.http_response?.final_url)],
                      ['Redirection Chain Jump Count', valueOrFallback(result.http_response?.redirect_count)],
                      ['Website Page Title Tag', valueOrFallback(result.http_response?.page_title)],
                      ['Web Server software signature', valueOrFallback(result.http_response?.server)],
                      ['X-Powered-By Header', valueOrFallback(result.http_response?.x_powered_by)],
                      ['Document Content-Type', valueOrFallback(result.http_response?.content_type)],
                      ['Server Connection Latency', result.http_response?.response_time_ms ? `${result.http_response.response_time_ms.toFixed(1)} ms` : 'N/A'],
                    ]}
                  />
                </motion.div>
              )}

              {/* APPLICATION TECH PANEL */}
              {activeTab === 'tech' && (
                <motion.div initial={{ opacity: 0, y: 5 }} animate={{ opacity: 1, y: 0 }} className="space-y-4 text-left">
                  <h4 className="text-xs font-black uppercase tracking-wider text-slate-400 mb-2">Detected Frontend Technologies</h4>
                  <DataGrid
                    items={[
                      ['Application frameworks', result.technology_detection?.frameworks?.length ? result.technology_detection.frameworks.join(', ') : 'None identified'],
                      ['Detected technologies', result.technology_detection?.technologies?.length ? result.technology_detection.technologies.join(', ') : 'None identified'],
                      ['Web servers software', result.technology_detection?.servers?.length ? result.technology_detection.servers.join(', ') : 'None identified'],
                      ['CDNs (Content Distribution Network)', result.technology_detection?.cdn?.length ? result.technology_detection.cdn.join(', ') : 'None resolved'],
                      ['Analytics tracking utilities', result.technology_detection?.analytics?.length ? result.technology_detection.analytics.join(', ') : 'None resolved'],
                    ]}
                  />
                </motion.div>
              )}

              {/* AI MODELS PANEL */}
              {activeTab === 'models' && (
                <motion.div initial={{ opacity: 0, y: 5 }} animate={{ opacity: 1, y: 0 }} className="space-y-6 text-left animate-fade-in">
                  <div className="rounded-2xl border border-blue-900/60 bg-blue-950/20 p-5">
                    <h4 className="text-xs font-black uppercase tracking-widest text-blue-400 flex items-center gap-1.5 mb-3">
                      <Brain className="h-4.5 w-4.5 shrink-0" />
                      Stacked Ensemble Framework
                    </h4>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 border-b border-slate-900 pb-4 mb-4">
                      <div>
                        <div className="text-[10px] uppercase font-bold text-slate-500">Consensus Strategy</div>
                        <div className="text-sm font-black text-white mt-0.5 capitalize">
                          {result.ensemble_method || 'Weighted Majority Voting'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase font-bold text-slate-500">Models Agreement Rating</div>
                        <div className="text-sm font-black text-white mt-0.5">{modelAgreementText}</div>
                      </div>
                    </div>
                  </div>

                  <h4 className="text-xs font-black uppercase tracking-wider text-slate-400">Classifiers confidence ratings</h4>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    {predictionsList.length ? predictionsList.map(model => {
                      const name = model.model_name?.toLowerCase()
                      const labelName = name === 'rf' ? 'Random Forest' : name === 'xgb' ? 'XGBoost' : name === 'dnn' ? 'Deep Neural Network' : model.model_name
                      const isModelPhish = model.verdict?.toLowerCase() === 'phishing'

                      return (
                        <div key={`${model.model_name}-${model.model_version}`} className="rounded-2xl border border-slate-900 p-5 bg-slate-950/60 hover:bg-slate-950 hover:border-slate-800 transition-colors">
                          <div className="flex justify-between items-center border-b border-slate-900 pb-2.5 mb-3">
                            <span className="text-xs font-black text-white">{labelName}</span>
                            <span className={isModelPhish ? 'text-red-400 text-xs font-bold' : 'text-emerald-450 text-xs font-bold'}>{model.verdict}</span>
                          </div>
                          
                          <div className="space-y-2">
                            <div className="flex justify-between items-center text-[10px] font-bold text-slate-500">
                              <span>Probability Score</span>
                              <span className="text-slate-350">{model.confidence.toFixed(1)}%</span>
                            </div>
                            <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden">
                              <div
                                className={`h-full ${isModelPhish ? 'bg-red-500' : 'bg-emerald-500'}`}
                                style={{ width: `${model.confidence}%` }}
                              />
                            </div>
                          </div>
                        </div>
                      )
                    }) : (
                      <div className="text-xs text-slate-550">No sub-model predictions found.</div>
                    )}
                  </div>
                </motion.div>
              )}

              {/* SHAP EXPLAINABILITY PANEL */}
              {activeTab === 'shap' && (
                <motion.div initial={{ opacity: 0, y: 5 }} animate={{ opacity: 1, y: 0 }} className="space-y-4 text-left">
                  <AIExplainability
                    features={shapFeatures || result.top_shap_features || []}
                    loading={shapLoading}
                    error={shapError}
                  />
                </motion.div>
              )}

              {/* RAW JSON DICTIONARY PANEL */}
              {activeTab === 'json' && (
                <motion.div initial={{ opacity: 0, y: 5 }} animate={{ opacity: 1, y: 0 }} className="space-y-4 text-left w-full">
                  <h4 className="text-xs font-black uppercase tracking-wider text-slate-400 mb-2">Raw Database Object</h4>
                  <JsonViewer data={result} />
                </motion.div>
              )}

            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}
