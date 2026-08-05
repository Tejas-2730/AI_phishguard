import { useNavigate } from 'react-router-dom'
import { motion } from 'framer-motion'
import {
  Shield, ShieldCheck, BrainCircuit, Network, Radar, Fingerprint,
  Activity, Lock, Server, Database, Cpu, ArrowRight, CheckCircle2,
  Sparkles, Github, Twitter, Linkedin,
} from 'lucide-react'
import { useAuthStore } from '@/store/authStore'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'

const FEATURES = [
  {
    icon: BrainCircuit,
    title: 'AI-Powered Detection',
    desc: 'Ensemble ML (Random Forest, XGBoost, DNN) classifies phishing URLs with 97%+ precision and calibrated confidence.',
    accent: 'text-primary-400 bg-primary-500/10 border-primary-500/20',
  },
  {
    icon: Radar,
    title: 'SOC Intelligence',
    desc: 'Full security operations center: alerts, cases, IOCs, threat hunting, and analyst workflows in one command center.',
    accent: 'text-danger-400 bg-danger-500/10 border-danger-500/20',
  },
  {
    icon: Sparkles,
    title: 'Explainable AI (SHAP)',
    desc: 'Every verdict is explained with SHAP feature attributions — understand exactly why a URL was flagged, factor by factor.',
    accent: 'text-ai-400 bg-ai-500/10 border-ai-500/20',
  },
  {
    icon: Network,
    title: 'Threat Intelligence',
    desc: 'Live VirusTotal, Google Safe Browsing, and AbuseIPDB enrichment plus a knowledge graph mapping domains, IPs, actors and campaigns.',
    accent: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20',
  },
]

const STATS = [
  { value: '97%+', label: 'Detection precision' },
  { value: '<2s', label: 'Avg analysis time' },
  { value: '5M+', label: 'IOC enrichment signals' },
  { value: '24/7', label: 'SOC monitoring' },
]

const ARCH_STEPS = [
  { label: 'URL Intake', icon: Fingerprint },
  { label: 'Feature Extraction', icon: Activity },
  { label: 'ML Ensemble', icon: Cpu },
  { label: 'Risk Engine', icon: Shield },
  { label: 'SOC Response', icon: Radar },
]

const STACK = [
  { label: 'FastAPI', icon: Server },
  { label: 'React + TS', icon: Cpu },
  { label: 'PostgreSQL', icon: Database },
  { label: 'Redis + Celery', icon: Activity },
  { label: 'ML (Scikit/XGB/TF)', icon: BrainCircuit },
  { label: 'Docker + Nginx', icon: Lock },
]

export default function LandingPage() {
  const navigate = useNavigate()
  const isAuthenticated = useAuthStore(s => s.isAuthenticated)

  const goApp = () => navigate(isAuthenticated ? '/dashboard' : '/login')

  return (
    <div className="min-h-screen bg-surface-primary text-text-primary overflow-x-hidden">
      {/* ── Nav ─────────────────────────────────────────────────────── */}
      <header className="sticky top-0 z-40 border-b border-border/40 bg-surface-primary/80 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-primary-500 to-ai-500 shadow-lg shadow-primary-500/25">
              <Shield className="h-4.5 w-4.5 text-white" />
            </div>
            <span className="font-display text-lg font-bold tracking-tight">PhishGuard</span>
          </div>
          <nav className="hidden items-center gap-6 text-sm text-text-secondary md:flex">
            <a href="#features" className="hover:text-text-primary transition-colors">Features</a>
            <a href="#architecture" className="hover:text-text-primary transition-colors">Architecture</a>
            <a href="#stack" className="hover:text-text-primary transition-colors">Stack</a>
          </nav>
          <div className="flex items-center gap-2">
            {isAuthenticated ? (
              <Button onClick={() => navigate('/dashboard')}>Open Console <ArrowRight className="h-4 w-4" /></Button>
            ) : (
              <>
                <Button variant="ghost" onClick={() => navigate('/login')}>Sign in</Button>
                <Button onClick={() => navigate('/register')}>Get Started <ArrowRight className="h-4 w-4" /></Button>
              </>
            )}
          </div>
        </div>
      </header>

      {/* ── Hero ─────────────────────────────────────────────────────── */}
      <section className="relative overflow-hidden">
        <div className="bg-grid absolute inset-0" />
        <div className="absolute -top-32 left-1/2 h-[400px] w-[700px] -translate-x-1/2 rounded-full bg-primary-500/10 blur-3xl" />
        <div className="relative mx-auto max-w-6xl px-4 pb-20 pt-24 text-center">
          <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.5 }}>
            <Badge variant="info" dot pulse className="mb-6">
              <ShieldCheck className="h-3.5 w-3.5 mr-1" /> Enterprise-Grade AI Security
            </Badge>
            <h1 className="mx-auto max-w-3xl font-display text-4xl font-extrabold leading-tight tracking-tight sm:text-6xl">
              AI-Powered <span className="gradient-text">Phishing Detection</span> Platform
            </h1>
            <p className="mx-auto mt-5 max-w-2xl text-base text-text-secondary sm:text-lg">
              Detect phishing websites in under two seconds with ensemble machine learning,
              explainable AI, and a complete Security Operations Center — built for enterprises.
            </p>
            <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
              <Button size="lg" onClick={goApp} className="gap-2">
                <ShieldCheck className="h-5 w-5" /> Launch Command Center
              </Button>
              <Button size="lg" variant="outline" onClick={() => navigate(isAuthenticated ? '/analyze' : '/register')}>
                Analyze a URL
              </Button>
            </div>
          </motion.div>
        </div>
      </section>

      {/* ── Stats ────────────────────────────────────────────────────── */}
      <section className="border-y border-border/40 bg-surface-secondary/40">
        <div className="mx-auto grid max-w-6xl grid-cols-2 gap-6 px-4 py-10 md:grid-cols-4">
          {STATS.map((s, i) => (
            <motion.div
              key={s.label}
              initial={{ opacity: 0, y: 12 }}
              whileInView={{ opacity: 1, y: 0 }}
              viewport={{ once: true }}
              transition={{ delay: i * 0.08 }}
              className="text-center"
            >
              <p className="font-display text-3xl font-bold text-primary-400">{s.value}</p>
              <p className="mt-1 text-xs font-medium uppercase tracking-wider text-text-muted">{s.label}</p>
            </motion.div>
          ))}
        </div>
      </section>

      {/* ── Features ─────────────────────────────────────────────────── */}
      <section id="features" className="mx-auto max-w-6xl px-4 py-20">
        <motion.div
          initial={{ opacity: 0, y: 14 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true }}
          className="mb-12 text-center"
        >
          <h2 className="font-display text-3xl font-bold tracking-tight">Built for Security Teams</h2>
          <p className="mx-auto mt-3 max-w-xl text-sm text-text-secondary">
            Everything you need to detect, investigate, and respond to phishing threats — in one platform.
          </p>
        </motion.div>
        <div className="grid gap-5 sm:grid-cols-2">
          {FEATURES.map((f, i) => (
            <motion.div
              key={f.title}
              initial={{ opacity: 0, y: 16 }}
              whileInView={{ opacity: 1, y: 0 }}
              viewport={{ once: true }}
              transition={{ delay: i * 0.08 }}
              className="glass-card p-6 hover:border-primary-500/30 transition-colors"
            >
              <div className={`mb-4 flex h-11 w-11 items-center justify-center rounded-xl border ${f.accent}`}>
                <f.icon className="h-5 w-5" />
              </div>
              <h3 className="font-display text-base font-semibold">{f.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-text-secondary">{f.desc}</p>
            </motion.div>
          ))}
        </div>
      </section>

      {/* ── Architecture ─────────────────────────────────────────────── */}
      <section id="architecture" className="border-y border-border/40 bg-surface-secondary/30">
        <div className="mx-auto max-w-6xl px-4 py-20">
          <motion.div
            initial={{ opacity: 0, y: 14 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true }}
            className="mb-12 text-center"
          >
            <h2 className="font-display text-3xl font-bold tracking-tight">Production Architecture</h2>
            <p className="mx-auto mt-3 max-w-xl text-sm text-text-secondary">
              A resilient, scalable pipeline from URL intake to SOC response.
            </p>
          </motion.div>
          <div className="glass-card p-8">
            <div className="flex flex-col items-center gap-3 text-xs font-semibold uppercase tracking-wider md:flex-row md:justify-center md:gap-4">
              {ARCH_STEPS.map((step, i, arr) => (
                <div key={step.label} className="flex flex-col items-center md:flex-row md:gap-4">
                  <div className="flex flex-col items-center gap-2">
                    <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-primary-500/30 bg-primary-500/10 text-primary-400">
                      <step.icon className="h-5 w-5" />
                    </div>
                    <span className="text-center text-[10px] md:whitespace-nowrap">{step.label}</span>
                  </div>
                  {i < arr.length - 1 && <ArrowRight className="h-4 w-4 rotate-90 text-text-muted md:rotate-0" />}
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* ── Tech Stack ───────────────────────────────────────────────── */}
      <section id="stack" className="mx-auto max-w-6xl px-4 py-20">
        <motion.div
          initial={{ opacity: 0, y: 14 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true }}
          className="mb-12 text-center"
        >
          <h2 className="font-display text-3xl font-bold tracking-tight">Powered by Proven Technology</h2>
          <p className="mx-auto mt-3 max-w-xl text-sm text-text-secondary">
            A modern, battle-tested stack for security-critical workloads.
          </p>
        </motion.div>
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
          {STACK.map((s, i) => (
            <motion.div
              key={s.label}
              initial={{ opacity: 0, scale: 0.96 }}
              whileInView={{ opacity: 1, scale: 1 }}
              viewport={{ once: true }}
              transition={{ delay: i * 0.05 }}
              className="glass-card flex flex-col items-center gap-2.5 p-5 text-center"
            >
              <s.icon className="h-6 w-6 text-primary-400" />
              <span className="text-xs font-semibold">{s.label}</span>
            </motion.div>
          ))}
        </div>

        {/* CTA */}
        <motion.div
          initial={{ opacity: 0, y: 14 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true }}
          className="mt-16 text-center"
        >
          <div className="mx-auto max-w-2xl rounded-3xl border border-primary-500/20 bg-gradient-to-br from-primary-500/10 to-ai-500/5 p-10">
            <CheckCircle2 className="mx-auto h-10 w-10 text-success-400" />
            <h2 className="mt-4 font-display text-2xl font-bold tracking-tight">Ready to secure your organization?</h2>
            <p className="mx-auto mt-3 max-w-md text-sm text-text-secondary">
              Deploy PhishGuard as a SaaS platform, on-premises, or in your own cloud — enterprise ready out of the box.
            </p>
            <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
              <Button size="lg" onClick={goApp} className="gap-2">
                Start Now <ArrowRight className="h-4 w-4" />
              </Button>
            </div>
          </div>
        </motion.div>
      </section>

      {/* ── Footer ───────────────────────────────────────────────────── */}
      <footer className="border-t border-border/40 bg-surface-secondary/50">
        <div className="mx-auto flex max-w-6xl flex-col items-center justify-between gap-6 px-4 py-10 sm:flex-row">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-primary-500 to-ai-500">
              <Shield className="h-4 w-4 text-white" />
            </div>
            <div>
              <p className="text-sm font-bold">PhishGuard</p>
              <p className="text-[10px] text-text-muted">AI Phishing Detection & SOC Platform</p>
            </div>
          </div>
          <div className="flex items-center gap-2 text-text-muted">
            <a href="#" className="rounded-lg p-2 hover:bg-white/[0.06] hover:text-text-primary transition-colors" aria-label="GitHub"><Github className="h-4 w-4" /></a>
            <a href="#" className="rounded-lg p-2 hover:bg-white/[0.06] hover:text-text-primary transition-colors" aria-label="Twitter"><Twitter className="h-4 w-4" /></a>
            <a href="#" className="rounded-lg p-2 hover:bg-white/[0.06] hover:text-text-primary transition-colors" aria-label="LinkedIn"><Linkedin className="h-4 w-4" /></a>
          </div>
          <p className="text-xs text-text-muted">© {new Date().getFullYear()} PhishGuard. All rights reserved.</p>
        </div>
      </footer>
    </div>
  )
}
