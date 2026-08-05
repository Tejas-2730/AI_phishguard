import { useState } from 'react'
import { useNavigate, Link } from 'react-router-dom'
import { Shield, Eye, EyeOff, Loader2, ArrowRight } from 'lucide-react'
import { useAuthStore } from '@/store/authStore'
import toast from 'react-hot-toast'
import { motion } from 'framer-motion'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { cn } from '@/lib/utils'

export default function LoginPage() {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [showPwd, setShowPwd] = useState(false)
  const [error, setError] = useState('')
  const { login, isLoading } = useAuthStore()
  const navigate = useNavigate()

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      await login(email, password)
      toast.success('Welcome back!')
      navigate('/dashboard')
    } catch (err) {
      const message = (err as any)?.response?.data?.detail ?? 'Invalid email or password'
      setError(message)
      toast.error(message)
    }
  }

  return (
    <div className="min-h-screen grid lg:grid-cols-[1.1fr_0.9fr] bg-surface-primary">
      {/* Left: Brand Panel */}
      <div className="hidden lg:flex flex-col justify-between p-12 bg-gradient-cyber border-r border-border/50 relative overflow-hidden">
        <div className="absolute inset-0 bg-grid opacity-30" />
        <div className="absolute top-0 right-0 w-[500px] h-[500px] bg-primary-500/5 rounded-full blur-3xl" />
        <div className="absolute bottom-0 left-0 w-[400px] h-[400px] bg-cyber-purple/5 rounded-full blur-3xl" />

        <div className="relative">
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-2xl bg-gradient-to-br from-primary-500 to-cyber-purple flex items-center justify-center shadow-lg shadow-primary-500/20">
              <Shield className="w-5.5 h-5.5 text-white" />
            </div>
            <div>
              <div className="text-lg font-bold text-text-primary">PhishGuard</div>
              <div className="text-[10px] font-medium text-text-muted uppercase tracking-widest">Threat Intel Platform</div>
            </div>
          </div>
        </div>

        <div className="relative max-w-lg space-y-6">
          <h1 className="text-4xl font-bold tracking-tight leading-tight gradient-text">
            Enterprise-grade phishing detection powered by AI
          </h1>
          <p className="text-text-secondary leading-relaxed text-sm">
            Secure access to your security operations center. Monitor threats, analyze domains, and protect your organization with machine learning.
          </p>
          <div className="space-y-3 pt-4">
            {['Real-time threat detection', 'Multi-model ensemble AI', 'SOC automation & response'].map((feat) => (
              <div key={feat} className="flex items-center gap-3 text-sm text-text-secondary">
                <div className="w-1.5 h-1.5 rounded-full bg-success-500" />
                <span>{feat}</span>
              </div>
            ))}
          </div>
        </div>

        <p className="relative text-xs text-text-muted font-medium">
          &copy; 2026 PhishGuard. All connections are TLS encrypted.
        </p>
      </div>

      {/* Right: Login Form */}
      <div className="flex items-center justify-center p-6 relative overflow-hidden">
        <div className="absolute inset-0 bg-[radial-gradient(circle_at_center,rgba(37,99,235,0.04),transparent_60%)]" />

        <div className="w-full max-w-md relative">
          <div className="lg:hidden flex items-center justify-center gap-3 mb-8">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-primary-500 to-cyber-purple flex items-center justify-center">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-text-primary">PhishGuard</h1>
              <p className="text-text-muted text-xs font-medium">AI Phishing Detection</p>
            </div>
          </div>

          <motion.div
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3 }}
          >
            <div className="glass-card p-8 space-y-6">
              <div>
                <h2 className="text-2xl font-bold text-text-primary">Welcome back</h2>
                <p className="text-sm text-text-muted mt-1">Enter your credentials to continue</p>
              </div>

              {error && (
                <div className="rounded-xl border border-danger-500/20 bg-danger-500/10 px-4 py-3 text-sm text-danger-500">
                  {error}
                </div>
              )}

              <form onSubmit={handleSubmit} className="space-y-5">
                <div className="space-y-2">
                  <label className="text-xs font-medium text-text-secondary uppercase tracking-wider">Email</label>
                  <Input
                    type="email"
                    required
                    value={email}
                    onChange={e => setEmail(e.target.value)}
                    placeholder="name@organization.com"
                  />
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <label className="text-xs font-medium text-text-secondary uppercase tracking-wider">Password</label>
                    <Link to="/forgot-password" className="text-xs text-primary-400 hover:text-primary-300 transition-colors">
                      Forgot?
                    </Link>
                  </div>
                  <div className="relative">
                    <Input
                      type={showPwd ? 'text' : 'password'}
                      required
                      value={password}
                      onChange={e => setPassword(e.target.value)}
                      placeholder="Enter your password"
                      className="pr-10"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPwd(p => !p)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-secondary transition-colors"
                    >
                      {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <Button type="submit" disabled={isLoading} className="w-full h-11">
                  {isLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : 'Sign In'}
                  {!isLoading && <ArrowRight className="w-4 h-4" />}
                </Button>
              </form>

              <p className="text-center text-sm text-text-muted">
                Don&apos;t have an account?{' '}
                <Link to="/register" className="text-primary-400 hover:text-primary-300 font-medium transition-colors">
                  Create one
                </Link>
              </p>
            </div>
          </motion.div>
        </div>
      </div>
    </div>
  )
}
