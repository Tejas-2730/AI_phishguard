import { useState } from 'react'
import { useNavigate, Link } from 'react-router-dom'
import { Shield, Eye, EyeOff, Loader2, CheckCircle2, ArrowRight } from 'lucide-react'
import { useAuthStore } from '@/store/authStore'
import toast from 'react-hot-toast'
import { motion } from 'framer-motion'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

export default function RegisterPage() {
  const [form, setForm] = useState({ email: '', password: '', confirm_password: '', full_name: '' })
  const [showPwd, setShowPwd] = useState(false)
  const [showConfirm, setShowConfirm] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const { register } = useAuthStore()
  const navigate = useNavigate()

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setLoading(true)
    setError('')
    try {
      await register(form)
      toast.success('Account created — sign in to continue')
      // Registration returns the user only (no tokens). The session is
      // established by signing in, which sets the HttpOnly refresh cookie.
      navigate('/login', { replace: true })
    } catch (err) {
      const message = (err as any)?.response?.data?.detail ?? 'Registration failed'
      setError(message)
      toast.error(message)
    } finally {
      setLoading(false)
    }
  }

  const features = [
    'JWT-secured authentication',
    'Multi-factor authentication ready',
    'SOC-grade access controls',
    'Encrypted data in transit',
  ]

  return (
    <div className="min-h-screen grid lg:grid-cols-[1fr_1fr] bg-surface-primary">
      <div className="hidden lg:flex flex-col justify-between p-12 bg-gradient-cyber border-r border-border/50 relative overflow-hidden">
        <div className="absolute inset-0 bg-grid opacity-30" />
        <div className="absolute top-0 left-0 w-[500px] h-[500px] bg-success-500/5 rounded-full blur-3xl" />

        <div className="relative">
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-2xl bg-gradient-to-br from-primary-500 to-cyber-purple flex items-center justify-center shadow-lg shadow-primary-500/20">
              <Shield className="w-5.5 h-5.5 text-white" />
            </div>
            <div>
              <div className="text-lg font-bold text-text-primary">PhishGuard</div>
              <div className="text-[10px] font-medium text-text-muted uppercase tracking-widest">Secure Registration</div>
            </div>
          </div>
        </div>

        <div className="relative max-w-lg space-y-6">
          <h1 className="text-4xl font-bold tracking-tight leading-tight gradient-text-success">
            Create your security operations account
          </h1>
          <p className="text-text-secondary leading-relaxed text-sm">
            Join the platform to access AI-powered threat detection, DNS analysis, threat intelligence, and SOC automation tools.
          </p>

          <div className="space-y-3.5 pt-4">
            {features.map((feat) => (
              <div key={feat} className="flex items-center gap-3 text-sm text-text-secondary">
                <CheckCircle2 className="w-4 h-4 text-success-500 shrink-0" />
                <span>{feat}</span>
              </div>
            ))}
          </div>
        </div>

        <p className="relative text-xs text-text-muted font-medium">PhishGuard v2.4 &middot; Enterprise-ready</p>
      </div>

      <div className="flex items-center justify-center p-6 relative overflow-hidden">
        <div className="absolute inset-0 bg-[radial-gradient(circle_at_center,rgba(34,197,94,0.04),transparent_60%)]" />

        <div className="w-full max-w-md relative">
          <div className="lg:hidden flex items-center justify-center gap-3 mb-8">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-primary-500 to-cyber-purple flex items-center justify-center">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-text-primary">PhishGuard</h1>
              <p className="text-text-muted text-xs font-medium">Create Account</p>
            </div>
          </div>

          <motion.div
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3 }}
          >
            <div className="glass-card p-8 space-y-6">
              <div>
                <h2 className="text-2xl font-bold text-text-primary">Get started</h2>
                <p className="text-sm text-text-muted mt-1">Create your organization account</p>
              </div>

              {error && (
                <div className="rounded-xl border border-danger-500/20 bg-danger-500/10 px-4 py-3 text-sm text-danger-500">
                  {error}
                </div>
              )}

              <form onSubmit={handleSubmit} className="space-y-4">
                <div className="space-y-2">
                  <label className="text-xs font-medium text-text-secondary uppercase tracking-wider">Full Name</label>
                  <Input
                    type="text"
                    value={form.full_name}
                    onChange={e => setForm({ ...form, full_name: e.target.value })}
                    placeholder="John Doe"
                  />
                </div>
                <div className="space-y-2">
                  <label className="text-xs font-medium text-text-secondary uppercase tracking-wider">Email</label>
                  <Input
                    type="email"
                    required
                    value={form.email}
                    onChange={e => setForm({ ...form, email: e.target.value })}
                    placeholder="name@organization.com"
                  />
                </div>
                <div className="space-y-2">
                  <label className="text-xs font-medium text-text-secondary uppercase tracking-wider">Password</label>
                  <div className="relative">
                    <Input
                      type={showPwd ? 'text' : 'password'}
                      required
                      minLength={8}
                      value={form.password}
                      onChange={e => setForm({ ...form, password: e.target.value })}
                      placeholder="Min 8 characters"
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
                <div className="space-y-2">
                  <label className="text-xs font-medium text-text-secondary uppercase tracking-wider">Confirm Password</label>
                  <div className="relative">
                    <Input
                      type={showConfirm ? 'text' : 'password'}
                      required
                      minLength={8}
                      value={form.confirm_password}
                      onChange={e => setForm({ ...form, confirm_password: e.target.value })}
                      placeholder="Repeat your password"
                      className="pr-10"
                    />
                    <button
                      type="button"
                      onClick={() => setShowConfirm(p => !p)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-secondary transition-colors"
                    >
                      {showConfirm ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <Button type="submit" disabled={loading} className="w-full h-11">
                  {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : 'Create Account'}
                  {!loading && <ArrowRight className="w-4 h-4" />}
                </Button>
              </form>

              <p className="text-center text-sm text-text-muted">
                Already have an account?{' '}
                <Link to="/login" className="text-primary-400 hover:text-primary-300 font-medium transition-colors">
                  Sign in
                </Link>
              </p>
            </div>
          </motion.div>
        </div>
      </div>
    </div>
  )
}
