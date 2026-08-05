import { Link } from 'react-router-dom'
import { Shield, Mail, ArrowLeft } from 'lucide-react'
import { motion } from 'framer-motion'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'

export default function ForgotPasswordPage() {
  return (
    <div className="min-h-screen flex items-center justify-center bg-surface-primary p-4 relative overflow-hidden">
      <div className="absolute inset-0 bg-grid opacity-20" />
      <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[600px] bg-primary-500/5 rounded-full blur-3xl" />

      <div className="w-full max-w-md relative">
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 bg-gradient-to-br from-primary-500 to-cyber-purple rounded-2xl mb-4 shadow-xl shadow-primary-500/10">
            <Shield className="w-8 h-8 text-white" />
          </div>
          <h1 className="text-2xl font-bold text-text-primary">Reset your password</h1>
          <p className="text-sm text-text-muted mt-1">We&apos;ll send you a reset link</p>
        </div>

        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3 }}
        >
          <Card className="p-8 space-y-6">
            <div className="flex items-start gap-3.5 rounded-xl bg-surface-card/40 p-4 border border-border/50">
              <Mail className="w-5 h-5 text-primary-400 mt-0.5 shrink-0" />
              <p className="text-sm text-text-secondary leading-relaxed">
                Enter your registered email and we&apos;ll send instructions to reset your password.
              </p>
            </div>

            <div className="space-y-4">
              <div className="space-y-2">
                <label className="text-xs font-medium text-text-secondary uppercase tracking-wider">Email</label>
                <input
                  type="email"
                  placeholder="name@organization.com"
                  className="flex h-10 w-full rounded-xl border border-border bg-surface-card/50 px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-primary-500/50 focus:outline-none focus:ring-2 focus:ring-primary-500/10 transition-colors"
                />
              </div>
              <Button className="w-full h-11">
                <Mail className="w-4 h-4" />
                Send Reset Link
              </Button>
            </div>

            <div className="flex flex-col gap-3">
              <Link
                to="/login"
                className="inline-flex items-center justify-center gap-2 rounded-xl border border-border bg-transparent px-4 py-2.5 text-sm font-medium text-text-secondary hover:bg-surface-card/60 hover:text-text-primary transition-all duration-200"
              >
                <ArrowLeft className="w-4 h-4" />
                Back to Login
              </Link>
              <Link
                to="/register"
                className="text-center text-sm text-text-muted hover:text-primary-400 transition-colors"
              >
                Don&apos;t have an account? <span className="text-primary-400">Register</span>
              </Link>
            </div>
          </Card>
        </motion.div>
      </div>
    </div>
  )
}
