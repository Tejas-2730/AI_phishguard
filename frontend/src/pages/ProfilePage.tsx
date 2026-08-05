import { FormEvent, useEffect, useState } from 'react'
import toast from 'react-hot-toast'
import { UserCircle2, Mail, Award, Calendar, Save } from 'lucide-react'
import { authService } from '@/services'
import { useAuthStore } from '@/store/authStore'
import { motion } from 'framer-motion'
import { Card } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

export default function ProfilePage() {
  const { user, setUser } = useAuthStore()
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (user) {
      setFullName(user.full_name ?? '')
      setEmail(user.email)
    }
  }, [user])

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setLoading(true)
    try {
      const updated = await authService.updateProfile({ full_name: fullName, email })
      setUser(updated)
      toast.success('Profile updated successfully')
    } catch {
      toast.error('Unable to update profile')
    } finally {
      setLoading(false)
    }
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6 max-w-4xl"
    >
      <div>
        <h1 className="text-2xl font-bold text-text-primary flex items-center gap-3">
          <UserCircle2 className="w-6 h-6 text-primary-400" />
          Profile Settings
        </h1>
        <p className="text-sm text-text-muted mt-1">Manage your account details and preferences</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <motion.div
          initial={{ opacity: 0, x: -8 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ delay: 0.1 }}
        >
          <Card className="p-6 flex flex-col items-center text-center relative overflow-hidden">
            <div className="absolute inset-0 bg-gradient-to-b from-primary-500/5 to-transparent pointer-events-none" />

            <div className="flex h-20 w-20 items-center justify-center rounded-2xl bg-gradient-to-tr from-primary-600 to-cyber-purple text-2xl font-bold text-white shadow-lg shadow-primary-500/10 mb-4">
              {(user?.full_name || user?.email || 'U').charAt(0).toUpperCase()}
            </div>

            <h2 className="text-lg font-semibold text-text-primary">{user?.full_name || 'User'}</h2>
            <span className="text-[10px] font-medium text-text-muted uppercase tracking-wider mt-1">{user?.role} Account</span>

            <div className="w-full mt-6 space-y-3.5 pt-6 border-t border-border/30 text-left text-sm text-text-secondary">
              <div className="flex items-center gap-2.5">
                <Mail className="w-4 h-4 text-text-muted" />
                <span className="truncate">{user?.email}</span>
              </div>
              <div className="flex items-center gap-2.5">
                <Award className="w-4 h-4 text-text-muted" />
                <span>Role: {user?.role}</span>
              </div>
              {user?.created_at && (
                <div className="flex items-center gap-2.5">
                  <Calendar className="w-4 h-4 text-text-muted" />
                  <span>Joined {new Date(user.created_at).toLocaleDateString()}</span>
                </div>
              )}
            </div>
          </Card>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, x: 8 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ delay: 0.15 }}
          className="md:col-span-2"
        >
          <Card className="p-6">
            <h3 className="text-sm font-semibold text-text-primary mb-6">Edit Profile</h3>

            <form onSubmit={handleSubmit} className="space-y-5">
              <div className="space-y-2">
                <label className="text-xs font-medium text-text-secondary uppercase tracking-wider">Full Name</label>
                <Input
                  value={fullName}
                  onChange={e => setFullName(e.target.value)}
                  placeholder="Your full name"
                />
              </div>
              <div className="space-y-2">
                <label className="text-xs font-medium text-text-secondary uppercase tracking-wider">Email</label>
                <Input
                  type="email"
                  value={email}
                  onChange={e => setEmail(e.target.value)}
                />
              </div>
              <Button type="submit" disabled={loading} className="gap-2">
                <Save className="w-4 h-4" />
                {loading ? 'Saving...' : 'Save Changes'}
              </Button>
            </form>
          </Card>
        </motion.div>
      </div>
    </motion.div>
  )
}
