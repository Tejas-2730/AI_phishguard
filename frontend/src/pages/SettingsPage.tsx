import { FormEvent, useState } from 'react'
import toast from 'react-hot-toast'
import { Settings, Lock, Eye, EyeOff, Save } from 'lucide-react'
import { authService } from '@/services'
import { motion } from 'framer-motion'
import { Card } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

export default function SettingsPage() {
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [show, setShow] = useState<Record<string, boolean>>({ current: false, new: false, confirm: false })
  const [loading, setLoading] = useState(false)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setLoading(true)
    try {
      await authService.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
        confirm_password: confirmPassword,
      })
      toast.success('Password updated successfully')
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
    } catch {
      toast.error('Unable to change password')
    } finally {
      setLoading(false)
    }
  }

  const PwdInput = ({ label, value, onChange, showKey, placeholder }: { label: string; value: string; onChange: (e: React.ChangeEvent<HTMLInputElement>) => void; showKey: string; placeholder: string }) => (
    <div className="space-y-2">
      <label className="text-xs font-medium text-text-secondary uppercase tracking-wider">{label}</label>
      <div className="relative">
        <Input
          type={show[showKey] ? 'text' : 'password'}
          value={value}
          onChange={onChange}
          placeholder={placeholder}
          className="pr-10"
        />
        <button
          type="button"
          onClick={() => setShow(s => ({ ...s, [showKey]: !s[showKey] }))}
          className="absolute right-3 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-secondary transition-colors"
        >
          {show[showKey] ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
        </button>
      </div>
    </div>
  )

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6 max-w-3xl"
    >
      <div>
        <h1 className="text-2xl font-bold text-text-primary flex items-center gap-3">
          <Settings className="w-6 h-6 text-primary-400" />
          Settings
        </h1>
        <p className="text-sm text-text-muted mt-1">Manage your account security and preferences</p>
      </div>

      <Card className="p-6">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-10 h-10 rounded-xl bg-primary-500/10 flex items-center justify-center">
            <Lock className="w-5 h-5 text-primary-400" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-text-primary">Change Password</h3>
            <p className="text-xs text-text-muted">Update your account password</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 max-w-md">
          <PwdInput
            label="Current Password"
            value={currentPassword}
            onChange={e => setCurrentPassword(e.target.value)}
            showKey="current"
            placeholder="Enter current password"
          />
          <PwdInput
            label="New Password"
            value={newPassword}
            onChange={e => setNewPassword(e.target.value)}
            showKey="new"
            placeholder="Min 8 characters"
          />
          <PwdInput
            label="Confirm Password"
            value={confirmPassword}
            onChange={e => setConfirmPassword(e.target.value)}
            showKey="confirm"
            placeholder="Repeat new password"
          />

          <Button type="submit" disabled={loading} className="gap-2 mt-2">
            <Save className="w-4 h-4" />
            {loading ? 'Updating...' : 'Update Password'}
          </Button>
        </form>
      </Card>
    </motion.div>
  )
}
