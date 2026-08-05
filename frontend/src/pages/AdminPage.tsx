import { useEffect, useState } from 'react'
import { Shield, Cpu, HardDrive, RefreshCw, Users, Server, Database, Activity } from 'lucide-react'
import { adminService } from '@/services'
import { motion } from 'framer-motion'
import { Card } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { KPICard } from '@/components/ui/kpi-card'

export default function AdminPage() {
  const [health, setHealth] = useState<any>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    adminService.getSystemHealth()
      .then(setHealth)
      .catch(() => {})
      .finally(() => setLoading(false))
  }, [])

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="space-y-6"
    >
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-text-primary flex items-center gap-3">
            <Shield className="w-6 h-6 text-primary-400" />
            Admin Panel
          </h1>
          <p className="text-sm text-text-muted mt-1">System administration and monitoring</p>
        </div>
        <Button variant="outline" size="sm" className="gap-2" onClick={() => setLoading(true)}>
          <RefreshCw className="w-4 h-4" /> Refresh
        </Button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <KPICard title="System Status" value={health?.status || 'Unknown'} icon={<Server className="w-5 h-5" />} variant="success" loading={loading} />
        <KPICard title="Database" value={health?.database || 'Checking...'} icon={<Database className="w-5 h-5" />} variant="info" loading={loading} />
        <KPICard title="Redis" value={health?.redis || 'Checking...'} icon={<Cpu className="w-5 h-5" />} variant="info" loading={loading} />
        <KPICard title="Uptime" value={health ? `${Math.floor(health.uptime_seconds / 3600)}h` : '—'} icon={<Activity className="w-5 h-5" />} loading={loading} />
      </div>

      <Card className="p-6">
        <h3 className="text-sm font-semibold text-text-primary mb-4">Loaded Models</h3>
        {health?.models_loaded?.length ? (
          <div className="flex flex-wrap gap-2">
            {health.models_loaded.map((m: string) => (
              <Badge key={m} variant="info" dot>{m}</Badge>
            ))}
          </div>
        ) : (
          <p className="text-sm text-text-muted">No models loaded</p>
        )}
      </Card>
    </motion.div>
  )
}
