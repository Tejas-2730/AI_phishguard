import { useEffect, useState, useCallback } from 'react'
import { socService } from '@/services/socService'

interface SocCounts {
  alerts: number
  criticalAlerts: number
  activeCases: number
  iocs: number
  loading: boolean
  refresh: () => void
}

/**
 * Live SOC counters used for navigation badges.
 * All values come from the real backend API — never hardcoded.
 */
export function useSocCounts(intervalMs = 30000): SocCounts {
  const [alerts, setAlerts] = useState(0)
  const [criticalAlerts, setCriticalAlerts] = useState(0)
  const [activeCases, setActiveCases] = useState(0)
  const [iocs, setIocs] = useState(0)
  const [loading, setLoading] = useState(true)

  const refresh = useCallback(() => {
    Promise.allSettled([
      socService.getAlertCounts(),
      socService.getCaseStats(),
      socService.getIocStats(),
    ]).then(([a, c, i]) => {
      if (a.status === 'fulfilled') {
        setAlerts(a.value.unresolved ?? a.value.total ?? 0)
        setCriticalAlerts(a.value.by_priority?.critical ?? 0)
      }
      if (c.status === 'fulfilled') setActiveCases(c.value.total ?? 0)
      if (i.status === 'fulfilled') setIocs(i.value.total_count ?? 0)
      setLoading(false)
    })
  }, [])

  useEffect(() => {
    refresh()
    if (intervalMs > 0) {
      const t = setInterval(refresh, intervalMs)
      return () => clearInterval(t)
    }
  }, [refresh, intervalMs])

  return { alerts, criticalAlerts, activeCases, iocs, loading, refresh }
}
