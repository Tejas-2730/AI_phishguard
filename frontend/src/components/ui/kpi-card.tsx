import * as React from 'react'
import { cn } from '@/lib/utils'
import { TrendingUp, TrendingDown, Minus } from 'lucide-react'

interface KPICardProps {
  title: string
  value: string | number
  subtitle?: string
  icon?: React.ReactNode
  trend?: 'up' | 'down' | 'neutral'
  trendValue?: string
  variant?: 'default' | 'success' | 'warning' | 'danger' | 'info'
  className?: string
  loading?: boolean
}

const variants = {
  default: 'from-primary-500/10 to-primary-500/5 border-primary-500/10',
  success: 'from-success-500/10 to-success-500/5 border-success-500/10',
  warning: 'from-warning-500/10 to-warning-500/5 border-warning-500/10',
  danger: 'from-danger-500/10 to-danger-500/5 border-danger-500/10',
  info: 'from-cyber-purple/10 to-cyber-purple/5 border-cyber-purple/10',
}

function KPICard({
  title,
  value,
  subtitle,
  icon,
  trend,
  trendValue,
  variant = 'default',
  className,
  loading = false,
}: KPICardProps) {
  if (loading) {
    return (
      <div className={cn('glass-card p-5', className)}>
        <div className="space-y-3">
          <div className="skeleton h-3 w-24" />
          <div className="skeleton h-8 w-32" />
          <div className="skeleton h-3 w-20" />
        </div>
      </div>
    )
  }

  const TrendIcon = trend === 'up' ? TrendingUp : trend === 'down' ? TrendingDown : Minus
  const trendColor = trend === 'up' ? 'text-success-500' : trend === 'down' ? 'text-danger-500' : 'text-text-muted'

  return (
    <div className={cn(
      'glass-card p-5 relative overflow-hidden group transition-all duration-300',
      variant === 'success' && 'hover:shadow-glow-success hover:border-success-500/20',
      variant === 'warning' && 'hover:shadow-glow-warning hover:border-warning-500/20',
      variant === 'danger' && 'hover:shadow-glow-danger hover:border-danger-500/20',
      variant === 'info' && 'hover:shadow-glow-purple hover:border-cyber-purple/20',
      variant === 'default' && 'hover:shadow-glow-blue hover:border-primary-500/20',
      className
    )}>
      {/* Gradient background */}
      <div className={cn(
        'absolute inset-0 bg-gradient-to-br opacity-0 group-hover:opacity-100 transition-opacity duration-350 rounded-2xl',
        variants[variant]
      )} />

      <div className="relative z-10">
        <div className="flex items-start justify-between mb-3">
          <span className="kpi-label">{title}</span>
          {icon && (
            <div className={cn(
              'flex items-center justify-center w-10 h-10 rounded-xl',
              variant === 'success' && 'bg-success-500/10 text-success-500',
              variant === 'warning' && 'bg-warning-500/10 text-warning-500',
              variant === 'danger' && 'bg-danger-500/10 text-danger-500',
              variant === 'info' && 'bg-cyber-purple/10 text-cyber-purple',
              variant === 'default' && 'bg-primary-500/10 text-primary-400',
            )}>
              {icon}
            </div>
          )}
        </div>

        <div className="space-y-1">
          <div className="kpi-value text-text-primary">{value}</div>
          {subtitle && (
            <p className="text-xs text-text-muted">{subtitle}</p>
          )}
        </div>

        {trend && trendValue && (
          <div className="flex items-center gap-1.5 mt-3 pt-3 border-t border-border/30">
            <TrendIcon className={cn('w-3.5 h-3.5', trendColor)} />
            <span className={cn('text-xs font-medium', trendColor)}>{trendValue}</span>
          </div>
        )}
      </div>
    </div>
  )
}

export { KPICard }
