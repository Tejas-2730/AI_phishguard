import * as React from 'react'
import { cn } from '@/lib/utils'
import { AnimatedCounter } from './animated-counter'
import { TrendingUp, TrendingDown, Minus } from 'lucide-react'

type Tone = 'default' | 'success' | 'warning' | 'danger' | 'info' | 'cyan'

interface SecurityCardProps {
  title: string
  value: number | string
  subtitle?: string
  icon?: React.ReactNode
  tone?: Tone
  trend?: 'up' | 'down' | 'neutral'
  trendLabel?: string
  animateValue?: boolean
  decimals?: number
  suffix?: string
  prefix?: string
  className?: string
  loading?: boolean
}

const TONE_STYLES: Record<Tone, { icon: string; bar: string; hover: string }> = {
  default: {
    icon: 'bg-primary-500/10 text-primary-400 border-primary-500/20',
    bar: 'from-primary-500/80 to-primary-500/0',
    hover: 'hover:border-primary-500/30',
  },
  success: {
    icon: 'bg-success-500/10 text-success-400 border-success-500/20',
    bar: 'from-success-500/80 to-success-500/0',
    hover: 'hover:border-success-500/30',
  },
  warning: {
    icon: 'bg-warning-500/10 text-warning-400 border-warning-500/20',
    bar: 'from-warning-500/80 to-warning-500/0',
    hover: 'hover:border-warning-500/30',
  },
  danger: {
    icon: 'bg-danger-500/10 text-danger-400 border-danger-500/20',
    bar: 'from-danger-500/80 to-danger-500/0',
    hover: 'hover:border-danger-500/30',
  },
  info: {
    icon: 'bg-ai-500/10 text-ai-400 border-ai-500/20',
    bar: 'from-ai-500/80 to-ai-500/0',
    hover: 'hover:border-ai-500/30',
  },
  cyan: {
    icon: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
    bar: 'from-cyan-500/80 to-cyan-500/0',
    hover: 'hover:border-cyan-500/30',
  },
}

export function SecurityCard({
  title,
  value,
  subtitle,
  icon,
  tone = 'default',
  trend,
  trendLabel,
  animateValue = true,
  decimals = 0,
  suffix = '',
  prefix = '',
  className,
  loading = false,
}: SecurityCardProps) {
  if (loading) {
    return (
      <div className={cn('glass-card p-5', className)}>
        <div className="space-y-3">
          <div className="skeleton h-3 w-24" />
          <div className="skeleton h-8 w-28" />
          <div className="skeleton h-3 w-20" />
        </div>
      </div>
    )
  }

  const styles = TONE_STYLES[tone]
  const TrendIcon = trend === 'up' ? TrendingUp : trend === 'down' ? TrendingDown : Minus
  const trendColor =
    trend === 'up'
      ? 'text-success-400'
      : trend === 'down'
        ? 'text-danger-400'
        : 'text-text-muted'

  return (
    <div
      className={cn(
        'glass-card group relative overflow-hidden p-5 transition-all duration-300',
        styles.hover,
        className
      )}
    >
      {/* Accent bar */}
      <div className={cn('absolute left-0 top-0 bottom-0 w-0.5 bg-gradient-to-b opacity-60', styles.bar)} />

      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="kpi-label">{title}</p>
          <div className="mt-2 flex items-baseline gap-1">
            {animateValue && typeof value === 'number' ? (
              <AnimatedCounter
                value={value}
                suffix={suffix}
                prefix={prefix}
                decimals={decimals}
                className="kpi-value text-text-primary"
              />
            ) : (
              <span className="kpi-value text-text-primary">
                {prefix}
                {value}
                {suffix}
              </span>
            )}
          </div>
          {subtitle && <p className="text-xs text-text-muted mt-1">{subtitle}</p>}
        </div>
        {icon && (
          <div
            className={cn(
              'flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border transition-transform duration-300 group-hover:scale-110',
              styles.icon
            )}
          >
            {icon}
          </div>
        )}
      </div>

      {trend && trendLabel && (
        <div className="flex items-center gap-1.5 mt-3 pt-3 border-t border-border/30">
          <TrendIcon className={cn('w-3.5 h-3.5', trendColor)} />
          <span className={cn('text-xs font-medium', trendColor)}>{trendLabel}</span>
        </div>
      )}
    </div>
  )
}
