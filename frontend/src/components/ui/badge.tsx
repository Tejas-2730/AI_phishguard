import * as React from 'react'
import { cn } from '@/lib/utils'

const variants = {
  default: 'bg-surface-card/60 text-text-primary border-border/80 shadow-sm',
  success: 'bg-success-500/8 text-success-400 border-success-500/30 shadow-[0_0_12px_rgba(34,197,94,0.05)]',
  warning: 'bg-warning-500/8 text-warning-400 border-warning-500/30 shadow-[0_0_12px_rgba(245,158,11,0.05)]',
  danger: 'bg-danger-500/8 text-danger-400 border-danger-500/30 shadow-[0_0_12px_rgba(239,68,68,0.05)]',
  info: 'bg-primary-500/8 text-primary-400 border-primary-500/30 shadow-[0_0_12px_rgba(59,130,246,0.05)]',
  neutral: 'bg-surface-muted/30 text-text-secondary border-border/40',
} as const

type BadgeVariant = keyof typeof variants

interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant
  dot?: boolean
  pulse?: boolean
}

function Badge({ className, variant = 'default', dot, pulse, children, ...props }: BadgeProps) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider border transition-colors',
        variants[variant],
        className
      )}
      {...props}
    >
      {dot && (
        <span className={cn(
          'w-1.5 h-1.5 rounded-full',
          variant === 'success' && 'bg-success-500',
          variant === 'warning' && 'bg-warning-500',
          variant === 'danger' && 'bg-danger-500',
          variant === 'info' && 'bg-primary-400',
          pulse && 'animate-pulse',
        )} />
      )}
      {children}
    </span>
  )
}

export { Badge, type BadgeVariant }
