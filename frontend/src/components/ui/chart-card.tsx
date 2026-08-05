import * as React from 'react'
import { cn } from '@/lib/utils'
import { motion } from 'framer-motion'

interface ChartCardProps {
  title: string
  subtitle?: string
  icon?: React.ReactNode
  actions?: React.ReactNode
  children: React.ReactNode
  className?: string
  bodyClassName?: string
  delay?: number
  footer?: React.ReactNode
}

export function ChartCard({
  title,
  subtitle,
  icon,
  actions,
  children,
  className,
  bodyClassName,
  delay = 0,
  footer,
}: ChartCardProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35, delay, ease: 'easeOut' }}
      className={cn('glass-card flex flex-col overflow-hidden', className)}
    >
      <div className="flex items-center justify-between gap-3 px-5 pt-5 pb-3 border-b border-border/50">
        <div className="flex items-center gap-2.5 min-w-0">
          {icon && (
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-white/[0.04] border border-border/60 text-primary-400">
              {icon}
            </div>
          )}
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-text-primary truncate">{title}</h3>
            {subtitle && <p className="text-[11px] text-text-muted truncate">{subtitle}</p>}
          </div>
        </div>
        {actions && <div className="flex items-center gap-1.5 shrink-0">{actions}</div>}
      </div>
      <div className={cn('flex-1 p-5', bodyClassName)}>{children}</div>
      {footer && <div className="px-5 py-3 border-t border-border/50">{footer}</div>}
    </motion.div>
  )
}
