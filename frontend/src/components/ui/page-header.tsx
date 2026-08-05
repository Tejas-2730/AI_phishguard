import * as React from 'react'
import { cn } from '@/lib/utils'
import { motion } from 'framer-motion'

interface PageHeaderProps {
  title: string
  subtitle?: string
  icon?: React.ReactNode
  eyebrow?: string
  meta?: React.ReactNode
  actions?: React.ReactNode
  className?: string
}

export function PageHeader({
  title,
  subtitle,
  icon,
  eyebrow,
  meta,
  actions,
  className,
}: PageHeaderProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35, ease: 'easeOut' }}
      className={cn(
        'flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between',
        className
      )}
    >
      <div className="flex items-start gap-3.5 min-w-0">
        {icon && (
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-surface-elevated border border-border text-primary-400 shadow-sm">
            {icon}
          </div>
        )}
        <div className="min-w-0">
          {eyebrow && (
            <p className="text-[10px] font-bold uppercase tracking-[0.18em] text-text-muted mb-1">
              {eyebrow}
            </p>
          )}
          <div className="flex items-center gap-3 flex-wrap">
            <h1 className="font-display text-xl lg:text-2xl font-bold tracking-tight">{title}</h1>
            {meta}
          </div>
          {subtitle && <p className="text-sm text-text-secondary mt-1 max-w-2xl">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </motion.div>
  )
}
