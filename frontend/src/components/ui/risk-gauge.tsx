import { useEffect, useRef, useState } from 'react'
import { cn } from '@/lib/utils'
import { motion, useInView } from 'framer-motion'

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical'

interface RiskGaugeProps {
  score: number // 0 - 100
  size?: number
  strokeWidth?: number
  label?: string
  sublabel?: string
  level?: RiskLevel | string
  animate?: boolean
  className?: string
}

const LEVEL_COLORS: Record<RiskLevel, { stroke: string; track: string; text: string; glow: string }> = {
  low: { stroke: '#10B981', track: 'rgba(16,185,129,0.12)', text: 'text-success-400', glow: 'shadow-glow-success' },
  medium: { stroke: '#F59E0B', track: 'rgba(245,158,11,0.12)', text: 'text-warning-400', glow: 'shadow-glow-warning' },
  high: { stroke: '#F97316', track: 'rgba(249,115,22,0.12)', text: 'text-warning-400', glow: 'shadow-glow-warning' },
  critical: { stroke: '#EF4444', track: 'rgba(239,68,68,0.12)', text: 'text-danger-400', glow: 'shadow-glow-danger' },
}

function resolveLevel(score: number, level?: RiskLevel | string): RiskLevel {
  if (level === 'low' || level === 'medium' || level === 'high' || level === 'critical') return level
  if (score >= 80) return 'critical'
  if (score >= 55) return 'high'
  if (score >= 30) return 'medium'
  return 'low'
}

export function RiskGauge({
  score,
  size = 220,
  strokeWidth = 14,
  label,
  sublabel,
  level: levelProp,
  animate = true,
  className,
}: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score))
  const level = resolveLevel(clamped, levelProp)
  const colors = LEVEL_COLORS[level]
  const [display, setDisplay] = useState(animate ? 0 : clamped)
  const ref = useRef<HTMLDivElement>(null)
  const inView = useInView(ref, { once: true, margin: '-40px' })

  const radius = (size - strokeWidth) / 2
  const circumference = 2 * Math.PI * radius

  useEffect(() => {
    if (!animate || !inView) {
      setDisplay(clamped)
      return
    }
    const start = performance.now()
    const duration = 1000
    let raf: number
    const tick = (now: number) => {
      const p = Math.min((now - start) / duration, 1)
      const eased = 1 - Math.pow(1 - p, 3)
      setDisplay(clamped * eased)
      if (p < 1) raf = requestAnimationFrame(tick)
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [clamped, animate, inView])

  return (
    <div ref={ref} className={cn('relative inline-flex items-center justify-center', className)}>
      <svg width={size} height={size} className="-rotate-90">
        {/* Track */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={colors.track}
          strokeWidth={strokeWidth}
        />
        {/* Value arc */}
        <motion.circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={colors.stroke}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          style={{ filter: `drop-shadow(0 0 8px ${colors.stroke}66)` }}
          initial={animate ? { strokeDashoffset: circumference } : false}
          animate={{ strokeDashoffset: circumference * (1 - display / 100) }}
          transition={{ duration: 0.1 }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <motion.span
          className={cn('font-display font-bold tabular-nums', colors.text)}
          style={{ fontSize: size * 0.22 }}
        >
          {Math.round(display)}
          <span className="text-[0.5em] opacity-60">/100</span>
        </motion.span>
        {label && (
          <span className="text-[11px] font-semibold uppercase tracking-widest text-text-secondary mt-1">
            {label}
          </span>
        )}
        {sublabel && <span className="text-[10px] text-text-muted mt-0.5">{sublabel}</span>}
      </div>
    </div>
  )
}
