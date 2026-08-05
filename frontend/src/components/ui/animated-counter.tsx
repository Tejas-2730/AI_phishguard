import { useEffect, useRef, useState } from 'react'
import { cn } from '@/lib/utils'

interface AnimatedCounterProps {
  value: number
  duration?: number
  suffix?: string
  prefix?: string
  decimals?: number
  className?: string
  formatter?: (value: number) => string
}

export function AnimatedCounter({
  value,
  duration = 800,
  suffix = '',
  prefix = '',
  decimals = 0,
  className,
  formatter,
}: AnimatedCounterProps) {
  const [displayValue, setDisplayValue] = useState(0)
  const startTime = useRef<number>(0)
  const frameRef = useRef<number>(0)
  const startValue = useRef(0)

  useEffect(() => {
    startValue.current = displayValue
    startTime.current = performance.now()

    const animate = (now: number) => {
      const elapsed = now - startTime.current
      const progress = Math.min(elapsed / duration, 1)
      const eased = 1 - Math.pow(1 - progress, 3)
      const current = startValue.current + (value - startValue.current) * eased

      setDisplayValue(current)

      if (progress < 1) {
        frameRef.current = requestAnimationFrame(animate)
      }
    }

    frameRef.current = requestAnimationFrame(animate)
    return () => cancelAnimationFrame(frameRef.current)
  }, [value, duration])

  const display = formatter
    ? formatter(displayValue)
    : prefix + displayValue.toFixed(decimals) + suffix

  const finalDisplay = formatter
    ? formatter(value)
    : prefix + value.toFixed(decimals) + suffix

  return (
    <>
      <span className={cn('tabular-nums', className)} aria-hidden="true">
        {display}
      </span>
      <span className="sr-only" role="status">{finalDisplay}</span>
    </>
  )
}
