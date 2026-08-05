import * as React from 'react'
import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-xl text-sm font-semibold transition-all duration-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-500/50 focus-visible:ring-offset-2 focus-visible:ring-offset-surface-primary disabled:pointer-events-none disabled:opacity-50 active:scale-[0.98]',
  {
    variants: {
      variant: {
        default: 'bg-gradient-to-r from-blue-600 via-indigo-600 to-cyber-purple text-white shadow-lg shadow-blue-500/15 hover:shadow-glow-blue hover:-translate-y-0.5 border border-indigo-400/20',
        destructive: 'bg-gradient-to-r from-red-600 to-rose-600 text-white shadow-lg shadow-red-500/15 hover:shadow-glow-danger hover:-translate-y-0.5 border border-red-500/20',
        success: 'bg-gradient-to-r from-emerald-600 to-teal-600 text-white shadow-lg shadow-emerald-500/15 hover:shadow-glow-success hover:-translate-y-0.5 border border-emerald-500/20',
        warning: 'bg-gradient-to-r from-amber-500 to-orange-600 text-white shadow-lg shadow-warning-500/15 hover:shadow-glow-warning hover:-translate-y-0.5 border border-warning-500/20',
        outline: 'border border-border/80 bg-transparent text-text-secondary hover:bg-surface-card/80 hover:text-text-primary hover:border-primary-500/30 hover:-translate-y-0.5',
        secondary: 'bg-surface-card/60 text-text-primary border border-border/50 hover:bg-surface-muted/50 hover:border-border/80 hover:-translate-y-0.5 shadow-md',
        ghost: 'text-text-secondary hover:bg-surface-card/50 hover:text-text-primary',
        link: 'text-primary-400 hover:text-primary-300 underline-offset-4 hover:underline',
      },
      size: {
        default: 'h-10 px-4 py-2',
        sm: 'h-8 rounded-lg px-3 text-xs',
        lg: 'h-12 rounded-2xl px-6 text-base',
        xl: 'h-14 rounded-2xl px-8 text-lg font-semibold',
        icon: 'h-10 w-10 rounded-xl',
        'icon-sm': 'h-8 w-8 rounded-lg',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'default',
    },
  }
)

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean
}

const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, ...props }, ref) => {
    const Comp = asChild ? Slot : 'button'
    return (
      <Comp
        className={cn(buttonVariants({ variant, size, className }))}
        ref={ref}
        {...props}
      />
    )
  }
)
Button.displayName = 'Button'

export { Button, buttonVariants }
