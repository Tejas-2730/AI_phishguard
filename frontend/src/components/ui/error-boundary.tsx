import { Component, type ReactNode, type ErrorInfo } from 'react'
import { AlertTriangle, RefreshCw, Bug, Shield } from 'lucide-react'
import { Button } from '@/components/ui/button'

interface Props {
  children: ReactNode
  fallback?: ReactNode
}

interface State {
  hasError: boolean
  error: Error | null
}

export class ErrorBoundary extends Component<Props, State> {
  constructor(props: Props) {
    super(props)
    this.state = { hasError: false, error: null }
  }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('[ErrorBoundary]', error, info.componentStack)
  }

  handleRetry = () => {
    this.setState({ hasError: false, error: null })
  }

  render() {
    if (this.state.hasError) {
      if (this.props.fallback) return this.props.fallback
      return (
        <div className="flex flex-col items-center justify-center min-h-[400px] p-8">
          <div className="flex items-center justify-center w-20 h-20 rounded-2xl bg-danger-500/10 border border-danger-500/20 mb-6">
            <AlertTriangle className="w-10 h-10 text-danger-500" />
          </div>
          <h2 className="text-xl font-bold text-text-primary mb-2">Something went wrong</h2>
          <p className="text-sm text-text-muted text-center max-w-md mb-6">
            An unexpected error occurred. Our team has been notified. Please try again or contact support if the issue persists.
          </p>
          <div className="flex items-center gap-3">
            <Button onClick={this.handleRetry} className="gap-2">
              <RefreshCw className="w-4 h-4" /> Try Again
            </Button>
            <Button variant="outline" onClick={() => window.location.href = '/dashboard'} className="gap-2">
              <Shield className="w-4 h-4" /> Go to Dashboard
            </Button>
          </div>
          {this.state.error && (
            <details className="mt-6 w-full max-w-md">
              <summary className="flex items-center gap-2 text-xs text-text-muted cursor-pointer hover:text-text-secondary transition-colors">
                <Bug className="w-3.5 h-3.5" /> Error Details
              </summary>
              <pre className="mt-2 p-3 rounded-xl bg-surface-card/40 border border-border/30 text-xs text-danger-400 overflow-auto max-h-32 font-mono">
                {this.state.error.message}
              </pre>
            </details>
          )}
        </div>
      )
    }
    return this.props.children
  }
}
