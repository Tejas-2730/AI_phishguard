import { AlertCircle, RefreshCw } from 'lucide-react'

export default function ErrorCard({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return <div className="rounded-2xl border border-red-100 bg-red-50/50 p-8 text-center"><div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-red-100"><AlertCircle className="h-6 w-6 text-red-600" /></div><h3 className="mt-4 text-lg font-extrabold text-slate-900">Analysis failed</h3><p className="mx-auto mt-2 max-w-md text-sm leading-6 text-slate-600">{message}</p>{onRetry && <button onClick={onRetry} className="btn-secondary mt-5"><RefreshCw className="h-4 w-4" />Retry scan</button>}</div>
}
