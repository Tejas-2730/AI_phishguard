export default function LoadingSkeleton() {
  return <div className="space-y-5 animate-pulse" aria-label="Loading analysis"><div className="h-44 rounded-3xl bg-slate-200/70" /><div className="grid grid-cols-1 gap-5 md:grid-cols-3">{[1, 2, 3].map(item => <div key={item} className="h-52 rounded-2xl bg-slate-200/70" />)}</div><div className="h-72 rounded-2xl bg-slate-200/70" /></div>
}
