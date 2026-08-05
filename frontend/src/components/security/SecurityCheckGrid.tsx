import { CheckCircle2, HelpCircle, ShieldAlert, TriangleAlert } from 'lucide-react'

export type SecurityCheck = { name: string; label: string; tooltip: string; isGood: string }

export default function SecurityCheckGrid({ checks }: { checks: SecurityCheck[] }) {
  const Icon = ({ status }: { status: string }) => status === 'success'
    ? <CheckCircle2 className="h-5 w-5 text-emerald-500" />
    : status === 'warning' ? <TriangleAlert className="h-5 w-5 text-amber-500" /> : <ShieldAlert className="h-5 w-5 text-red-500" />
  return <section className="card h-full p-6 sm:p-7"><div className="mb-5 flex items-center gap-3"><div className="rounded-xl bg-emerald-50 p-2.5"><CheckCircle2 className="h-5 w-5 text-emerald-600" /></div><div><h3 className="text-base font-extrabold text-slate-900">Security checks</h3><p className="text-xs text-slate-500">Live verification signals</p></div></div><div className="grid grid-cols-1 gap-3 sm:grid-cols-2">{checks.map(check => <div key={check.name} title={check.tooltip} className="group rounded-xl border border-slate-100 bg-slate-50/70 p-3.5 transition hover:-translate-y-0.5 hover:border-slate-200 hover:bg-white hover:shadow-sm"><div className="flex items-start justify-between gap-2"><span className="text-xs font-semibold text-slate-600">{check.name}</span><HelpCircle className="h-3.5 w-3.5 text-slate-300" /></div><div className="mt-3 flex items-center gap-2"><Icon status={check.isGood} /><span className="text-sm font-extrabold text-slate-800">{check.label}</span></div></div>)}</div></section>
}

