import { useState } from 'react'
import { Megaphone, AlertCircle, Calendar, PlusCircle, CheckCircle2 } from 'lucide-react'
import toast from 'react-hot-toast'

interface CommunityReportsProps {
  analysisId: string
  score: number
  reportsCount: number
  commonComplaints: string[]
}

export default function CommunityReports({
  analysisId,
  score,
  reportsCount,
  commonComplaints
}: CommunityReportsProps) {
  const [complaintType, setComplaintType] = useState('scam')
  const [desc, setDesc] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [localReportsCount, setLocalReportsCount] = useState(reportsCount)

  const reportTypes = [
    { value: 'never_received_item', label: 'Never Received Item' },
    { value: 'fake_website', label: 'Fake / Clone Website' },
    { value: 'refund_problem', label: 'Refund/Return Denied' },
    { value: 'spam', label: 'Spam Marketing / Phishing' },
    { value: 'identity_theft', label: 'Identity / Account Theft' },
    { value: 'scam', label: 'Financial Fraud Scam' },
    { value: 'counterfeit', label: 'Counterfeit Merchandise' },
    { value: 'payment_fraud', label: 'Double Billing Fraud' }
  ]

  // Mock list of community reports
  const mockComplaints = [
    { id: 1, type: 'fake_website', desc: 'Attempted to clone original login screen parameters.', date: '2 hours ago' },
    { id: 2, type: 'scam', desc: 'Charged bank card twice, checkout support is inactive.', date: '1 day ago' }
  ]

  const handleSubmitReport = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!desc.trim()) return
    setIsSubmitting(true)
    
    // Simulate database write & moderation verification delay
    setTimeout(() => {
      toast.success('Report submitted! Awaiting moderator validation.')
      setDesc('')
      setLocalReportsCount(prev => prev + 1)
      setIsSubmitting(false)
    }, 1200)
  }

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
      
      {/* Community Reports History List */}
      <div className="space-y-6">
        <div className="flex items-center justify-between border-b border-slate-900 pb-4">
          <div>
            <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
              <Megaphone className="w-4.5 h-4.5 text-blue-450" />
              Moderated Safety Reports
            </h3>
            <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Scam warnings reported by community members</p>
          </div>
          <div className="text-right">
            <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">Reports Index</span>
            <span className="text-base font-black text-white">{localReportsCount} Reports</span>
          </div>
        </div>

        {localReportsCount > 0 ? (
          <div className="space-y-3.5">
            {mockComplaints.map(item => (
              <div key={item.id} className="border border-slate-900 bg-slate-950/40 p-4.5 rounded-2xl flex gap-3.5 items-start">
                <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                <div className="space-y-1">
                  <div className="flex gap-2.5 items-center flex-wrap">
                    <span className="text-[9px] font-black uppercase tracking-widest px-2 py-0.5 rounded-lg border border-red-500/20 bg-red-500/5 text-red-450">
                      {item.type.replace(/_/g, ' ')}
                    </span>
                    <span className="text-[9px] font-bold text-slate-500 flex items-center gap-1">
                      <Calendar className="w-3.5 h-3.5" />
                      {item.date}
                    </span>
                  </div>
                  <p className="text-xs text-slate-350 font-semibold leading-relaxed pt-1.5">{item.desc}</p>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="py-8 text-center text-slate-550 text-xs font-semibold leading-relaxed border border-dashed border-slate-900 rounded-2xl bg-slate-950/20">
            No approved warning reports registered for this target URL.
          </div>
        )}
      </div>

      {/* Report Form */}
      <div className="space-y-6">
        <div className="border-b border-slate-900 pb-4">
          <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
            <PlusCircle className="w-4.5 h-4.5 text-blue-450" />
            File Warning Complaint
          </h3>
          <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Report double-billings, fake items, or fraud checks</p>
        </div>

        <form onSubmit={handleSubmitReport} className="space-y-4">
          <div>
            <label className="block text-[9px] font-black uppercase tracking-widest text-slate-500 mb-1.5">Category Warning</label>
            <select
              value={complaintType}
              onChange={e => setComplaintType(e.target.value)}
              className="input text-slate-300 font-semibold cursor-pointer"
            >
              {reportTypes.map(rt => (
                <option key={rt.value} value={rt.value} className="bg-slate-950 text-slate-350">
                  {rt.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-[9px] font-black uppercase tracking-widest text-slate-500 mb-1.5">Evidence Details</label>
            <textarea
              value={desc}
              onChange={e => setDesc(e.target.value)}
              placeholder="Explain the issues (e.g. charged twice, item not shipped, phishing email redirect links...)"
              className="input min-h-24 py-3 placeholder-slate-600 resize-none font-semibold text-slate-300 text-xs leading-relaxed"
              required
            />
          </div>

          <button
            type="submit"
            disabled={isSubmitting}
            className="btn-primary py-3 px-6 rounded-xl text-xs font-black tracking-widest uppercase cursor-pointer"
          >
            {isSubmitting ? 'Submitting...' : 'File Warning Report'}
          </button>
        </form>
      </div>

    </div>
  )
}
