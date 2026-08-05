import { ShoppingBag, CheckCircle2, XCircle, CreditCard, ShieldCheck, AlertTriangle } from 'lucide-react'

interface ShoppingSafetyProps {
  score: number
  returnPolicy: boolean
  refundPolicy: boolean
  tos: boolean
  contactPage: boolean
  aboutUs: boolean
  deliveryInfo: boolean
  privacyPolicy: boolean
  cookiePolicy: boolean
  buyingRecommendation: string
  payments: {
    credit_card: boolean
    paypal: boolean
    stripe: boolean
    razorpay: boolean
    upi: boolean
    crypto: boolean
    bank_transfer: boolean
  }
}

export default function ShoppingSafety({
  score,
  returnPolicy,
  refundPolicy,
  tos,
  contactPage,
  aboutUs,
  deliveryInfo,
  privacyPolicy,
  cookiePolicy,
  buyingRecommendation,
  payments
}: ShoppingSafetyProps) {

  const policies = [
    { name: 'Return Policy', present: returnPolicy },
    { name: 'Refund Policy', present: refundPolicy },
    { name: 'Terms of Service', present: tos },
    { name: 'Contact Page', present: contactPage },
    { name: 'About Us Page', present: aboutUs },
    { name: 'Delivery Info', present: deliveryInfo },
    { name: 'Privacy Policy', present: privacyPolicy },
    { name: 'Cookie Policy', present: cookiePolicy }
  ]

  const paymentGateways = [
    { name: 'Credit Cards', detected: payments.credit_card, safety: 'Secure / Protected', color: 'text-emerald-450 border-emerald-500/10 bg-emerald-500/5' },
    { name: 'PayPal Checkout', detected: payments.paypal, safety: 'Buyer Protection Active', color: 'text-emerald-450 border-emerald-500/10 bg-emerald-500/5' },
    { name: 'Stripe Gateway', detected: payments.stripe, safety: 'PCI-DSS Compliant', color: 'text-emerald-450 border-emerald-500/10 bg-emerald-500/5' },
    { name: 'Razorpay System', detected: payments.razorpay, safety: 'Secure Tokenizer', color: 'text-emerald-450 border-emerald-500/10 bg-emerald-500/5' },
    { name: 'UPI Gateway', detected: payments.upi, safety: 'Direct Bank Check', color: 'text-yellow-400 border-yellow-500/10 bg-yellow-500/5' },
    { name: 'Crypto Payments', detected: payments.crypto, safety: 'No Refund Protection / Risk', color: 'text-red-400 border-red-500/10 bg-red-500/5' },
    { name: 'Bank Transfer', detected: payments.bank_transfer, safety: 'Manual Settlement / Risk', color: 'text-red-400 border-red-500/10 bg-red-500/5' }
  ]

  // Color mapping for recommendation verdict
  let recommendationColor = 'text-red-450 border-red-500/20 bg-red-500/5'
  let RecommendationIcon = AlertTriangle
  if (buyingRecommendation === 'Safe to Buy') {
    recommendationColor = 'text-emerald-450 border-emerald-500/20 bg-emerald-500/5'
    RecommendationIcon = ShieldCheck
  } else if (buyingRecommendation === 'Proceed Carefully') {
    recommendationColor = 'text-yellow-450 border-yellow-500/20 bg-yellow-500/5'
  }

  return (
    <div className="card border border-slate-900 bg-slate-950 p-6 sm:p-8 grid grid-cols-1 lg:grid-cols-2 gap-8 items-start text-left">
      
      {/* Policy Checker List */}
      <div className="space-y-6">
        <div className="flex items-center justify-between border-b border-slate-900 pb-4">
          <div>
            <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
              <ShoppingBag className="w-4.5 h-4.5 text-blue-450" />
              Checkout Compliance
            </h3>
            <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Required e-commerce policy statements</p>
          </div>
          <div className="text-right">
            <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">Shopping Score</span>
            <span className="text-base font-black text-white">{score} / 100</span>
          </div>
        </div>

        {/* Buying recommendation alert badge (Section 5/20) */}
        <div className={`border rounded-2xl p-4 flex gap-3.5 items-center ${recommendationColor}`}>
          <RecommendationIcon className="w-5.5 h-5.5 shrink-0" />
          <div className="space-y-0.5">
            <span className="text-[9px] font-black uppercase tracking-widest text-slate-500 block">Buying Recommendation</span>
            <span className="text-xs font-black uppercase tracking-wide">{buyingRecommendation}</span>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          {policies.map(policy => (
            <div
              key={policy.name}
              className={`flex items-center justify-between rounded-xl border p-3.5 transition ${
                policy.present
                  ? 'border-emerald-500/10 bg-emerald-500/5 text-emerald-450'
                  : 'border-slate-900 bg-slate-950/40 text-slate-400'
              }`}
            >
              <span className="text-xs font-semibold">{policy.name}</span>
              {policy.present ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-450 shrink-0" />
              ) : (
                <XCircle className="w-4 h-4 text-slate-650 shrink-0" />
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Payment Security Checks */}
      <div className="space-y-6">
        <div className="border-b border-slate-900 pb-4">
          <h3 className="text-sm font-black uppercase tracking-wider text-slate-350 flex items-center gap-2">
            <CreditCard className="w-4.5 h-4.5 text-blue-450" />
            Payment Gateway Security Levels
          </h3>
          <p className="text-[10px] text-slate-550 font-bold uppercase mt-0.5 tracking-wider">Detected checkout processors and buyer risk</p>
        </div>

        <div className="space-y-3.5">
          {paymentGateways.map(gw => (
            <div
              key={gw.name}
              className={`flex items-center justify-between border rounded-xl p-3.5 ${
                gw.detected
                  ? 'border-slate-800 bg-slate-950/70'
                  : 'border-slate-955 bg-slate-955/10 opacity-35'
              }`}
            >
              <div className="space-y-0.5">
                <span className="text-xs font-black text-white">{gw.name}</span>
                <span className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block">
                  {gw.detected ? 'Identified in DOM' : 'Not Detected'}
                </span>
              </div>

              {gw.detected && (
                <span className={`px-2.5 py-1 text-[9px] font-black uppercase tracking-widest border rounded-lg ${gw.color}`}>
                  {gw.safety}
                </span>
              )}
            </div>
          ))}
        </div>
      </div>

    </div>
  )
}
