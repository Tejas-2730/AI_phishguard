import { useEffect, useRef, useState } from 'react'
import { MessageSquare, Send, Sparkles, AlertCircle, HelpCircle, ShieldCheck, User } from 'lucide-react'
import { motion, AnimatePresence } from 'framer-motion'
import { socService } from '@/services/socService'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'

interface QAWidgetProps {
  analysisId: string
}

interface Message {
  sender: 'user' | 'ai'
  text: string
  recommendation?: string
  confidence?: number
}

export default function QAWidget({ analysisId }: QAWidgetProps) {
  const [question, setQuestion] = useState('')
  const [messages, setMessages] = useState<Message[]>([
    { sender: 'ai', text: 'Hi! Ask me any question about this website (e.g. "Can I trust this website?", "Is this fake?", "Should I use PayPal?").' }
  ])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const scrollRef = useRef<HTMLDivElement>(null)

  const suggestions = [
    'Can I trust this website?',
    'Is this website fake?',
    'Should I use PayPal?',
    'Why is the score low?',
    'Why is the owner hidden?',
  ]

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: 'smooth' })
  }, [messages, loading])

  const ask = async (qText: string) => {
    if (!qText.trim() || loading) return
    setError(null)
    setLoading(true)
    setMessages(prev => [...prev, { sender: 'user', text: qText }])
    setQuestion('')

    try {
      const data = await socService.websiteAdvisor({ message: qText, analysis_id: analysisId })
      setMessages(prev => [...prev, {
        sender: 'ai',
        text: data.message,
        recommendation: data.recommendation,
        confidence: data.confidence,
      }])
    } catch (e: any) {
      setError(e?.response?.data?.detail || e?.message || 'Network query failed.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      className="glass-card p-5 sm:p-6 space-y-5 text-left relative overflow-hidden flex flex-col h-full"
    >
      {/* Background flare */}
      <div className="absolute top-0 right-0 w-28 h-28 bg-ai-500/5 rounded-full blur-3xl pointer-events-none" />

      <div className="flex items-center justify-between border-b border-border/40 pb-4 shrink-0">
        <div>
          <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
            <MessageSquare className="w-4 h-4 text-ai-400" />
            AI Website Advisor
          </h3>
          <p className="text-[11px] text-text-muted mt-0.5">Ask about verification diagnostics</p>
        </div>
        <Badge variant="info" dot pulse className="shrink-0">
          <Sparkles className="w-3 h-3 mr-1" /> AI Online
        </Badge>
      </div>

      {/* Messages Window */}
      <div ref={scrollRef} className="flex-1 h-72 overflow-y-auto rounded-2xl border border-border/40 bg-surface-secondary/40 p-4 space-y-3.5">
        {messages.map((m, idx) => (
          <motion.div
            key={idx}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            className={cn('flex gap-2.5', m.sender === 'user' ? 'justify-end' : 'justify-start')}
          >
            {m.sender === 'ai' && (
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-ai-500/10 border border-ai-500/20">
                <MessageSquare className="w-3.5 h-3.5 text-ai-400" />
              </div>
            )}
            <div className={cn(
              'max-w-[85%] rounded-2xl px-3.5 py-2.5 text-[13px] font-medium leading-relaxed',
              m.sender === 'user'
                ? 'bg-primary-600 text-white rounded-tr-sm'
                : 'border border-border/50 bg-surface-elevated/50 text-text-primary rounded-tl-sm'
            )}>
              {m.text}
              {m.recommendation && (
                <div className="mt-2.5 flex items-start gap-2 rounded-xl border border-ai-500/20 bg-ai-500/5 p-2.5">
                  <ShieldCheck className="w-4 h-4 text-ai-400 shrink-0 mt-0.5" />
                  <div className="min-w-0">
                    <p className="text-[9px] font-bold uppercase tracking-wider text-ai-400">Recommendation</p>
                    <p className="text-xs font-semibold text-text-primary mt-0.5">{m.recommendation}</p>
                    {typeof m.confidence === 'number' && (
                      <div className="mt-1.5 flex items-center gap-2">
                        <div className="h-1 w-24 bg-white/[0.08] rounded-full overflow-hidden">
                          <div className="h-full rounded-full bg-ai-500" style={{ width: `${Math.min(100, Math.round(m.confidence * 100))}%` }} />
                        </div>
                        <span className="text-[10px] text-text-muted tabular-nums">{Math.round(m.confidence * 100)}% confident</span>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
            {m.sender === 'user' && (
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-primary-600/15 border border-primary-600/20">
                <User className="w-3.5 h-3.5 text-primary-400" />
              </div>
            )}
          </motion.div>
        ))}

        {loading && (
          <div className="flex gap-2.5 justify-start">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-ai-500/10 border border-ai-500/20">
              <MessageSquare className="w-3.5 h-3.5 text-ai-400" />
            </div>
            <div className="rounded-2xl rounded-tl-sm border border-border/50 bg-surface-elevated/50 px-4 py-3 flex items-center gap-1.5">
              <span className="h-1.5 w-1.5 bg-ai-400 rounded-full animate-bounce" />
              <span className="h-1.5 w-1.5 bg-ai-400 rounded-full animate-bounce [animation-delay:0.15s]" />
              <span className="h-1.5 w-1.5 bg-ai-400 rounded-full animate-bounce [animation-delay:0.3s]" />
            </div>
          </div>
        )}

        <AnimatePresence>
          {error && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              className="rounded-xl border border-danger-500/20 bg-danger-500/5 p-3 flex items-center gap-2 text-xs text-danger-300"
            >
              <AlertCircle className="w-4 h-4 text-danger-400 shrink-0" />
              <span>{error}</span>
            </motion.div>
          )}
        </AnimatePresence>
      </div>

      {/* Suggestion tags */}
      <div className="shrink-0">
        <span className="text-[9px] font-bold uppercase tracking-widest text-text-muted block mb-2">Quick Inquiries</span>
        <div className="flex flex-wrap gap-2">
          {suggestions.map(s => (
            <button
              key={s}
              onClick={() => ask(s)}
              disabled={loading}
              className="flex items-center gap-1.5 rounded-lg border border-border/50 bg-surface-elevated/40 hover:bg-surface-elevated hover:border-ai-500/30 text-text-secondary hover:text-text-primary px-3 py-1.5 text-[11px] font-semibold cursor-pointer disabled:opacity-50 transition"
            >
              <HelpCircle className="w-3.5 h-3.5 text-ai-400" />
              {s}
            </button>
          ))}
        </div>
      </div>

      {/* Input box */}
      <form
        onSubmit={(e) => {
          e.preventDefault()
          ask(question)
        }}
        className="flex gap-2 shrink-0"
      >
        <input
          type="text"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Ask a custom question..."
          className="flex-1 rounded-xl border border-border/60 bg-surface-secondary/60 px-4 py-2.5 text-[13px] font-medium text-text-primary placeholder:text-text-muted outline-none focus:border-ai-500/50 focus:ring-2 focus:ring-ai-500/10 transition"
          disabled={loading}
        />
        <button
          type="submit"
          className="rounded-xl bg-ai-600 hover:bg-ai-500 text-white px-4 flex items-center justify-center cursor-pointer transition disabled:opacity-50 disabled:cursor-not-allowed"
          disabled={loading || !question.trim()}
          aria-label="Send question"
        >
          <Send className="w-4 h-4" />
        </button>
      </form>
    </motion.div>
  )
}
