import { useState, useRef, useEffect, type ReactNode } from 'react'
import { Send, Bot, User, AlertTriangle, Sparkles, ShieldAlert, ListChecks, Copy, Eraser } from 'lucide-react'
import { motion } from 'framer-motion'
import { PageHeader } from '@/components/ui/page-header'
import { Card } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'
import { socService } from '@/services/socService'
import type { SOCSecurityAssistantResponse } from '@/types/soc'
import toast from 'react-hot-toast'

// Minimal inline-markdown renderer: **bold**, *italic*, `code`, and line breaks.
function renderRich(text: string): ReactNode[] {
  const parts = text.split(/(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)/g)
  return parts.map((part, i) => {
    if (part.startsWith('**') && part.endsWith('**')) {
      return <strong key={i} className="font-bold text-text-primary">{part.slice(2, -2)}</strong>
    }
    if (part.startsWith('*') && part.endsWith('*') && part.length > 2) {
      return <em key={i} className="italic text-primary-300">{part.slice(1, -1)}</em>
    }
    if (part.startsWith('`') && part.endsWith('`')) {
      return <code key={i} className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[12px] text-cyan-300">{part.slice(1, -1)}</code>
    }
    return part
  })
}

function copyToClipboard(text: string) {
  navigator.clipboard?.writeText(text)
    .then(() => toast.success('Copied to clipboard'))
    .catch(() => {})
}

interface Message {
  id: string
  type: 'user' | 'assistant'
  content: string
  riskSummary?: string
  recommendations?: string[]
  isError?: boolean
  timestamp: Date
}

const SUGGESTIONS = [
  'Why is example.com risky?',
  'Can I trust this website?',
  'Which factors drove the risk score?',
  'What threat intelligence was matched?',
]

export default function AIAssistantPage() {
  const [messages, setMessages] = useState<Message[]>([
    { id: 'welcome', type: 'assistant', content: 'Hello! I\'m your AI security analyst. Ask me why a website is risky, or paste an analysis ID to get a detailed explanation.', timestamp: new Date() },
  ])
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)
  const scrollRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: 'smooth' })
  }, [messages])

  const clearChat = () => {
    setMessages([{ id: 'welcome', type: 'assistant', content: 'Hello! I\'m your AI security analyst. Ask me why a website is risky, or paste an analysis ID to get a detailed explanation.', timestamp: new Date() }])
  }

  const handleSend = async (text?: string) => {
    const query = (text || input).trim()
    if (!query) return
    const userMsg: Message = { id: Date.now().toString(), type: 'user', content: query, timestamp: new Date() }
    setMessages(prev => [...prev, userMsg])
    if (!text) setInput('')
    setLoading(true)

    try {
      const res: SOCSecurityAssistantResponse = await socService.askSecurityAssistant({ message: query })
      const response: Message = {
        id: Date.now().toString(),
        type: 'assistant',
        content: res.answer,
        riskSummary: res.risk_summary,
        recommendations: res.recommendations,
        timestamp: new Date(),
      }
      setMessages(prev => [...prev, response])
    } catch (err: any) {
      const response: Message = {
        id: Date.now().toString(),
        type: 'assistant',
        content: err?.response?.data?.detail || 'Sorry, I encountered an error communicating with the AI Brain. Please ensure the backend is running.',
        isError: true,
        timestamp: new Date(),
      }
      setMessages(prev => [...prev, response])
    } finally {
      setLoading(false)
    }
  }

  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="flex flex-col h-[calc(100vh-8rem)]">
      <PageHeader
        eyebrow="AI Capabilities"
        title="AI Security Analyst"
        subtitle="Every answer is grounded in ML predictions, SHAP explanations, and live threat intelligence."
        icon={<Bot className="w-5 h-5" />}
        className="mb-4 shrink-0"
        meta={<Badge variant="info" dot pulse>Online</Badge>}
      />

      <Card className="flex-1 flex flex-col overflow-hidden">
        <div ref={scrollRef} className="flex-1 overflow-y-auto p-4 space-y-4">
          {messages.map(msg => (
            <motion.div
              key={msg.id}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              className={cn('flex gap-3', msg.type === 'user' ? 'justify-end' : 'justify-start')}
            >
              {msg.type === 'assistant' && (
                <div className={cn('w-8 h-8 rounded-lg flex items-center justify-center shrink-0', msg.isError ? 'bg-danger-500/10' : 'bg-primary-500/10')}>
                  {msg.isError ? <AlertTriangle className="w-4 h-4 text-danger-400" /> : <Bot className="w-4 h-4 text-primary-400" />}
                </div>
              )}
              <div className={cn(
                'group relative max-w-[76%] rounded-2xl px-4 py-3',
                msg.type === 'user'
                  ? 'bg-primary-600/15 border border-primary-500/20'
                  : msg.isError
                    ? 'bg-danger-500/5 border border-danger-500/20'
                    : 'bg-surface-elevated/60 border border-border/50'
              )}>
                {msg.type === 'assistant' && !msg.isError && (
                  <button
                    onClick={() => copyToClipboard(msg.content)}
                    className="absolute -top-2 -right-2 flex h-6 w-6 items-center justify-center rounded-lg border border-border/50 bg-surface-secondary text-text-muted opacity-0 group-hover:opacity-100 hover:text-text-primary transition-all hover:scale-105"
                    title="Copy response"
                    aria-label="Copy response"
                  >
                    <Copy className="w-3 h-3" />
                  </button>
                )}
                <p className="text-sm text-text-primary whitespace-pre-wrap leading-relaxed">{renderRich(msg.content)}</p>

                {msg.riskSummary && (
                  <div className="mt-3 p-2.5 rounded-lg bg-surface-card/40 border border-border/40 flex items-start gap-2">
                    <ShieldAlert className="w-4 h-4 text-warning-400 shrink-0 mt-0.5" />
                    <div>
                      <p className="text-[10px] font-bold uppercase tracking-wider text-text-muted mb-0.5">Risk Summary</p>
                      <p className="text-xs text-text-secondary">{msg.riskSummary}</p>
                    </div>
                  </div>
                )}

                {msg.recommendations && msg.recommendations.length > 0 && (
                  <div className="mt-2 p-2.5 rounded-lg bg-surface-card/40 border border-border/40">
                    <p className="text-[10px] font-bold uppercase tracking-wider text-text-muted mb-1.5 flex items-center gap-1.5">
                      <ListChecks className="w-3.5 h-3.5 text-primary-400" /> Recommendations
                    </p>
                    <ul className="space-y-1">
                      {msg.recommendations.map((rec, i) => (
                        <li key={i} className="text-xs text-text-secondary flex gap-1.5">
                          <span className="text-primary-400 shrink-0">•</span>
                          <span>{rec}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                <p className="text-[10px] text-text-muted mt-2">{msg.timestamp.toLocaleTimeString()}</p>
              </div>
              {msg.type === 'user' && (
                <div className="w-8 h-8 rounded-lg bg-cyber-purple/10 flex items-center justify-center shrink-0">
                  <User className="w-4 h-4 text-cyber-purple" />
                </div>
              )}
            </motion.div>
          ))}
          {loading && (
            <div className="flex gap-3">
              <div className="w-8 h-8 rounded-lg bg-primary-500/10 flex items-center justify-center">
                <Bot className="w-4 h-4 text-primary-400" />
              </div>
              <div className="bg-surface-card/40 border border-border/50 rounded-2xl px-4 py-3">
                <div className="flex gap-1">
                  <span className="w-2 h-2 bg-text-muted rounded-full animate-bounce" style={{ animationDelay: '0ms' }} />
                  <span className="w-2 h-2 bg-text-muted rounded-full animate-bounce" style={{ animationDelay: '150ms' }} />
                  <span className="w-2 h-2 bg-text-muted rounded-full animate-bounce" style={{ animationDelay: '300ms' }} />
                </div>
              </div>
            </div>
          )}
        </div>

        {messages.length === 1 && (
          <div className="px-4 pb-2">
            <div className="flex items-center justify-between mb-2">
              <p className="text-xs text-text-muted flex items-center gap-1.5">
                <Sparkles className="w-3.5 h-3.5 text-ai-400" /> Suggested questions:
              </p>
              <button
                onClick={clearChat}
                className="flex items-center gap-1 text-[11px] text-text-muted hover:text-danger-400 transition-colors"
              >
                <Eraser className="w-3 h-3" /> Clear chat
              </button>
            </div>
            <div className="flex flex-wrap gap-2">
              {SUGGESTIONS.map((s, i) => (
                <button
                  key={i}
                  onClick={() => handleSend(s)}
                  className="text-xs px-3 py-1.5 rounded-lg border border-border/50 bg-surface-card/20 text-text-secondary hover:bg-surface-card/40 hover:text-text-primary transition-colors"
                >
                  {s}
                </button>
              ))}
            </div>
          </div>
        )}

        <div className="p-4 border-t border-border/30">
          <div className="flex gap-2">
            <Input
              value={input}
              onChange={e => setInput(e.target.value)}
              placeholder="Ask your AI security analyst... (e.g. 'Why is example.com suspicious?')"
              onKeyDown={e => e.key === 'Enter' && handleSend()}
            />
            <Button onClick={() => handleSend()} disabled={loading || !input.trim()}>
              <Send className="w-4 h-4" />
            </Button>
          </div>
        </div>
      </Card>
    </motion.div>
  )
}
