import React, { useState, useMemo } from 'react'
import {
  Clock, AlertTriangle, Shield, Globe, Activity, FileText,
  ChevronDown, ChevronRight, ExternalLink, Users, Fingerprint,
} from 'lucide-react'
import type { SOCTimelineEvent } from '@/types/soc'

interface TimelineVisualizationProps {
  events: SOCTimelineEvent[]
  maxEvents?: number
  className?: string
  onEventClick?: (event: SOCTimelineEvent) => void
}

const SEVERITY_CONFIG: Record<string, { color: string; bg: string; border: string; dot: string; pulse: string }> = {
  critical: {
    color: 'text-red-400',
    bg: 'bg-red-500/10',
    border: 'border-red-500/30',
    dot: 'bg-red-500',
    pulse: 'shadow-red-500/50',
  },
  high: {
    color: 'text-orange-400',
    bg: 'bg-orange-500/10',
    border: 'border-orange-500/30',
    dot: 'bg-orange-500',
    pulse: 'shadow-orange-500/50',
  },
  major: {
    color: 'text-orange-400',
    bg: 'bg-orange-500/10',
    border: 'border-orange-500/30',
    dot: 'bg-orange-500',
    pulse: 'shadow-orange-500/50',
  },
  warning: {
    color: 'text-yellow-400',
    bg: 'bg-yellow-500/10',
    border: 'border-yellow-500/30',
    dot: 'bg-yellow-500',
    pulse: 'shadow-yellow-500/50',
  },
  info: {
    color: 'text-blue-400',
    bg: 'bg-blue-500/10',
    border: 'border-blue-500/30',
    dot: 'bg-blue-500',
    pulse: 'shadow-blue-500/50',
  },
  low: {
    color: 'text-slate-400',
    bg: 'bg-slate-500/10',
    border: 'border-slate-500/30',
    dot: 'bg-slate-500',
    pulse: 'shadow-slate-500/50',
  },
}

const EVENT_TYPE_ICONS: Record<string, any> = {
  ioc_appearance: Shield,
  campaign_evolution: Activity,
  domain_scan: Globe,
  alert_history: AlertTriangle,
  case_event: FileText,
  reputation_change: Activity,
  threat_actor: Users,
}

function getEventIcon(event: SOCTimelineEvent) {
  const Icon = EVENT_TYPE_ICONS[event.event_type] || (event.entity_type === 'threat_actor' ? Users : event.entity_type === 'domain' ? Globe : Clock)
  return Icon
}

export default function TimelineVisualization({
  events,
  maxEvents = 100,
  className = '',
  onEventClick,
}: TimelineVisualizationProps) {
  const [selectedEvent, setSelectedEvent] = useState<string | null>(null)
  const [showAll, setShowAll] = useState(false)

  const displayEvents = showAll ? events : events.slice(0, maxEvents)
  const hasMore = events.length > maxEvents

  // Group events by date for the timeline
  const groupedEvents = useMemo(() => {
    const groups: Record<string, SOCTimelineEvent[]> = {}
    for (const event of displayEvents) {
      const date = new Date(event.timestamp).toLocaleDateString('en-US', {
        month: 'short', day: 'numeric', year: 'numeric',
      })
      if (!groups[date]) groups[date] = []
      groups[date].push(event)
    }
    return groups
  }, [displayEvents])

  const handleEventClick = (event: SOCTimelineEvent) => {
    if (selectedEvent === event.id) {
      setSelectedEvent(null)
    } else {
      setSelectedEvent(event.id)
    }
    onEventClick?.(event)
  }

  // Calculate severity distribution for the summary
  const severityDist = useMemo(() => {
    const dist: Record<string, number> = {}
    for (const e of events) {
      dist[e.severity] = (dist[e.severity] || 0) + 1
    }
    return dist
  }, [events])

  // Calculate event type distribution
  const typeDist = useMemo(() => {
    const dist: Record<string, number> = {}
    for (const e of events) {
      const key = e.event_type || 'unknown'
      dist[key] = (dist[key] || 0) + 1
    }
    return dist
  }, [events])

  // Build entity relationships from events
  const relationships = useMemo(() => {
    const rels: { source: string; target: string; type: string; events: number }[] = []
    const relMap = new Map<string, { source: string; target: string; type: string; events: number }>()

    for (const event of displayEvents) {
      if (event.domain && event.entity_name) {
        const key = `${event.domain}|${event.entity_name}`
        const existing = relMap.get(key)
        if (existing) {
          existing.events++
        } else {
          relMap.set(key, { source: event.domain, target: event.entity_name, type: event.entity_type || 'related', events: 1 })
        }
      }
    }
    return Array.from(relMap.values()).sort((a, b) => b.events - a.events).slice(0, 10)
  }, [displayEvents])

  // Time range
  const timeRange = useMemo(() => {
    if (events.length === 0) return ''
    const dates = events.map(e => new Date(e.timestamp).getTime())
    const min = new Date(Math.min(...dates))
    const max = new Date(Math.max(...dates))
    const diffMs = max.getTime() - min.getTime()
    const diffHours = Math.round(diffMs / (1000 * 60 * 60))
    if (diffHours < 1) return `${Math.round(diffMs / 60000)} minutes`
    if (diffHours < 24) return `${diffHours} hours`
    return `${Math.round(diffHours / 24)} days`
  }, [events])

  const defaultConfig = SEVERITY_CONFIG.info

  return (
    <div className={`space-y-4 ${className}`}>
      {/* Timeline header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Clock className="w-4 h-4 text-blue-400" />
          <span className="text-xs font-semibold text-slate-300 uppercase tracking-wider">Intelligence Timeline</span>
          {timeRange && <span className="text-xs text-slate-500">— {timeRange} span</span>}
        </div>
        <div className="flex items-center gap-3 text-[10px] text-slate-500">
          <span>{events.length} events</span>
          <span className="w-1 h-1 rounded-full bg-slate-700" />
          {Object.entries(severityDist).map(([sev, count]) => {
            const cfg = SEVERITY_CONFIG[sev] || SEVERITY_CONFIG.info
            return (
              <span key={sev} className={`flex items-center gap-1 ${cfg.color}`}>
                <span className={`w-1.5 h-1.5 rounded-full ${cfg.dot}`} />
                {count}
              </span>
            )
          })}
        </div>
      </div>

      {/* Entity relationship visualization */}
      {relationships.length > 0 && (
        <div className="bg-slate-800/30 border border-slate-700/30 rounded-xl p-3">
          <div className="flex items-center gap-2 mb-2">
            <Fingerprint className="w-3 h-3 text-purple-400" />
            <span className="text-[10px] font-semibold text-slate-400 uppercase tracking-wider">Entity Relationships</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {relationships.map((rel, idx) => (
              <div key={idx}
                className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-700/30 border border-slate-600/30 text-[10px]">
                <span className="text-slate-300 font-medium">{rel.source}</span>
                <span className="text-slate-600">→</span>
                <span className={`font-medium ${rel.type === 'threat_actor' ? 'text-red-400' : 'text-blue-400'}`}>
                  {rel.target}
                </span>
                <span className="text-slate-600">({rel.events})</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Main timeline */}
      <div className="relative">
        {/* Vertical timeline line */}
        <div className="absolute left-[18px] top-0 bottom-0 w-0.5 bg-gradient-to-b from-blue-500/40 via-blue-500/20 to-transparent" />

        {Object.entries(groupedEvents).map(([date, dateEvents]) => (
          <div key={date} className="mb-6">
            {/* Date header */}
            <div className="flex items-center gap-3 mb-3 ml-0">
              <div className="flex items-center justify-center w-9 h-9 rounded-full bg-slate-800 border border-slate-700/50 shrink-0">
                <CalendarIcon className="w-4 h-4 text-slate-400" />
              </div>
              <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">{date}</span>
              <span className="text-[10px] text-slate-600">{dateEvents.length} events</span>
            </div>

            {/* Events */}
            <div className="space-y-2 ml-9">
              {dateEvents.map((event) => {
                const config = SEVERITY_CONFIG[event.severity] || defaultConfig
                const Icon = getEventIcon(event)
                const isSelected = selectedEvent === event.id
                const time = new Date(event.timestamp).toLocaleTimeString('en-US', {
                  hour: '2-digit', minute: '2-digit',
                })

                return (
                  <div
                    key={event.id}
                    onClick={() => handleEventClick(event)}
                    className={`group relative rounded-xl border transition-all cursor-pointer ${
                      isSelected
                        ? `${config.border} ${config.bg}`
                        : 'border-slate-700/30 hover:border-slate-600/50 hover:bg-slate-800/30'
                    }`}>
                    {/* Timeline dot connector */}
                    <div className="absolute -left-[30px] top-1/2 -translate-y-1/2">
                      <div className={`w-3 h-3 rounded-full ${config.dot} border-2 border-slate-800 shadow-sm ${config.pulse} ${isSelected ? 'animate-pulse' : ''}`} />
                    </div>

                    <div className="p-3">
                      {/* Top row: icon + event type + time */}
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-center gap-2 min-w-0 flex-1">
                          <div className={`p-1 rounded-lg ${config.bg} shrink-0`}>
                            <Icon className={`w-3 h-3 ${config.color}`} />
                          </div>
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className={`text-[10px] font-semibold uppercase tracking-wider ${config.color}`}>
                                {event.event_type.replace(/_/g, ' ')}
                              </span>
                              {event.severity && (
                                <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold border ${config.border} ${config.color} ${config.bg}`}>
                                  {event.severity}
                                </span>
                              )}
                            </div>
                            <p className="text-sm font-medium text-slate-200 truncate mt-0.5">{event.title}</p>
                          </div>
                        </div>
                        <span className="text-[10px] text-slate-500 shrink-0">{time}</span>
                      </div>

                      {/* Description */}
                      {event.description && (
                        <p className="text-xs text-slate-400 mt-1.5 ml-8 line-clamp-2">{event.description}</p>
                      )}

                      {/* Entity tags */}
                      <div className="flex items-center gap-2 ml-8 mt-2">
                        {event.domain && (
                          <span className="flex items-center gap-1 px-2 py-0.5 rounded-full bg-slate-700/30 text-[9px] text-slate-400">
                            <Globe className="w-2.5 h-2.5" />
                            {event.domain}
                          </span>
                        )}
                        {event.entity_name && (
                          <span className="flex items-center gap-1 px-2 py-0.5 rounded-full bg-slate-700/30 text-[9px] text-slate-400">
                            <Fingerprint className="w-2.5 h-2.5" />
                            {event.entity_name}
                          </span>
                        )}
                        <span className="text-[9px] text-slate-600">{event.source}</span>
                      </div>

                      {/* Expanded detail */}
                      {isSelected && event.description && (
                        <div className="mt-3 ml-8 pt-3 border-t border-slate-700/30">
                          <p className="text-xs text-slate-300 leading-relaxed">{event.description}</p>
                          <div className="flex items-center gap-2 mt-2">
                            <button className="flex items-center gap-1 px-2 py-1 rounded bg-slate-700/50 text-[10px] text-blue-400 hover:text-blue-300 transition-colors">
                              <ExternalLink className="w-3 h-3" /> View Details
                            </button>
                            {event.entity_name && (
                              <span className="text-[9px] text-slate-600">
                                Entity: {event.entity_name} ({event.entity_type})
                              </span>
                            )}
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        ))}
      </div>

      {/* Show more button */}
      {hasMore && !showAll && (
        <button
          onClick={() => setShowAll(true)}
          className="flex items-center justify-center gap-2 w-full py-3 rounded-xl border border-dashed border-slate-700/50 text-xs text-slate-400 hover:text-slate-300 hover:border-slate-600/50 transition-all">
          <ChevronDown className="w-4 h-4" />
          Show {events.length - maxEvents} more events
        </button>
      )}

      {/* Empty state */}
      {events.length === 0 && (
        <div className="text-center py-12 text-slate-500">
          <Clock className="w-12 h-12 mx-auto mb-3 opacity-30" />
          <p className="text-sm">No timeline events</p>
          <p className="text-xs text-slate-600 mt-1">Events will appear as intelligence is collected</p>
        </div>
      )}

      {/* Type distribution footer */}
      {Object.keys(typeDist).length > 0 && (
        <div className="flex flex-wrap items-center gap-2 text-[10px] text-slate-600 pt-2 border-t border-slate-700/20">
          {Object.entries(typeDist).sort((a, b) => b[1] - a[1]).map(([type, count]) => (
            <span key={type} className="flex items-center gap-1">
              {React.createElement(EVENT_TYPE_ICONS[type] || Clock, { className: 'w-3 h-3' })}
              {type.replace(/_/g, ' ')}: {count}
            </span>
          ))}
        </div>
      )}
    </div>
  )
}

// Simple calendar icon component
function CalendarIcon({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="4" width="18" height="18" rx="2" ry="2" />
      <line x1="16" y1="2" x2="16" y2="6" />
      <line x1="8" y1="2" x2="8" y2="6" />
      <line x1="3" y1="10" x2="21" y2="10" />
    </svg>
  )
}
