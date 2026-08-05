import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react'
import { Share2, Search, ZoomIn, ZoomOut, RefreshCw, AlertTriangle, Maximize2 } from 'lucide-react'
import { motion } from 'framer-motion'
import { PageHeader } from '@/components/ui/page-header'
import { Card } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { EmptyState } from '@/components/ui/empty-state'
import { socService } from '@/services/socService'
import type { SOCKnowledgeGraph, SOCGraphNode, SOCGraphEdge } from '@/types/soc'
import { cn } from '@/lib/utils'

const NODE_TYPES = ['domain', 'ip', 'malware', 'certificate', 'threat_actor', 'campaign', 'hash', 'email'] as const

const TYPE_COLORS: Record<string, string> = {
  domain: '#3B82F6',
  ip: '#10B981',
  malware: '#EF4444',
  certificate: '#F59E0B',
  threat_actor: '#A78BFA',
  campaign: '#EC4899',
  hash: '#14B8A6',
  email: '#F97316',
}

const TYPE_LABELS: Record<string, string> = {
  domain: 'Domains',
  ip: 'IP Addresses',
  malware: 'Malware',
  certificate: 'Certificates',
  threat_actor: 'Threat Actors',
  campaign: 'Campaigns',
  hash: 'Hashes',
  email: 'Emails',
}

// ── Simple force-directed layout ─────────────────────────────────────────────

function layoutGraph(nodes: SOCGraphNode[], edges: SOCGraphEdge[], width = 900, height = 560) {
  const pos = new Map<string, { x: number; y: number; vx: number; vy: number }>()
  nodes.forEach((n, i) => {
    const angle = (i / Math.max(1, nodes.length)) * Math.PI * 2
    const radius = 60 + (i % 5) * 40
    pos.set(n.id, { x: width / 2 + Math.cos(angle) * radius * 1.5, y: height / 2 + Math.sin(angle) * radius, vx: 0, vy: 0 })
  })

  const adjacency = new Map<string, string[]>()
  edges.forEach(e => {
    if (!adjacency.has(e.source)) adjacency.set(e.source, [])
    if (!adjacency.has(e.target)) adjacency.set(e.target, [])
    adjacency.get(e.source)!.push(e.target)
    adjacency.get(e.target)!.push(e.source)
  })

  // 60 iterations of simple force simulation
  for (let iter = 0; iter < 60; iter++) {
    const items = [...pos.entries()]
    for (let i = 0; i < items.length; i++) {
      const [idA, a] = items[i]
      for (let j = i + 1; j < items.length; j++) {
        const [, b] = items[j]
        let dx = b.x - a.x
        let dy = b.y - a.y
        let dist = Math.sqrt(dx * dx + dy * dy) || 1
        // Repulsion
        const force = 900 / (dist * dist)
        dx /= dist; dy /= dist
        a.vx -= dx * force
        a.vy -= dy * force
        b.vx += dx * force
        b.vy += dy * force
      }
    }
    // Attraction along edges
    edges.forEach(e => {
      const a = pos.get(e.source)
      const b = pos.get(e.target)
      if (!a || !b) return
      let dx = b.x - a.x
      let dy = b.y - a.y
      const dist = Math.sqrt(dx * dx + dy * dy) || 1
      const force = 0.02 * (dist - 140)
      dx /= dist; dy /= dist
      a.vx += dx * force
      a.vy += dy * force
      b.vx -= dx * force
      b.vy -= dy * force
    })
    // Integrate + center gravity
    items.forEach(([id, p]) => {
      p.vx *= 0.85
      p.vy *= 0.85
      p.x += p.vx
      p.y += p.vy
      p.x += (width / 2 - p.x) * 0.01
      p.y += (height / 2 - p.y) * 0.01
      p.x = Math.max(30, Math.min(width - 30, p.x))
      p.y = Math.max(30, Math.min(height - 30, p.y))
    })
  }
  return pos
}

export default function GraphExplorerPage() {
  const [graph, setGraph] = useState<SOCKnowledgeGraph | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [searchTerm, setSearchTerm] = useState('')
  const [activeTypes, setActiveTypes] = useState<Set<string>>(new Set(NODE_TYPES))
  const [zoom, setZoom] = useState(1)
  const [selected, setSelected] = useState<SOCGraphNode | null>(null)
  const dragRef = useRef<{ id: string; dx: number; dy: number } | null>(null)
  const [positions, setPositions] = useState<Map<string, { x: number; y: number; vx: number; vy: number }>>(new Map())

  const load = useCallback(() => {
    setLoading(true)
    setError(null)
    socService.getKnowledgeGraph(60)
      .then(g => {
        setGraph(g)
        setPositions(layoutGraph(g.nodes, g.edges))
      })
      .catch((err: any) => setError(err?.response?.data?.detail || err?.message || 'Failed to load knowledge graph'))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => { load() }, [load])

  const filteredNodes = useMemo(() => {
    if (!graph) return []
    const q = searchTerm.toLowerCase()
    return graph.nodes.filter(n =>
      activeTypes.has(n.type) &&
      (!q || n.label.toLowerCase().includes(q) || JSON.stringify(n.properties).toLowerCase().includes(q))
    )
  }, [graph, searchTerm, activeTypes])

  const filteredIds = useMemo(() => new Set(filteredNodes.map(n => n.id)), [filteredNodes])
  const filteredEdges = useMemo(() => {
    if (!graph) return []
    return graph.edges.filter(e => filteredIds.has(e.source) && filteredIds.has(e.target))
  }, [graph, filteredIds])

  const toggleType = (type: string) => {
    setActiveTypes(prev => {
      const next = new Set(prev)
      if (next.has(type)) next.delete(type)
      else next.add(type)
      return next
    })
  }

  const handlePointerDown = (e: ReactPointerEvent, node: SOCGraphNode) => {
    const p = positions.get(node.id)
    if (!p) return
    // p.x/p.y are in local SVG coordinates; e.clientX is screen space.
    // Convert the pointer delta into local space so dragging stays smooth under zoom.
    dragRef.current = { id: node.id, dx: e.clientX / zoom - p.x, dy: e.clientY / zoom - p.y }
    ;(e.target as Element).setPointerCapture?.(e.pointerId)
  }

  const handlePointerMove = (e: ReactPointerEvent) => {
    if (!dragRef.current) return
    const { id, dx, dy } = dragRef.current
    setPositions(prev => {
      const next = new Map(prev)
      const p = next.get(id)
      if (p) next.set(id, { ...p, x: e.clientX / zoom - dx, y: e.clientY / zoom - dy })
      return next
    })
  }

  const handlePointerUp = () => { dragRef.current = null }

  const centerOn = (node: SOCGraphNode) => {
    setSelected(node)
  }

  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="space-y-6">
      <PageHeader
        eyebrow="Threat Intelligence"
        title="Knowledge Graph"
        subtitle="Visual relationship mapping built from real threat intelligence — domains, IPs, malware, actors and campaigns."
        icon={<Share2 className="w-5 h-5" />}
        actions={
          <div className="flex items-center gap-2">
            <Button variant="outline" size="icon-sm" onClick={() => setZoom(z => Math.min(2.5, z * 1.2))} aria-label="Zoom in"><ZoomIn className="w-4 h-4" /></Button>
            <Button variant="outline" size="icon-sm" onClick={() => setZoom(z => Math.max(0.4, z / 1.2))} aria-label="Zoom out"><ZoomOut className="w-4 h-4" /></Button>
            <Button variant="outline" size="icon-sm" onClick={() => setZoom(1)} aria-label="Reset zoom"><Maximize2 className="w-4 h-4" /></Button>
            <Button variant="outline" size="icon-sm" onClick={load} disabled={loading} aria-label="Refresh graph"><RefreshCw className={cn('w-4 h-4', loading && 'animate-spin')} /></Button>
          </div>
        }
      />

      <div className="flex flex-col sm:flex-row items-start sm:items-center gap-3">
        <Input icon={<Search className="w-4 h-4" />} placeholder="Search entities in graph..." value={searchTerm} onChange={e => setSearchTerm(e.target.value)} className="w-96" />
        <div className="flex flex-wrap items-center gap-2">
          {NODE_TYPES.map(type => (
            <button
              key={type}
              onClick={() => toggleType(type)}
              className={cn(
                'text-xs px-2.5 py-1 rounded-lg border transition-colors',
                activeTypes.has(type)
                  ? 'border-border/60 bg-surface-card/40 text-text-primary'
                  : 'border-border/20 bg-transparent text-text-muted opacity-50'
              )}
            >
              <span className="inline-block w-2 h-2 rounded-full mr-1.5" style={{ background: TYPE_COLORS[type] }} />
              {TYPE_LABELS[type] ?? type}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl border border-danger-500/30 bg-danger-500/5 text-danger-300 text-sm flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 shrink-0" />
          <span>{error}</span>
          <Button variant="ghost" size="sm" onClick={load} className="ml-auto">Retry</Button>
        </div>
      )}

      <Card className="h-[560px] overflow-hidden relative bg-gradient-card">
        {loading && !graph ? (
          <div className="flex items-center justify-center h-full">
            <div className="flex gap-1">
              <span className="w-2 h-2 bg-primary-400 rounded-full animate-bounce" />
              <span className="w-2 h-2 bg-primary-400 rounded-full animate-bounce" style={{ animationDelay: '150ms' }} />
              <span className="w-2 h-2 bg-primary-400 rounded-full animate-bounce" style={{ animationDelay: '300ms' }} />
            </div>
          </div>
        ) : !graph?.nodes?.length ? (
          <EmptyState
            icon={Share2}
            title="No Graph Data"
            description="Run URL analyses to populate the knowledge graph. Domains, IP addresses, malware matches, and certificates will appear here automatically."
            className="h-full"
          />
        ) : filteredNodes.length === 0 ? (
          <EmptyState icon={Search} title="No matching nodes" description="No nodes match your filters or search query." compact className="h-full" />
        ) : (
          <svg
            className="w-full h-full select-none"
            style={{ touchAction: 'none' }}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerLeave={handlePointerUp}
          >
            <g transform={`scale(${zoom})`} style={{ transformOrigin: '450px 280px' }}>
              {/* Edges — glowing animated links */}
              {filteredEdges.map((edge, i) => {
                const a = positions.get(edge.source)
                const b = positions.get(edge.target)
                if (!a || !b) return null
                const dx = b.x - a.x
                const dy = b.y - a.y
                const len = Math.sqrt(dx * dx + dy * dy) || 1
                // Direction marker midpoint
                const mx = (a.x + b.x) / 2
                const my = (a.y + b.y) / 2
                return (
                  <g key={`e-${i}`} className="edge-group">
                    {/* Base line */}
                    <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="rgba(148,163,184,0.18)" strokeWidth={1.4} />
                    {/* Animated energy flow */}
                    <circle r={2} fill="#60A5FA" opacity={0.9}>
                      <animateMotion
                        dur={`${2 + (i % 3)}s`}
                        repeatCount="indefinite"
                        path={`M ${a.x} ${a.y} L ${b.x} ${b.y}`}
                      />
                    </circle>
                    {/* Direction arrowhead */}
                    <g transform={`translate(${mx} ${my}) rotate(${Math.atan2(dy, dx) * 180 / Math.PI})`}>
                      <polygon points="0,-3.5 7,0 0,3.5" fill="rgba(96,165,250,0.55)" />
                    </g>
                    {len > 90 && (
                      <text x={mx} y={my - 8} textAnchor="middle" className="fill-text-muted" style={{ fontSize: 8, fontWeight: 500 }}>
                        {edge.relation}
                      </text>
                    )}
                  </g>
                )
              })}
              {/* Nodes */}
              {filteredNodes.map(node => {
                const p = positions.get(node.id)
                if (!p) return null
                const color = TYPE_COLORS[node.type] ?? '#94A3B8'
                const isSelected = selected?.id === node.id
                return (
                  <g
                    key={node.id}
                    transform={`translate(${p.x} ${p.y})`}
                    className="cursor-pointer graph-node"
                    onPointerDown={e => handlePointerDown(e, node)}
                    onClick={() => centerOn(node)}
                  >
                    {/* Outer glow halo */}
                    <circle r={isSelected ? 30 : 24} fill="none" stroke={`${color}33`} strokeWidth={1} className="transition-all duration-300" />
                    {/* Pulsing inner core for selected nodes */}
                    {isSelected && (
                      <circle r={18} fill="none" stroke={color} strokeWidth={1.5} opacity={0.4}>
                        <animate attributeName="r" values="18;26;18" dur="2s" repeatCount="indefinite" />
                        <animate attributeName="opacity" values="0.4;0;0.4" dur="2s" repeatCount="indefinite" />
                      </circle>
                    )}
                    <circle
                      r={isSelected ? 22 : 17}
                      fill={`${color}22`}
                      stroke={color}
                      strokeWidth={isSelected ? 2.5 : 1.5}
                      className="transition-all duration-200"
                    />
                    <circle r={4} fill={color} />
                    <text y={32} textAnchor="middle" className="fill-text-secondary" style={{ fontSize: 11, fontWeight: 600 }}>
                      {node.label.length > 18 ? node.label.slice(0, 17) + '…' : node.label}
                    </text>
                  </g>
                )
              })}
            </g>
          </svg>
        )}

        {/* Legend */}
        {(graph?.nodes?.length ?? 0) > 0 && (
          <div className="absolute bottom-3 left-3 p-2 rounded-lg bg-surface-secondary/80 backdrop-blur border border-border/40 text-[10px] text-text-muted space-y-0.5">
            <p className="font-semibold uppercase tracking-wider text-text-secondary mb-1">Legend</p>
            {NODE_TYPES.filter(t => activeTypes.has(t)).map(t => (
              <p key={t} className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full" style={{ background: TYPE_COLORS[t]} } />
                {TYPE_LABELS[t] ?? t}
              </p>
            ))}
          </div>
        )}

        {/* Selected node panel */}
        {selected && (
          <div className="absolute top-3 right-3 w-72 p-4 rounded-xl bg-surface-secondary/95 backdrop-blur border border-border/50 shadow-xl">
            <div className="flex items-center justify-between mb-2">
              <Badge variant="info">{selected.type}</Badge>
              <button className="text-text-muted hover:text-text-primary" onClick={() => setSelected(null)}>✕</button>
            </div>
            <p className="text-sm font-semibold text-text-primary break-all mb-1">{selected.label}</p>
            {selected.risk_score != null && (
              <p className="text-xs mb-2">
                <span className={cn('font-bold', selected.risk_score >= 70 ? 'text-danger-500' : selected.risk_score >= 40 ? 'text-warning-500' : 'text-success-500')}>
                  Risk: {selected.risk_score}/100
                </span>
              </p>
            )}
            <div className="space-y-1 text-xs text-text-muted">
              {Object.entries(selected.properties || {}).slice(0, 5).map(([k, v]) => (
                <p key={k} className="truncate"><span className="text-text-secondary">{k}:</span> {String(v)}</p>
              ))}
            </div>
          </div>
        )}
      </Card>

      <div className="text-xs text-text-muted flex items-center justify-between">
        <span>{filteredNodes.length} nodes · {filteredEdges.length} edges</span>
        <span>Drag nodes to rearrange · scroll to zoom · click a node for details</span>
      </div>
    </motion.div>
  )
}
