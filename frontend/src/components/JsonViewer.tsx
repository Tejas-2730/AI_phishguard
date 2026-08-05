import React, { useState, useMemo } from 'react'
import { ChevronDown, ChevronRight, Copy, Check, Search, Minimize2, Maximize2 } from 'lucide-react'

interface JsonViewerProps {
  data: any
}

export default function JsonViewer({ data }: JsonViewerProps) {
  const [searchQuery, setSearchQuery] = useState('')
  const [copied, setCopied] = useState(false)
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})

  // Recursive function to generate all paths
  const getAllPaths = (obj: any, currentPath = ''): string[] => {
    let paths: string[] = []
    if (obj && typeof obj === 'object') {
      Object.keys(obj).forEach(key => {
        const nextPath = currentPath ? `${currentPath}.${key}` : key
        paths.push(nextPath)
        paths = paths.concat(getAllPaths(obj[key], nextPath))
      })
    }
    return paths
  }

  const allPaths = useMemo(() => getAllPaths(data), [data])

  // Expand all by resetting/pre-populating the expanded state
  const expandAll = () => {
    const next: Record<string, boolean> = {}
    allPaths.forEach(path => {
      next[path] = true
    })
    setExpanded(next)
  }

  // Collapse all by setting all paths to false
  const collapseAll = () => {
    const next: Record<string, boolean> = {}
    allPaths.forEach(path => {
      next[path] = false
    })
    setExpanded(next)
  }

  const handleCopy = () => {
    navigator.clipboard.writeText(JSON.stringify(data, null, 2))
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  const togglePath = (path: string) => {
    setExpanded(prev => ({
      ...prev,
      [path]: !prev[path]
    }))
  }

  // Check if a path is expanded (default to true if not defined)
  const isExpanded = (path: string) => {
    if (expanded[path] === undefined) return true // Default to expanded
    return expanded[path]
  }

  return (
    <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 rounded-2xl overflow-hidden shadow-sm flex flex-col h-[500px] w-full">
      {/* Controls Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 bg-slate-50 dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800">
        <div className="relative flex-1 min-w-[200px] max-w-sm">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
          <input
            type="text"
            placeholder="Search keys or values..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-9 pr-3 py-1.5 text-xs font-semibold bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-800 dark:text-slate-100 placeholder-slate-400 focus:outline-none focus:border-blue-500"
          />
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={expandAll}
            className="flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-bold text-slate-650 dark:text-slate-350 hover:bg-slate-105 dark:hover:bg-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 transition-colors"
          >
            <Maximize2 className="h-3 w-3" />
            Expand All
          </button>
          <button
            onClick={collapseAll}
            className="flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-bold text-slate-650 dark:text-slate-350 hover:bg-slate-105 dark:hover:bg-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 transition-colors"
          >
            <Minimize2 className="h-3 w-3" />
            Collapse All
          </button>
          <button
            onClick={handleCopy}
            className="flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-bold text-white bg-blue-600 hover:bg-blue-700 dark:bg-blue-500 dark:hover:bg-blue-600 rounded-lg transition-colors shadow-sm"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5" />
                Copied
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copy JSON
              </>
            )}
          </button>
        </div>
      </div>

      {/* JSON Node Tree */}
      <div className="flex-1 overflow-auto p-4 font-mono text-xs leading-relaxed select-text bg-white dark:bg-slate-950 text-slate-800 dark:text-slate-100">
        <JsonNode
          value={data}
          name="root"
          depth={0}
          path=""
          isLast={true}
          searchQuery={searchQuery.toLowerCase()}
          isExpanded={isExpanded}
          togglePath={togglePath}
        />
      </div>
    </div>
  )
}

interface JsonNodeProps {
  value: any
  name: string
  depth: number
  path: string
  isLast: boolean
  searchQuery: string
  isExpanded: (path: string) => boolean
  togglePath: (path: string) => void
}

function JsonNode({
  value,
  name,
  depth,
  path,
  isLast,
  searchQuery,
  isExpanded,
  togglePath
}: JsonNodeProps) {
  const isObject = value !== null && typeof value === 'object'
  const isArray = Array.isArray(value)
  const isNodeExpanded = isExpanded(path)

  const displayName = name && !isNaN(Number(name)) ? name : `"${name}"`

  // Render highlighted text
  const renderHighlighted = (text: string, isKey: boolean) => {
    if (!searchQuery) {
      return (
        <span className={isKey ? 'text-purple-600 dark:text-purple-400 font-bold' : 'text-slate-800 dark:text-slate-100'}>
          {text}
        </span>
      )
    }
    const idx = text.toLowerCase().indexOf(searchQuery)
    if (idx === -1) {
      return (
        <span className={isKey ? 'text-purple-600 dark:text-purple-400 font-bold' : 'text-slate-800 dark:text-slate-100'}>
          {text}
        </span>
      )
    }
    return (
      <span className={isKey ? 'text-purple-600 dark:text-purple-400 font-bold' : 'text-slate-800 dark:text-slate-100'}>
        {text.substring(0, idx)}
        <mark className="bg-yellow-250 dark:bg-yellow-805 text-slate-900 dark:text-white px-0.5 rounded">
          {text.substring(idx, idx + searchQuery.length)}
        </mark>
        {text.substring(idx + searchQuery.length)}
      </span>
    )
  }

  if (isObject) {
    const keys = Object.keys(value)
    const totalKeys = keys.length
    const brackets = isArray ? ['[', ']'] : ['{', '}']

    if (totalKeys === 0) {
      return (
        <div style={{ marginLeft: depth > 0 ? '1rem' : 0 }}>
          {name && (
            <span>
              {renderHighlighted(displayName, true)}
              <span className="text-slate-400 dark:text-slate-500">: </span>
            </span>
          )}
          <span className="text-slate-400 dark:text-slate-500">{brackets[0]}{brackets[1]}</span>
          {!isLast && <span className="text-slate-400 dark:text-slate-500">,</span>}
        </div>
      )
    }

    return (
      <div style={{ marginLeft: depth > 0 ? '1rem' : 0 }} className="relative">
        <div className="flex items-center group">
          <button
            onClick={() => path && togglePath(path)}
            className={`p-0.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-400 transition-colors mr-0.5 ${!path ? 'opacity-0 cursor-default' : ''}`}
            aria-label={isNodeExpanded ? 'Collapse' : 'Expand'}
          >
            {isNodeExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
          </button>
          
          {name && (
            <span className="cursor-pointer" onClick={() => path && togglePath(path)}>
              {renderHighlighted(displayName, true)}
              <span className="text-slate-400 dark:text-slate-500">: </span>
            </span>
          )}
          
          <span className="text-slate-400 dark:text-slate-500 font-semibold">{brackets[0]}</span>
          {!isNodeExpanded && (
            <span
              onClick={() => path && togglePath(path)}
              className="text-slate-400 text-[10px] bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded px-1.5 py-0.5 mx-1 cursor-pointer hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              {totalKeys} {totalKeys === 1 ? 'item' : 'items'}
            </span>
          )}
          {!isNodeExpanded && <span className="text-slate-400 dark:text-slate-500 font-semibold">{brackets[1]}</span>}
          {!isNodeExpanded && !isLast && <span className="text-slate-400 dark:text-slate-500">,</span>}
        </div>

        {isNodeExpanded && (
          <div className="border-l border-slate-200 dark:border-slate-800/80 ml-2.5 pl-1.5">
            {keys.map((key, index) => {
              const childPath = path ? `${path}.${key}` : key
              return (
                <JsonNode
                  key={key}
                  name={key}
                  value={value[key]}
                  depth={depth + 1}
                  path={childPath}
                  isLast={index === totalKeys - 1}
                  searchQuery={searchQuery}
                  isExpanded={isExpanded}
                  togglePath={togglePath}
                />
              )
            })}
          </div>
        )}

        {isNodeExpanded && (
          <div className="pl-5 text-slate-400 dark:text-slate-500 font-semibold">
            {brackets[1]}
            {!isLast && <span className="text-slate-400 dark:text-slate-500">,</span>}
          </div>
        )}
      </div>
    )
  }

  // Primitive value
  let valueSpan = null
  const valueStr = String(value)

  if (typeof value === 'string') {
    valueSpan = (
      <span className="text-emerald-650 dark:text-emerald-400 font-medium">
        "{renderHighlighted(valueStr, false)}"
      </span>
    )
  } else if (typeof value === 'number') {
    valueSpan = <span className="text-blue-650 dark:text-blue-400 font-bold">{valueStr}</span>
  } else if (typeof value === 'boolean') {
    valueSpan = <span className="text-orange-600 dark:text-orange-400 font-bold">{valueStr}</span>
  } else if (value === null) {
    valueSpan = <span className="text-slate-400 dark:text-slate-500 font-extrabold italic">null</span>
  } else {
    valueSpan = <span>{valueStr}</span>
  }

  return (
    <div style={{ marginLeft: depth > 0 ? '1.25rem' : 0 }} className="pl-4">
      {name && (
        <span>
          {renderHighlighted(displayName, true)}
          <span className="text-slate-400 dark:text-slate-500">: </span>
        </span>
      )}
      {valueSpan}
      {!isLast && <span className="text-slate-400 dark:text-slate-500">,</span>}
    </div>
  )
}
