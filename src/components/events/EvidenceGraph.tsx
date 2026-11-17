import { Network } from 'lucide-react'
import type { HuntNode, HuntEdge } from '@/lib/hunt-workbench'

interface Props {
  nodes: HuntNode[]
  edges: HuntEdge[]
  selectedId: string | null
  highlightedEventId?: string
  onSelect: (id: string | null) => void
}

export function EvidenceGraph({ nodes, edges, selectedId, highlightedEventId, onSelect }: Props) {
  // Bound the drawing, not the analysis. Every event remains in the evidence list.
  const ranked = [...nodes].sort((a, b) => b.eventIds.length - a.eventIds.length || a.id.localeCompare(b.id))
  const visible = [
    ...ranked.filter((node) => node.kind === 'host').slice(0, 6),
    ...ranked.filter((node) => node.kind === 'ip').slice(0, 6),
  ]
  const positions = new Map<string, { x: number; y: number }>()
  for (const kind of ['host', 'ip'] as const) {
    const row = visible.filter((node) => node.kind === kind)
    row.forEach((node, index) =>
      positions.set(node.id, {
        x: 90 + ((index + 0.5) * 780) / Math.max(row.length, 1),
        y: kind === 'host' ? 100 : 260,
      }),
    )
  }
  const visibleEdges = edges.filter((edge) => positions.has(edge.source) && positions.has(edge.target))

  return (
    <section
      className="overflow-hidden rounded-md border border-border-panel bg-bg-surface"
      aria-label="Evidence relationships"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-panel px-4 py-3">
        <h2 className="flex items-center gap-2 text-sm font-medium">
          <Network className="size-4 text-accent-primary" />
          Evidence map
        </h2>
        <div className="flex items-center gap-3 font-mono text-[10px] text-text-secondary">
          <span className="flex items-center gap-1.5">
            <span className="size-2 rounded-sm bg-accent-primary" />
            HOST
          </span>
          <span className="flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-status-pending" />
            IP
          </span>
          {selectedId && (
            <button className="text-accent-primary underline" onClick={() => onSelect(null)} type="button">
              Clear selection
            </button>
          )}
        </div>
      </div>
      {visible.length === 0 ? (
        <div className="flex min-h-72 flex-col items-center justify-center gap-3 px-6 text-center">
          <Network className="size-10 text-text-tertiary" strokeWidth={1} />
          <p className="text-sm text-text-secondary">The evidence tells the story.</p>
          <p className="max-w-sm text-xs leading-5 text-text-tertiary">
            Hosts and IPs appear here when they are present in your events. Load telemetry to trace their
            connections.
          </p>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <svg
            viewBox="0 0 960 355"
            className="min-w-[640px] w-full"
            role="group"
            aria-label="Hosts and IPs connected by shared events"
          >
            <defs>
              <pattern id="hunt-grid" width="24" height="24" patternUnits="userSpaceOnUse">
                <circle cx="1" cy="1" r="0.7" fill="var(--border-default)" />
              </pattern>
            </defs>
            <rect width="960" height="355" fill="url(#hunt-grid)" />
            <text x="20" y="35" fill="var(--text-tertiary)" fontSize="10" fontFamily="monospace">
              OBSERVED RELATIONSHIPS / NO INFERRED CAUSALITY
            </text>
            {visibleEdges.map((edge) => {
              const a = positions.get(edge.source)!
              const b = positions.get(edge.target)!
              const active =
                edge.source === selectedId ||
                edge.target === selectedId ||
                Boolean(highlightedEventId && edge.eventIds.includes(highlightedEventId))
              const curve =
                a.y === b.y
                  ? `M${a.x},${a.y} Q${(a.x + b.x) / 2},${a.y - 75} ${b.x},${b.y}`
                  : `M${a.x},${a.y} C${a.x},180 ${b.x},180 ${b.x},${b.y}`
              return (
                <path
                  key={edge.id}
                  d={curve}
                  fill="none"
                  stroke={active ? 'var(--accent-primary)' : 'var(--border-default)'}
                  strokeWidth={active ? 2 : 1}
                  opacity={active ? 1 : 0.7}
                >
                  <title>
                    {edge.eventIds.length} events contain both entities. This does not establish causality.
                  </title>
                </path>
              )
            })}
            {visible.map((node) => {
              const { x, y } = positions.get(node.id)!
              const selected = node.id === selectedId
              const active =
                selected || Boolean(highlightedEventId && node.eventIds.includes(highlightedEventId))
              const color = node.kind === 'host' ? 'var(--accent-primary)' : 'var(--status-pending)'
              return (
                <g
                  key={node.id}
                  role="button"
                  tabIndex={0}
                  aria-label={`${node.kind} ${node.value}, ${node.eventIds.length} events`}
                  aria-pressed={selected}
                  className="cursor-pointer outline-none [&:focus-visible_circle]:stroke-[var(--text-primary)]"
                  onClick={() => onSelect(selected ? null : node.id)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault()
                      onSelect(selected ? null : node.id)
                    }
                  }}
                >
                  <circle
                    cx={x}
                    cy={y}
                    r="30"
                    fill="var(--bg-primary)"
                    stroke={active ? color : 'var(--border-default)'}
                    strokeWidth={active ? 2 : 1}
                  />
                  {active && <circle cx={x} cy={y} r="36" fill="none" stroke={color} opacity="0.2" />}
                  {node.kind === 'host' ? (
                    <>
                      <rect
                        x={x - 10}
                        y={y - 9}
                        width="20"
                        height="14"
                        rx="2"
                        fill="none"
                        stroke={color}
                        strokeWidth="1.5"
                      />
                      <path d={`M${x},${y + 5} v5 m-6,0 h12`} stroke={color} fill="none" />
                    </>
                  ) : (
                    <>
                      <circle cx={x} cy={y} r="10" fill="none" stroke={color} />
                      <ellipse cx={x} cy={y} rx="4" ry="10" fill="none" stroke={color} />
                      <path d={`M${x - 10},${y} h20`} stroke={color} />
                    </>
                  )}
                  <text
                    x={x}
                    y={y + 51}
                    textAnchor="middle"
                    fill="var(--text-primary)"
                    fontSize="11"
                    fontFamily="monospace"
                  >
                    {node.value.length > 20 ? `${node.value.slice(0, 17)}…` : node.value}
                  </text>
                  <text x={x} y={y + 67} textAnchor="middle" fill="var(--text-secondary)" fontSize="10">
                    {node.eventIds.length} {node.eventIds.length === 1 ? 'event' : 'events'}
                  </text>
                  <title>{node.value}</title>
                </g>
              )
            })}
          </svg>
        </div>
      )}
      <p className="border-t border-border-panel px-4 py-2 text-[11px] text-text-secondary">
        Lines connect entities observed in the same event; they do not prove an attack path.{' '}
        {nodes.length > visible.length &&
          `Showing ${visible.length} of ${nodes.length} entities; all events remain searchable below.`}
      </p>
    </section>
  )
}
