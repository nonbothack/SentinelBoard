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
  const ranked = [...nodes].sort(
    (a, b) => b.eventIds.length - a.eventIds.length || a.id.localeCompare(b.id),
  )
  const groups = [
    {
      kind: 'host',
      label: 'Hosts',
      nodes: ranked.filter((node) => node.kind === 'host').slice(0, 6),
    },
    {
      kind: 'ip',
      label: 'IP addresses',
      nodes: ranked.filter((node) => node.kind === 'ip').slice(0, 6),
    },
  ]
  const visible = groups.flatMap((group) => group.nodes)
  const height = Math.max(...groups.map((group) => group.nodes.length), 1) * 56
  const positions = new Map<string, { x: number; y: number }>()
  groups.forEach((group, column) => {
    group.nodes.forEach((node, index) =>
      positions.set(node.id, {
        x: column === 0 ? 400 : 600,
        y: (height - group.nodes.length * 56) / 2 + index * 56 + 28,
      }),
    )
  })
  const visibleEdges = edges.filter(
    (edge) => positions.has(edge.source) && positions.has(edge.target),
  )

  return (
    <section aria-label="Evidence relationships">
      <div className="flex min-h-8 flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-medium">Evidence map</h2>
        {selectedId && (
          <button
            className="min-h-8 text-xs text-accent-primary hover:underline"
            onClick={() => onSelect(null)}
            type="button"
          >
            Clear selection
          </button>
        )}
      </div>
      {visible.length === 0 ? (
        <p className="py-4 text-sm leading-6 text-text-secondary">
          No hostnames or IP addresses in the replayed events.
        </p>
      ) : (
        <>
          <div
            className="mt-2 grid grid-cols-2 gap-4 text-xs text-text-secondary sm:gap-[20%]"
            aria-hidden="true"
          >
            {groups.map((group) => (
              <span key={group.kind}>{group.label}</span>
            ))}
          </div>
          <div className="relative mt-1 grid grid-cols-2 gap-4 sm:gap-[20%]">
            <svg
              viewBox={`0 0 1000 ${height}`}
              preserveAspectRatio="none"
              className="pointer-events-none absolute inset-0 hidden h-full w-full sm:block"
              aria-hidden="true"
            >
              {visibleEdges.map((edge) => {
                const a = positions.get(edge.source)!
                const b = positions.get(edge.target)!
                const active =
                  edge.source === selectedId ||
                  edge.target === selectedId ||
                  Boolean(highlightedEventId && edge.eventIds.includes(highlightedEventId))
                const bend = a.x === b.x ? (a.x === 400 ? 550 : 450) : 500
                const curve = `M${a.x},${a.y} C${bend},${a.y} ${bend},${b.y} ${b.x},${b.y}`
                return (
                  <path
                    key={edge.id}
                    d={curve}
                    fill="none"
                    stroke={active ? 'var(--accent-primary)' : 'var(--border-default)'}
                    strokeWidth={active ? 1.5 : 1}
                    vectorEffect="non-scaling-stroke"
                  />
                )
              })}
            </svg>
            {groups.map((group) => (
              <div
                key={group.kind}
                role="group"
                aria-label={group.label}
                className="relative flex min-w-0 flex-col justify-center gap-3 py-1.5"
              >
                {group.nodes.length === 0 && (
                  <p className="text-xs text-text-secondary">None observed</p>
                )}
                {group.nodes.map((node) => {
                  const selected = node.id === selectedId
                  const active =
                    selected ||
                    Boolean(highlightedEventId && node.eventIds.includes(highlightedEventId))
                  return (
                    <button
                      key={node.id}
                      type="button"
                      aria-label={`${node.kind} ${node.value}, ${node.eventIds.length} events`}
                      aria-pressed={selected}
                      title={`${node.value} · ${node.eventIds.length} events`}
                      className={`flex min-h-11 w-full min-w-0 flex-col items-start justify-center gap-1 sm:flex-row sm:items-center sm:justify-between sm:gap-2 border-l-2 bg-bg-primary px-3 py-2 text-left hover:bg-bg-secondary ${selected ? 'border-accent-primary bg-bg-tertiary' : active ? 'border-accent-primary' : 'border-border-default'}`}
                      onClick={() => onSelect(selected ? null : node.id)}
                    >
                      <span className="min-w-0 break-all font-mono text-xs sm:truncate">
                        {node.value}
                      </span>
                      <span className="shrink-0 text-xs tabular-nums text-text-secondary">
                        {node.eventIds.length} {node.eventIds.length === 1 ? 'event' : 'events'}
                      </span>
                    </button>
                  )
                })}
              </div>
            ))}
          </div>
          <p className="mt-2 text-xs leading-5 text-text-secondary">
            <span className="hidden sm:inline">
              Lines join entities in the same event, not an attack path.{' '}
            </span>
            Select a host or IP to filter the evidence.
          </p>
        </>
      )}
      {nodes.length > visible.length && (
        <p className="mt-1 text-xs leading-5 text-text-secondary">
          Showing {visible.length} of {nodes.length} entities; all events remain searchable below.
        </p>
      )}
    </section>
  )
}
