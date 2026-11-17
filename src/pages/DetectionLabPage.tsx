import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import {
  ArrowRight,
  Braces,
  Check,
  ChevronRight,
  Download,
  FileJson,
  FlaskConical,
  Focus,
  Pause,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Upload,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import { useAuth } from '@/contexts/AuthContext'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { SeverityBadge } from '@/components/ioc/SeverityBadge'
import { EvidenceGraph } from '@/components/events/EvidenceGraph'
import { supabase } from '@/lib/supabase'
import { buildEvidenceGraph, buildHuntReport, parseHuntFile } from '@/lib/hunt-workbench'
import {
  DETECTION_RULES,
  evaluateDetections,
  generateSigma,
  isWindowsProcessCreationEvent,
  normalizeDetectionFields,
} from '@/lib/detection-engine'
import type { DetectionCondition, DetectionField, DetectionRule } from '@/lib/detection-engine'
import type { Event as SecurityEvent } from '@/types/database'

const controlClass =
  'h-8 min-w-0 rounded border border-border-default bg-bg-input px-2 text-xs text-text-primary focus-visible:outline-2 focus-visible:outline-accent-primary'
const fields: DetectionField[] = [
  'Image',
  'CommandLine',
  'ParentImage',
  'User',
  'DestinationIp',
  'DestinationPort',
]
const initialRules = () =>
  DETECTION_RULES.map((rule) => ({
    ...rule,
    conditions: rule.conditions.map((condition) => ({ ...condition })),
  }))
const emptyEvents: SecurityEvent[] = []

function customDraft(rule: DetectionRule, index: number): DetectionRule {
  if (rule.custom) return rule
  return {
    ...rule,
    custom: true,
    id: crypto.randomUUID(),
    title: `Custom Windows process detection ${index + 1}`,
    description:
      'Analyst-defined Windows process creation conditions. Validate intent, field mappings and false positives before deployment.',
    techniqueId: '',
    tactic: '',
    level: 'info',
    falsepositives: ['Review legitimate administrative activity that satisfies these edited conditions.'],
  }
}

function downloadFile(contents: string, filename: string, type: string) {
  const url = URL.createObjectURL(new Blob([contents], { type }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function time(value: string) {
  const date = new Date(value)
  return Number.isFinite(date.getTime()) ? date.toISOString().slice(11, 19) : 'Unknown'
}

export function DetectionLabPage() {
  const { user } = useAuth()
  const fileInput = useRef<HTMLInputElement>(null)
  const [localFile, setLocalFile] = useState<{ name: string; events: SecurityEvent[] } | null>(null)
  const [fileError, setFileError] = useState('')
  const [readingFile, setReadingFile] = useState(false)
  const [rules, setRules] = useState(initialRules)
  const [ruleIndex, setRuleIndex] = useState(0)
  const [query, setQuery] = useState('')
  const [selectedNode, setSelectedNode] = useState<string | null>(null)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [matchedOnly, setMatchedOnly] = useState(false)
  const [panel, setPanel] = useState<'evidence' | 'rule'>('evidence')
  const [replayIndex, setReplayIndex] = useState<number | null>(null)
  const [playing, setPlaying] = useState(false)
  const [showSigma, setShowSigma] = useState(false)
  const workspace = useQuery({
    queryKey: ['hunt-events', user?.id],
    enabled: Boolean(user) && !localFile,
    queryFn: async () => {
      const { data, error } = await supabase
        .from('events')
        .select('*')
        .eq('user_id', user!.id)
        .order('event_time', { ascending: false })
        .limit(500)
      if (error) throw error
      return (data ?? []) as SecurityEvent[]
    },
    // Freeze a snapshot during a replay. Refresh is an explicit action.
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
  const sourceEvents = localFile?.events ?? workspace.data ?? emptyEvents
  const sorted = useMemo(
    () =>
      [...sourceEvents].sort(
        (a, b) => Date.parse(a.event_time) - Date.parse(b.event_time) || a.id.localeCompare(b.id),
      ),
    [sourceEvents],
  )
  const cursor = replayIndex === null ? sorted.length : Math.min(replayIndex, sorted.length)
  const events = useMemo(() => sorted.slice(0, cursor), [sorted, cursor])
  const matches = useMemo(() => evaluateDetections(events, rules), [events, rules])
  const matchIds = useMemo(() => new Set(matches.map((match) => match.eventId)), [matches])
  const graph = useMemo(() => buildEvidenceGraph(events), [events])
  const snapshotGraph = useMemo(() => buildEvidenceGraph(sorted), [sorted])
  const activeNode = snapshotGraph.nodes.find((node) => node.id === selectedNode)
  const visibleEvents = useMemo(() => {
    const keyword = query.trim().toLowerCase()
    return events.filter(
      (event) =>
        (!matchedOnly || matchIds.has(event.id)) &&
        (!activeNode || activeNode.eventIds.includes(event.id)) &&
        (!keyword ||
          [
            event.title,
            event.hostname,
            event.source_ip,
            event.dest_ip,
            ...Object.values(normalizeDetectionFields(event)),
          ].some((value) => value?.toLowerCase().includes(keyword))),
    )
  }, [events, matchedOnly, matchIds, activeNode, query])
  const selectedEvent = visibleEvents.find((event) => event.id === selectedId) ?? visibleEvents.at(-1)
  const selectedMatches = matches.filter((match) => match.eventId === selectedEvent?.id)
  const selectedRule = rules[ruleIndex]
  const eligibleCount = events.filter(isWindowsProcessCreationEvent).length
  const sourceLabel = localFile ? `Local file: ${localFile.name}` : 'Workspace snapshot · latest 500 events'
  const isLoading = !localFile && workspace.isPending
  const isError = !localFile && workspace.isError
  const invalidRule =
    !selectedRule.title.trim() || selectedRule.conditions.some((condition) => !condition.value.trim())
  const sigma = invalidRule ? '# Enter a non-empty value for every condition.' : generateSigma(selectedRule)

  useEffect(() => {
    if (!playing) return
    const timer = window.setTimeout(() => {
      setReplayIndex(Math.min(cursor + 1, sorted.length))
      if (cursor + 1 >= sorted.length) setPlaying(false)
    }, 700)
    return () => window.clearTimeout(timer)
  }, [playing, sorted.length, cursor])

  function resetView() {
    setPlaying(false)
    setReplayIndex(null)
    setSelectedNode(null)
    setSelectedId(null)
    setQuery('')
    setMatchedOnly(false)
  }

  async function loadFile(file?: File) {
    if (!file) return
    setReadingFile(true)
    setFileError('')
    try {
      if (file.size > 2 * 1024 * 1024) throw new Error('Choose a log file smaller than 2 MB.')
      const loaded = parseHuntFile(await file.text(), file.name)
      setLocalFile({ name: file.name, events: loaded })
      resetView()
      toast.success(`${loaded.length} events loaded locally. Nothing was uploaded.`)
    } catch (error) {
      setFileError(error instanceof Error ? error.message : 'The log file could not be read.')
    } finally {
      setReadingFile(false)
      if (fileInput.current) fileInput.current.value = ''
    }
  }

  function updateCondition(index: number, change: Partial<DetectionCondition>) {
    setRules((current) =>
      current.map((rule, position) =>
        position === ruleIndex
          ? {
              ...customDraft(rule, position),
              conditions: rule.conditions.map((condition, conditionIndex) =>
                conditionIndex === index ? { ...condition, ...change } : condition,
              ),
            }
          : rule,
      ),
    )
  }

  function changeTab(event: KeyboardEvent<HTMLDivElement>) {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return
    event.preventDefault()
    const next =
      event.key === 'Home'
        ? 'evidence'
        : event.key === 'End'
          ? 'rule'
          : panel === 'evidence'
            ? 'rule'
            : 'evidence'
    setPanel(next)
    document.getElementById(`${next}-tab`)?.focus()
  }

  function exportReport() {
    const visibleIds = new Set(visibleEvents.map((event) => event.id))
    const report = buildHuntReport({
      events: visibleEvents,
      matches: matches.filter((match) => visibleIds.has(match.eventId)),
      rules,
      sourceLabel: `${sourceLabel}; ${visibleEvents.length} of ${sorted.length} events; replay ${cursor}/${sorted.length}; search ${query || '(none)'}; entity ${activeNode?.value ?? '(all)'}; matches only ${matchedOnly ? 'yes' : 'no'}`,
    })
    downloadFile(report, 'sentinelboard-investigation.md', 'text/markdown;charset=utf-8')
  }

  return (
    <div className="min-h-0 flex-1 overflow-y-auto" aria-labelledby="detection-lab-title">
      <header className="border-b border-border-panel bg-bg-surface px-4 py-4 sm:px-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="mb-2 flex items-center gap-2 font-mono text-[10px] uppercase tracking-widest text-accent-primary">
              <FlaskConical className="size-3.5" />
              SentinelBoard / detection engineering
            </div>
            <h1 id="detection-lab-title" className="text-2xl font-semibold tracking-tight">
              Detection Lab<span className="text-accent-primary">.</span>
            </h1>
            <p className="mt-1 text-xs text-text-secondary">
              Follow the evidence. Test the hypothesis. Write the detection.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInput}
              type="file"
              accept=".json,.jsonl,.ndjson,application/json"
              aria-label="Load local event file"
              className="sr-only"
              onChange={(event) => void loadFile(event.target.files?.[0])}
            />
            <Button
              size="sm"
              variant="outline"
              disabled={readingFile}
              onClick={() => fileInput.current?.click()}
            >
              <Upload />
              {readingFile ? 'Reading…' : 'Load local file'}
            </Button>
            <Button size="sm" disabled={visibleEvents.length === 0 || isError} onClick={exportReport}>
              <Download />
              Export investigation
            </Button>
          </div>
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-3 text-xs">
          <span
            className={`inline-flex items-center gap-2 rounded border px-2 py-1 ${localFile ? 'border-status-pending/40 text-status-pending' : 'border-border-default text-text-secondary'}`}
          >
            <span
              className={`size-1.5 rounded-full ${localFile ? 'bg-status-pending' : 'bg-accent-primary'}`}
            />
            {localFile ? 'LOCAL ANALYSIS' : 'WORKSPACE SNAPSHOT'}
          </span>
          <span className="max-w-md truncate font-mono text-text-secondary">
            {localFile?.name ?? 'Latest 500 events · read only'}
          </span>
          {localFile ? (
            <button
              className="text-accent-primary hover:underline"
              onClick={() => {
                setLocalFile(null)
                resetView()
              }}
              type="button"
            >
              Return to workspace
            </button>
          ) : (
            <button
              className="inline-flex items-center gap-1 text-accent-primary hover:underline disabled:opacity-50"
              disabled={workspace.isFetching}
              onClick={() => {
                resetView()
                void workspace.refetch()
              }}
              type="button"
            >
              <RefreshCw className="size-3" />
              Refresh snapshot
            </button>
          )}
          <span className="ml-auto hidden items-center gap-1.5 text-text-tertiary md:inline-flex">
            <ShieldCheck className="size-3.5" />
            Analysis runs in your browser
          </span>
        </div>
      </header>

      <div className="space-y-4 p-3 sm:p-6">
        {fileError && (
          <div role="alert" className="border-l-2 border-severity-critical bg-bg-secondary p-3 text-sm">
            {fileError}
          </div>
        )}
        {isError && (
          <div role="alert" className="border-l-2 border-severity-critical bg-bg-secondary p-3 text-sm">
            Workspace events could not be loaded.{' '}
            <button
              className="text-accent-primary underline"
              onClick={() => void workspace.refetch()}
              type="button"
            >
              Retry
            </button>{' '}
            or load a local file.
          </div>
        )}
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          {[
            {
              label: 'EVENTS REPLAYED',
              value: events.length,
              detail: `${visibleEvents.length} in filtered view · ${sorted.length} total`,
              color: 'text-text-primary',
            },
            {
              label: 'RULE MATCHES',
              value: matches.length,
              detail: `${matchIds.size} replayed events need review`,
              color: 'text-severity-high',
            },
            {
              label: 'OBSERVED ENTITIES',
              value: graph.nodes.length,
              detail: 'Hosts and IP addresses',
              color: 'text-accent-primary',
            },
            {
              label: 'ELIGIBLE TELEMETRY',
              value: eligibleCount,
              detail: 'Windows process creation',
              color: 'text-status-pending',
            },
          ].map((stat) => (
            <div key={stat.label} className="rounded-md border border-border-panel bg-bg-secondary px-4 py-3">
              <div className="font-mono text-[10px] tracking-wider text-text-secondary">{stat.label}</div>
              <div className={`my-1 font-mono text-3xl tracking-tight ${stat.color}`}>
                {isLoading || (isError && !workspace.data) ? '—' : stat.value.toString().padStart(2, '0')}
              </div>
              <div className="text-[11px] text-text-tertiary">{stat.detail}</div>
            </div>
          ))}
        </div>

        {!isLoading && !isError && sorted.length === 0 && (
          <div className="rounded-md border border-accent-primary/30 bg-bg-secondary p-4">
            <h2 className="text-sm font-medium">Start with a question. Bring the evidence.</h2>
            <p className="mt-2 max-w-3xl text-xs leading-5 text-text-secondary">
              Load your own event JSON to analyze it privately, or{' '}
              <Link to="/events" className="text-accent-primary underline">
                import events into your workspace
              </Link>
              . The map uses hosts and IPs; the six starter rules inspect Windows process creation telemetry.
            </p>
            <div className="mt-3 flex flex-wrap gap-4 text-[11px] text-text-secondary">
              <span>
                <span className="font-mono text-accent-primary">01</span> Load telemetry
              </span>
              <ChevronRight className="size-3" />
              <span>
                <span className="font-mono text-accent-primary">02</span> Trace relationships
              </span>
              <ChevronRight className="size-3" />
              <span>
                <span className="font-mono text-accent-primary">03</span> Tune & export
              </span>
            </div>
          </div>
        )}
        {isLoading && (
          <div
            role="status"
            className="animate-pulse rounded border border-border-panel bg-bg-secondary p-4 text-sm text-text-secondary"
          >
            Loading your evidence snapshot…
          </div>
        )}

        <div className="grid min-w-0 gap-4 2xl:grid-cols-[minmax(0,1fr)_400px] xl:grid-cols-[minmax(0,1fr)_360px]">
          <div className="min-w-0 space-y-4">
            <EvidenceGraph
              nodes={graph.nodes}
              edges={graph.edges}
              selectedId={selectedNode}
              highlightedEventId={selectedEvent?.id}
              onSelect={(id) => {
                setSelectedNode(id)
                setSelectedId(null)
              }}
            />
            <section
              className="rounded-md border border-border-panel bg-bg-secondary p-3"
              aria-label="Timeline replay"
            >
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-mono text-[10px] tracking-widest text-text-secondary">TIMELINE REPLAY</h2>
                <span className="font-mono text-[10px] text-text-secondary">
                  {cursor} / {sorted.length} EVENTS
                  {events.at(-1) ? ` · ${time(events.at(-1)!.event_time)} UTC` : ''}
                </span>
              </div>
              <div className="flex items-center gap-3">
                <Button
                  variant="outline"
                  size="icon-sm"
                  aria-label={playing ? 'Pause replay' : 'Play replay'}
                  disabled={!sorted.length}
                  onClick={() => {
                    if (!playing && cursor >= sorted.length) setReplayIndex(0)
                    setPlaying(!playing)
                  }}
                >
                  {playing ? <Pause /> : <Play />}
                </Button>
                <input
                  aria-label="Replay position"
                  type="range"
                  className="min-w-0 flex-1 accent-[var(--accent-primary)]"
                  min="0"
                  max={Math.max(sorted.length, 1)}
                  value={cursor}
                  disabled={!sorted.length}
                  onChange={(event) => {
                    setPlaying(false)
                    setReplayIndex(Number(event.target.value))
                  }}
                />
                <Button
                  size="icon-sm"
                  variant="ghost"
                  aria-label="Show full timeline"
                  disabled={!sorted.length}
                  onClick={() => {
                    setPlaying(false)
                    setReplayIndex(null)
                  }}
                >
                  <RotateCcw />
                </Button>
              </div>
              <p className="mt-2 text-[10px] text-text-tertiary">
                Chronological order; one event per step. Replay speed does not represent elapsed incident
                time.
              </p>
            </section>

            <section
              className="overflow-hidden rounded-md border border-border-panel bg-bg-surface"
              aria-label="Event evidence"
            >
              <div className="flex flex-wrap items-center gap-2 border-b border-border-panel p-3">
                <div className="relative min-w-36 flex-1">
                  <Search className="absolute left-2 top-2 size-4 text-text-tertiary" />
                  <Input
                    className="h-8 pl-8 text-xs"
                    aria-label="Search evidence"
                    placeholder="Search host, IP, process, command…"
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                  />
                </div>
                <button
                  type="button"
                  aria-pressed={matchedOnly}
                  className={`flex h-8 items-center gap-1.5 rounded border px-2 text-xs ${matchedOnly ? 'border-accent-primary text-accent-primary' : 'border-border-default text-text-secondary'}`}
                  onClick={() => setMatchedOnly(!matchedOnly)}
                >
                  <Focus className="size-3.5" />
                  Matches only
                </button>
              </div>
              {activeNode && (
                <div className="flex items-center justify-between gap-2 border-b border-border-panel bg-bg-tertiary px-3 py-2 text-xs">
                  <span className="truncate">
                    Entity: <span className="font-mono text-accent-primary">{activeNode.value}</span>
                  </span>
                  <button
                    type="button"
                    aria-label="Clear entity filter"
                    onClick={() => setSelectedNode(null)}
                  >
                    <X className="size-3.5" />
                  </button>
                </div>
              )}
              <div className="flex justify-between border-b border-border-subtle px-4 py-2 font-mono text-[10px] uppercase tracking-wider text-text-tertiary">
                <span>Time / observation</span>
                <span>{visibleEvents.length} events</span>
              </div>
              <div className="max-h-[420px] overflow-y-auto">
                {visibleEvents.length === 0 ? (
                  <p className="p-6 text-center text-xs leading-5 text-text-secondary">
                    {events.length
                      ? 'No events match this view. Clear a filter or move the replay forward.'
                      : 'Events will appear here when telemetry is available.'}
                  </p>
                ) : (
                  visibleEvents.map((event) => (
                    <button
                      key={event.id}
                      type="button"
                      onClick={() => {
                        setSelectedId(event.id)
                        setPanel('evidence')
                      }}
                      aria-pressed={event.id === selectedEvent?.id}
                      className={`flex w-full items-start gap-3 border-b border-border-subtle border-l-2 px-3 py-3 text-left transition-colors ${event.id === selectedEvent?.id ? 'border-l-accent-primary bg-bg-tertiary' : 'border-l-transparent hover:bg-bg-secondary'}`}
                    >
                      <span className="mt-0.5 shrink-0 font-mono text-[10px] text-text-tertiary">
                        {time(event.event_time)}
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-xs font-medium">{event.title}</span>
                        <span className="mt-1 block truncate font-mono text-[10px] text-text-secondary">
                          {event.hostname ?? event.source_ip ?? event.source}
                          {event.is_sample ? ' · fictional telemetry' : ''}
                        </span>
                      </span>
                      {matchIds.has(event.id) && (
                        <span className="mt-0.5 rounded border border-severity-high/30 bg-severity-high/10 px-1.5 py-0.5 text-[9px] font-semibold text-severity-high">
                          MATCH
                        </span>
                      )}
                    </button>
                  ))
                )}
              </div>
            </section>
          </div>

          <aside className="min-w-0 self-start overflow-hidden rounded-md border border-border-panel bg-bg-secondary">
            <div
              className="flex border-b border-border-panel"
              role="tablist"
              aria-label="Analysis panels"
              onKeyDown={changeTab}
            >
              <button
                id="evidence-tab"
                type="button"
                role="tab"
                aria-selected={panel === 'evidence'}
                tabIndex={panel === 'evidence' ? 0 : -1}
                aria-controls="evidence-panel"
                onClick={() => setPanel('evidence')}
                className={`flex flex-1 items-center justify-center gap-2 border-b-2 py-3 text-xs ${panel === 'evidence' ? 'border-accent-primary text-accent-primary' : 'border-transparent text-text-secondary'}`}
              >
                <FileJson className="size-3.5" />
                Evidence
              </button>
              <button
                id="rule-tab"
                type="button"
                role="tab"
                aria-selected={panel === 'rule'}
                tabIndex={panel === 'rule' ? 0 : -1}
                aria-controls="rule-panel"
                onClick={() => setPanel('rule')}
                className={`flex flex-1 items-center justify-center gap-2 border-b-2 py-3 text-xs ${panel === 'rule' ? 'border-accent-primary text-accent-primary' : 'border-transparent text-text-secondary'}`}
              >
                <SlidersHorizontal className="size-3.5" />
                Rule studio
              </button>
            </div>
            {panel === 'evidence' ? (
              <div
                id="evidence-panel"
                role="tabpanel"
                aria-labelledby="evidence-tab"
                className="space-y-4 p-4"
              >
                {!selectedEvent ? (
                  <div className="space-y-3 py-6 text-center">
                    <Braces className="mx-auto size-8 text-text-tertiary" />
                    <h2 className="text-sm">Every conclusion needs evidence.</h2>
                    <p className="text-xs leading-5 text-text-secondary">
                      Select an event to inspect its raw fields and the exact conditions behind each
                      detection.
                    </p>
                    <Button variant="outline" size="sm" onClick={() => setPanel('rule')}>
                      Explore the rules <ArrowRight />
                    </Button>
                  </div>
                ) : (
                  <>
                    <div>
                      <div className="mb-3 flex flex-wrap gap-2">
                        <SeverityBadge severity={selectedEvent.severity} />
                        <span className="rounded border border-border-default px-2 py-0.5 text-[10px] text-text-secondary">
                          {selectedEvent.source.replaceAll('_', ' ')}
                        </span>
                      </div>
                      <h2 className="break-words text-base font-medium">{selectedEvent.title}</h2>
                      <p className="mt-2 font-mono text-[10px] text-text-secondary">
                        {new Date(selectedEvent.event_time).toISOString()}
                      </p>
                      {selectedEvent.is_sample && (
                        <p className="mt-2 text-xs text-status-pending">
                          Fictional telemetry · source marked as sample
                        </p>
                      )}
                    </div>
                    {selectedEvent.description && (
                      <p className="break-words text-xs leading-5 text-text-secondary">
                        {selectedEvent.description}
                      </p>
                    )}
                    <div className="space-y-2 border-t border-border-panel pt-3">
                      <h3 className="font-mono text-[10px] tracking-wider text-text-tertiary">
                        DETECTION REASONING
                      </h3>
                      {selectedMatches.length ? (
                        selectedMatches.map((match) => {
                          const rule = rules.find((item) => item.id === match.ruleId)!
                          return (
                            <div
                              key={match.ruleId}
                              className="rounded border border-severity-high/25 bg-bg-primary p-3"
                            >
                              <button
                                type="button"
                                className="text-left text-xs font-medium text-severity-high hover:underline"
                                onClick={() => {
                                  setRuleIndex(rules.indexOf(rule))
                                  setPanel('rule')
                                }}
                              >
                                {rule.title} <ChevronRight className="inline size-3" />
                              </button>
                              <ul className="mt-2 space-y-2">
                                {match.reasons.map((reason, index) => (
                                  <li
                                    key={index}
                                    className="flex items-start gap-1.5 break-all font-mono text-[10px] leading-4 text-text-secondary"
                                  >
                                    <Check className="mt-0.5 size-3 shrink-0 text-status-success" />
                                    {reason}
                                  </li>
                                ))}
                              </ul>
                              {rule.techniqueId && (
                                <Link
                                  className="mt-2 inline-block font-mono text-[10px] text-accent-primary hover:underline"
                                  to={`/attack?technique=${encodeURIComponent(rule.techniqueId)}`}
                                >
                                  {rule.techniqueId}
                                </Link>
                              )}
                            </div>
                          )
                        })
                      ) : (
                        <p className="text-xs leading-5 text-text-secondary">
                          {isWindowsProcessCreationEvent(selectedEvent)
                            ? 'No current rule matched. This is not a benign verdict.'
                            : 'Outside the starter rules’ scope. These rules require Windows process creation telemetry.'}
                        </p>
                      )}
                    </div>
                    <div className="space-y-2 border-t border-border-panel pt-3">
                      <h3 className="font-mono text-[10px] tracking-wider text-text-tertiary">
                        OBSERVED FIELDS
                      </h3>
                      <dl className="space-y-3">
                        {Object.entries({
                          Hostname: selectedEvent.hostname,
                          SourceIp: selectedEvent.source_ip,
                          DestinationIp: selectedEvent.dest_ip,
                          ...normalizeDetectionFields(selectedEvent),
                        })
                          .filter(([, value]) => value)
                          .map(([field, value]) => (
                            <div key={field}>
                              <dt className="text-[10px] text-text-tertiary">{field}</dt>
                              <dd className="mt-1 break-all font-mono text-[11px] leading-5">{value}</dd>
                            </div>
                          ))}
                      </dl>
                    </div>
                    <details className="rounded border border-border-panel bg-bg-primary p-3">
                      <summary className="cursor-pointer text-xs text-text-secondary">
                        Raw event payload
                      </summary>
                      <pre className="mt-3 max-h-72 overflow-auto whitespace-pre-wrap break-all font-mono text-[10px] text-text-secondary">
                        {JSON.stringify(selectedEvent.raw_data, null, 2)}
                      </pre>
                    </details>
                    {!localFile && (
                      <Link
                        className="flex items-center gap-2 text-xs text-accent-primary hover:underline"
                        to={`/events?event=${encodeURIComponent(selectedEvent.id)}`}
                      >
                        Open in event feed <ArrowRight className="size-3" />
                      </Link>
                    )}
                  </>
                )}
              </div>
            ) : (
              <div id="rule-panel" role="tabpanel" aria-labelledby="rule-tab" className="space-y-4 p-4">
                <div className="space-y-2">
                  <label
                    className="font-mono text-[10px] uppercase tracking-wider text-text-secondary"
                    htmlFor="hunt-rule"
                  >
                    Detection hypothesis
                  </label>
                  <select
                    id="hunt-rule"
                    className={`${controlClass} w-full`}
                    value={ruleIndex}
                    onChange={(event) => setRuleIndex(Number(event.target.value))}
                  >
                    {rules.map((rule, index) => (
                      <option key={index} value={index}>
                        {rule.title}
                      </option>
                    ))}
                  </select>
                  <p className="text-xs leading-5 text-text-secondary">{selectedRule.description}</p>
                </div>
                {selectedRule.custom && (
                  <div className="space-y-2 rounded border border-border-panel bg-bg-primary p-3">
                    <label className="block text-[10px] text-text-secondary" htmlFor="custom-rule-title">
                      Custom rule title
                    </label>
                    <Input
                      id="custom-rule-title"
                      className="h-8 text-xs"
                      maxLength={256}
                      value={selectedRule.title}
                      onChange={(event) =>
                        setRules((current) =>
                          current.map((rule, i) =>
                            i === ruleIndex ? { ...rule, title: event.target.value } : rule,
                          ),
                        )
                      }
                    />
                    <label
                      className="block text-[10px] text-text-secondary"
                      htmlFor="custom-rule-description"
                    >
                      Custom rule description
                    </label>
                    <textarea
                      id="custom-rule-description"
                      className={`${controlClass} h-20 w-full py-2`}
                      maxLength={2000}
                      value={selectedRule.description}
                      onChange={(event) =>
                        setRules((current) =>
                          current.map((rule, i) =>
                            i === ruleIndex ? { ...rule, description: event.target.value } : rule,
                          ),
                        )
                      }
                    />
                    <p className="text-[10px] leading-4 text-status-pending">
                      Custom draft: inherited ATT&CK tags were removed. Classify the edited logic after
                      review.
                    </p>
                  </div>
                )}
                <div className="flex items-center justify-between gap-2">
                  <span className="rounded border border-status-pending/30 px-2 py-1 font-mono text-[9px] uppercase text-status-pending">
                    Experimental · Windows process
                  </span>
                  <span className="font-mono text-xs text-severity-high">
                    {matches.filter((match) => match.ruleId === selectedRule.id).length} matches
                  </span>
                </div>
                <div className="space-y-3">
                  <div className="flex justify-between text-[10px] uppercase tracking-wide text-text-secondary">
                    <span>All conditions must match</span>
                    <span>Case insensitive</span>
                  </div>
                  {selectedRule.conditions.map((condition, index) => (
                    <div
                      key={index}
                      className="space-y-2 rounded border border-border-panel bg-bg-primary p-2"
                    >
                      <div className="flex gap-2">
                        <select
                          aria-label={`Condition ${index + 1} field`}
                          className={`${controlClass} flex-1`}
                          value={condition.field}
                          onChange={(event) =>
                            updateCondition(index, { field: event.target.value as DetectionField })
                          }
                        >
                          {fields.map((field) => (
                            <option key={field}>{field}</option>
                          ))}
                        </select>
                        <select
                          aria-label={`Condition ${index + 1} operator`}
                          className={`${controlClass} w-24`}
                          value={condition.operator}
                          onChange={(event) =>
                            updateCondition(index, {
                              operator: event.target.value as DetectionCondition['operator'],
                            })
                          }
                        >
                          <option value="equals">equals</option>
                          <option value="contains">contains</option>
                          <option value="endswith">ends with</option>
                        </select>
                        {selectedRule.conditions.length > 1 && (
                          <button
                            type="button"
                            aria-label={`Remove condition ${index + 1}`}
                            className="text-text-secondary hover:text-severity-critical"
                            onClick={() =>
                              setRules((current) =>
                                current.map((rule, i) =>
                                  i === ruleIndex
                                    ? {
                                        ...customDraft(rule, i),
                                        conditions: rule.conditions.filter((_, j) => j !== index),
                                      }
                                    : rule,
                                ),
                              )
                            }
                          >
                            <X className="size-3.5" />
                          </button>
                        )}
                      </div>
                      <Input
                        aria-label={`Condition ${index + 1} value`}
                        className="h-8 font-mono text-[11px]"
                        maxLength={512}
                        value={condition.value}
                        onChange={(event) => updateCondition(index, { value: event.target.value })}
                      />
                    </div>
                  ))}
                </div>
                {invalidRule && (
                  <p role="alert" className="text-xs text-severity-high">
                    Enter a title and a value for every condition before exporting.
                  </p>
                )}
                <div className="flex justify-between">
                  <Button
                    size="xs"
                    variant="ghost"
                    disabled={selectedRule.conditions.length >= 6}
                    onClick={() =>
                      setRules((current) =>
                        current.map((rule, i) =>
                          i === ruleIndex
                            ? {
                                ...customDraft(rule, i),
                                conditions: [
                                  ...rule.conditions,
                                  { field: 'CommandLine', operator: 'contains', value: '' },
                                ],
                              }
                            : rule,
                        ),
                      )
                    }
                  >
                    <Plus />
                    Condition
                  </Button>
                  <Button
                    size="xs"
                    variant="ghost"
                    onClick={() =>
                      setRules((current) =>
                        current.map((rule, i) => (i === ruleIndex ? initialRules()[i] : rule)),
                      )
                    }
                  >
                    <RotateCcw />
                    Reset rule
                  </Button>
                </div>
                <div className="border-t border-border-panel pt-3 text-xs leading-5 text-text-secondary">
                  <h3 className="mb-1 font-medium text-text-primary">Before you escalate</h3>
                  <ul className="list-disc space-y-1 pl-4">
                    {selectedRule.falsepositives.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
                <div className="space-y-2 border-t border-border-panel pt-3">
                  <button
                    className="flex w-full items-center justify-between text-xs text-accent-primary"
                    type="button"
                    aria-expanded={showSigma}
                    onClick={() => setShowSigma(!showSigma)}
                  >
                    <span className="flex items-center gap-2">
                      <Braces className="size-4" />
                      Sigma YAML preview
                    </span>
                    <ChevronRight className={`size-3 ${showSigma ? 'rotate-90' : ''}`} />
                  </button>
                  {showSigma && (
                    <pre
                      aria-label="Sigma YAML"
                      className="max-h-80 overflow-auto rounded bg-bg-primary p-3 font-mono text-[10px] leading-5 text-text-secondary"
                    >
                      {sigma}
                    </pre>
                  )}
                  <Button
                    className="w-full"
                    size="sm"
                    variant="outline"
                    disabled={invalidRule}
                    onClick={() =>
                      downloadFile(
                        sigma,
                        `sentinelboard_detection_${ruleIndex + 1}.yml`,
                        'text/yaml;charset=utf-8',
                      )
                    }
                  >
                    <Download />
                    Export Sigma draft
                  </Button>
                  <p className="text-[10px] leading-4 text-text-tertiary">
                    Draft rules require analyst review, SIEM field mapping and backend validation. Edits live
                    in this tab and reset on reload.
                  </p>
                </div>
              </div>
            )}
          </aside>
        </div>
        <details className="rounded-md border border-border-panel bg-bg-surface p-4 text-xs text-text-secondary">
          <summary className="cursor-pointer font-medium">Telemetry format & analysis limits</summary>
          <div className="mt-3 space-y-3 leading-5">
            <p>
              Local files stay in memory in this tab: JSON arrays, an object with an events array, a single
              event, or JSONL; up to 500 events and 2 MB. Use the SentinelBoard event format with a title and
              a timezone-qualified event_time. Nothing is written to your workspace.
            </p>
            <pre className="overflow-x-auto rounded bg-bg-primary p-3 font-mono text-[10px]">
              {
                '{ "title": "Process observed", "event_time": "2026-11-16T10:00:00Z",\n  "source": "windows_event", "hostname": "YOUR_HOST",\n  "raw_data": { "EventID": 1, "ProviderName": "Microsoft-Windows-Sysmon",\n    "Image": "YOUR_PROCESS_PATH", "CommandLine": "YOUR_COMMAND_LINE" } }'
              }
            </pre>
            <p>
              The starter rules support Sysmon Event ID 1, Windows Security 4688 and explicit Windows
              process_creation records, including Wazuh Windows event data. Missing telemetry cannot establish
              that a threat is absent. Rule matches are investigation leads, not confirmed incidents. ATT&CK
              tags describe the rule hypothesis and are not automatically written to events.
            </p>
            <p>
              Workspace analysis is a snapshot of the latest 500 events. Replay and filters narrow the
              investigation export. Graphs show up to six hosts and six IPs by event count; the evidence list
              still includes every loaded event. All timestamps are shown in UTC.
            </p>
            <a
              className="text-accent-primary hover:underline"
              href="https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html"
              target="_blank"
              rel="noreferrer"
            >
              Sigma rule specification ↗
            </a>
          </div>
        </details>
      </div>
    </div>
  )
}
