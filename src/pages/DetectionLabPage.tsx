import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import {
  ArrowRight,
  Braces,
  ChevronRight,
  Download,
  Pause,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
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
  'h-10 min-w-0 rounded border border-border-default bg-bg-input px-2 text-base text-text-primary focus-visible:outline-2 focus-visible:outline-accent-primary sm:h-9 sm:text-sm'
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
      <header className="border-b border-border-panel px-4 py-4 sm:px-6">
        <div className="mx-auto max-w-[1600px]">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h1 id="detection-lab-title" className="text-lg font-semibold">
                Detection Lab
              </h1>
              <p className="mt-1 text-sm text-text-secondary">
                Inspect events and test detection rules.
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
                className="h-11 px-3 sm:h-9"
                variant="outline"
                disabled={readingFile}
                onClick={() => fileInput.current?.click()}
              >
                {readingFile ? 'Reading…' : 'Load local file'}
              </Button>
              <Button
                className="h-11 px-3 sm:h-9"
                size="sm"
                disabled={visibleEvents.length === 0 || isError}
                onClick={exportReport}
              >
                Export investigation
              </Button>
            </div>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-text-secondary">
            <span className="font-medium text-text-primary">
              {localFile ? 'Local analysis' : 'Workspace snapshot'}
            </span>
            <span className="min-w-0 break-all">
              {localFile?.name ?? 'Latest 500 events · read only'}
            </span>
            {localFile ? (
              <button
                className="inline-flex min-h-8 items-center text-accent-primary hover:underline"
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
                className="inline-flex min-h-8 items-center gap-1.5 text-accent-primary hover:underline disabled:opacity-50"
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
            {localFile && (
              <span className="text-text-secondary">Not uploaded · resets on reload</span>
            )}
          </div>
        </div>
      </header>

      <div className="mx-auto max-w-[1648px] space-y-4 px-3 py-4 sm:px-6">
        {fileError && (
          <div
            role="alert"
            className="border-l-2 border-severity-critical bg-bg-secondary p-3 text-sm"
          >
            {fileError}
          </div>
        )}
        {isError && (
          <div
            role="alert"
            className="border-l-2 border-severity-critical bg-bg-secondary p-3 text-sm"
          >
            {workspace.data
              ? 'Refresh failed. Showing the previous snapshot.'
              : 'Workspace events could not be loaded.'}{' '}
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
        <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-b border-border-panel pb-4 md:grid-cols-4 md:gap-x-6">
          {[
            {
              label: 'Events replayed',
              value: events.length,
              detail: `${visibleEvents.length} in view · ${sorted.length} loaded`,
            },
            {
              label: 'Rule matches',
              value: matches.length,
              detail: `Across ${matchIds.size} replayed events`,
            },
            {
              label: 'Observed entities',
              value: graph.nodes.length,
              detail: 'Hosts and IP addresses',
            },
            {
              label: 'Eligible telemetry',
              value: eligibleCount,
              detail: 'Windows process creation',
            },
          ].map((stat) => (
            <div key={stat.label} className="min-w-0">
              <dt className="text-xs text-text-secondary">{stat.label}</dt>
              <dd className="mt-1 font-mono text-xl font-medium tabular-nums text-text-primary">
                {isLoading || (isError && !workspace.data) ? '—' : stat.value}
              </dd>
              <dd className="mt-1 text-xs leading-4 text-text-secondary">{stat.detail}</dd>
            </div>
          ))}
        </dl>

        <nav
          aria-label="Jump to analysis"
          className="flex flex-wrap gap-4 border-b border-border-panel pb-2 lg:hidden"
        >
          <a
            href="#event-evidence"
            className="inline-flex min-h-11 items-center text-sm text-accent-primary hover:underline"
          >
            View events ↓
          </a>
          <button
            type="button"
            className="min-h-11 text-sm text-accent-primary hover:underline"
            onClick={() => {
              setPanel('rule')
              window.requestAnimationFrame(() => document.getElementById('rule-panel')?.focus())
            }}
          >
            Rule studio ↓
          </button>
        </nav>
        {!isLoading && !isError && sorted.length === 0 && (
          <div className="border-l-2 border-border-default py-1 pl-4">
            <h2 className="text-sm font-medium">No events in this snapshot</h2>
            <p className="mt-1 max-w-3xl text-sm leading-6 text-text-secondary">
              Load a JSON or JSONL file to inspect it in this tab, or{' '}
              <Link to="/events" className="text-accent-primary underline">
                import events into your workspace
              </Link>
              . The six starter rules evaluate Windows process creation fields.
            </p>
          </div>
        )}
        {isLoading && (
          <div role="status" className="py-3 text-sm text-text-secondary">
            Loading your evidence snapshot…
          </div>
        )}

        <div className="grid min-w-0 gap-6 lg:grid-cols-[minmax(0,1.6fr)_minmax(320px,1fr)]">
          <div className="min-w-0 space-y-4">
            {!isLoading && (!isError || workspace.data) && (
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
            )}
            <section className="border-y border-border-panel py-3" aria-label="Timeline replay">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-medium">Timeline replay</h2>
                <span className="font-mono text-xs text-text-secondary">
                  {cursor} / {sorted.length} events
                  {events.at(-1) ? ` · ${time(events.at(-1)!.event_time)} UTC` : ''}
                </span>
              </div>
              <div className="flex items-center gap-3">
                <Button
                  variant="outline"
                  size="icon"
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
                  className="h-11 min-w-0 flex-1 accent-[var(--accent-primary)]"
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
                  size="icon"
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
              <p className="mt-2 text-xs leading-5 text-text-secondary">
                One event per step, in timestamp order. Replay speed is not incident timing.
              </p>
            </section>

            <section
              id="event-evidence"
              tabIndex={-1}
              className="min-w-0"
              aria-label="Event evidence"
            >
              <div className="flex flex-wrap items-center gap-2 border-b border-border-panel pb-3">
                <div className="relative min-w-36 flex-1">
                  <Search
                    aria-hidden="true"
                    className="absolute left-3 top-3 size-4 text-text-secondary"
                  />
                  <Input
                    className="h-10 pl-9 text-base sm:text-sm"
                    aria-label="Search evidence"
                    placeholder="Search host, IP, process, command…"
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                  />
                </div>
                <button
                  type="button"
                  aria-pressed={matchedOnly}
                  className={`flex h-10 items-center rounded border px-3 text-xs ${matchedOnly ? 'border-accent-primary text-accent-primary' : 'border-border-default text-text-secondary'}`}
                  onClick={() => setMatchedOnly(!matchedOnly)}
                >
                  Matches only
                </button>
              </div>
              {activeNode && (
                <div className="flex items-center justify-between gap-2 border-b border-border-panel bg-bg-tertiary px-3 py-2 text-xs">
                  <span className="min-w-0 break-all">
                    Entity:{' '}
                    <span className="font-mono text-accent-primary">{activeNode.value}</span>
                  </span>
                  <button
                    type="button"
                    aria-label="Clear entity filter"
                    className="flex size-8 shrink-0 items-center justify-center"
                    onClick={() => setSelectedNode(null)}
                  >
                    <X className="size-3.5" />
                  </button>
                </div>
              )}
              <div className="flex justify-between border-b border-border-panel py-2 text-xs text-text-secondary">
                <span>Time (UTC) / observation</span>
                <span>{visibleEvents.length} events</span>
              </div>
              <div className="max-h-[480px] overflow-y-auto">
                {visibleEvents.length === 0 ? (
                  <p className="py-6 text-sm leading-6 text-text-secondary">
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
                        if (window.matchMedia('(max-width: 1023px)').matches) {
                          window.requestAnimationFrame(() =>
                            document.getElementById('evidence-panel')?.focus(),
                          )
                        }
                      }}
                      aria-pressed={event.id === selectedEvent?.id}
                      className={`flex w-full flex-wrap items-start gap-x-3 gap-y-1 border-b border-border-subtle border-l-2 px-2 py-3 sm:flex-nowrap sm:px-3 text-left transition-colors ${event.id === selectedEvent?.id ? 'border-l-accent-primary bg-bg-tertiary' : 'border-l-transparent hover:bg-bg-secondary'}`}
                    >
                      <span className="w-full shrink-0 font-mono text-xs tabular-nums text-text-secondary sm:mt-0.5 sm:w-auto">
                        {time(event.event_time)}
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="block break-words text-sm font-medium">{event.title}</span>
                        <span className="mt-1 block break-words font-mono text-xs text-text-secondary">
                          {event.hostname ?? event.source_ip ?? event.source}
                          {event.is_sample ? ' · fictional telemetry' : ''}
                        </span>
                      </span>
                      {matchIds.has(event.id) && (
                        <span className="mt-0.5 shrink-0 text-xs font-medium text-severity-high">
                          Match
                        </span>
                      )}
                    </button>
                  ))
                )}
              </div>
            </section>
          </div>

          <aside className="min-w-0 self-start border-t border-border-panel lg:border-t-0 lg:border-l lg:pl-5">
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
                className={`flex min-h-11 flex-1 items-center justify-center border-b-2 px-2 py-3 text-sm ${panel === 'evidence' ? 'border-accent-primary text-accent-primary' : 'border-transparent text-text-secondary'}`}
              >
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
                className={`flex min-h-11 flex-1 items-center justify-center border-b-2 px-2 py-3 text-sm ${panel === 'rule' ? 'border-accent-primary text-accent-primary' : 'border-transparent text-text-secondary'}`}
              >
                Rule studio
              </button>
            </div>
            {panel === 'evidence' ? (
              <div
                id="evidence-panel"
                role="tabpanel"
                aria-labelledby="evidence-tab"
                tabIndex={-1}
                className="space-y-4 py-4"
              >
                {!selectedEvent ? (
                  <div className="space-y-3 py-3">
                    <h2 className="text-sm">No event selected</h2>
                    <p className="text-sm leading-6 text-text-secondary">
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
                        <span className="self-center text-xs text-text-secondary">
                          {selectedEvent.source.replaceAll('_', ' ')}
                        </span>
                      </div>
                      <h2 className="break-words text-base font-medium">{selectedEvent.title}</h2>
                      <p className="mt-2 break-all font-mono text-xs text-text-secondary">
                        {new Date(selectedEvent.event_time).toISOString()}
                      </p>
                      {selectedEvent.is_sample && (
                        <p className="mt-2 text-xs text-status-pending">
                          Fictional telemetry · source marked as sample
                        </p>
                      )}
                    </div>
                    {selectedEvent.description && (
                      <p className="break-words text-sm leading-6 text-text-secondary">
                        {selectedEvent.description}
                      </p>
                    )}
                    <div className="space-y-2 border-t border-border-panel pt-3">
                      <h3 className="text-sm font-medium text-text-primary">Rule matches</h3>
                      {selectedMatches.length ? (
                        selectedMatches.map((match) => {
                          const rule = rules.find((item) => item.id === match.ruleId)!
                          return (
                            <div
                              key={match.ruleId}
                              className="border-l-2 border-severity-high pl-3 py-1"
                            >
                              <button
                                type="button"
                                className="min-h-8 text-left text-sm font-medium text-text-primary hover:text-accent-primary hover:underline"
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
                                    className="break-words font-mono text-xs leading-5 text-text-secondary"
                                  >
                                    {reason}
                                  </li>
                                ))}
                              </ul>
                              {rule.techniqueId && (
                                <Link
                                  className="mt-1 inline-flex min-h-8 items-center font-mono text-xs text-accent-primary hover:underline"
                                  to={`/attack?technique=${encodeURIComponent(rule.techniqueId)}`}
                                >
                                  {rule.techniqueId}
                                </Link>
                              )}
                            </div>
                          )
                        })
                      ) : (
                        <p className="text-sm leading-6 text-text-secondary">
                          {isWindowsProcessCreationEvent(selectedEvent)
                            ? 'No current rule matched. This is not a benign verdict.'
                            : 'Outside the starter rules’ scope. These rules require Windows process creation telemetry.'}
                        </p>
                      )}
                    </div>
                    <div className="space-y-2 border-t border-border-panel pt-3">
                      <h3 className="text-sm font-medium text-text-primary">Observed fields</h3>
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
                              <dt className="text-xs text-text-secondary">{field}</dt>
                              <dd className="mt-1 break-all font-mono text-xs leading-5">
                                {value}
                              </dd>
                            </div>
                          ))}
                      </dl>
                    </div>
                    <details className="border-y border-border-panel py-3">
                      <summary className="min-h-6 cursor-pointer text-sm text-text-secondary">
                        Raw event payload
                      </summary>
                      <pre className="mt-3 max-h-72 overflow-auto whitespace-pre-wrap break-all font-mono text-xs leading-5 text-text-secondary">
                        {JSON.stringify(selectedEvent.raw_data, null, 2)}
                      </pre>
                    </details>
                    {!localFile && (
                      <Link
                        className="flex min-h-8 items-center gap-2 text-sm text-accent-primary hover:underline"
                        to={`/events?event=${encodeURIComponent(selectedEvent.id)}`}
                      >
                        Open in event feed <ArrowRight className="size-3" />
                      </Link>
                    )}
                  </>
                )}
              </div>
            ) : (
              <div
                id="rule-panel"
                role="tabpanel"
                aria-labelledby="rule-tab"
                tabIndex={-1}
                className="space-y-4 py-4"
              >
                <div className="space-y-2">
                  <label className="text-sm font-medium text-text-primary" htmlFor="hunt-rule">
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
                  <p className="text-sm leading-6 text-text-secondary">
                    {selectedRule.description}
                  </p>
                </div>
                {selectedRule.custom && (
                  <div className="space-y-2 border-y border-border-panel py-3">
                    <label
                      className="block text-xs text-text-secondary"
                      htmlFor="custom-rule-title"
                    >
                      Custom rule title
                    </label>
                    <Input
                      id="custom-rule-title"
                      className="h-10 text-base sm:h-9 sm:text-sm"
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
                      className="block text-xs text-text-secondary"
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
                    <p className="text-xs leading-5 text-text-secondary">
                      Custom draft: inherited ATT&CK tags were removed. Classify the edited logic
                      after review.
                    </p>
                  </div>
                )}
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs text-text-secondary">
                    Experimental · Windows process
                  </span>
                  <span className="font-mono text-xs text-severity-high">
                    {matches.filter((match) => match.ruleId === selectedRule.id).length}{' '}
                    {matches.filter((match) => match.ruleId === selectedRule.id).length === 1
                      ? 'event matches'
                      : 'events match'}{' '}
                    this rule
                  </span>
                </div>
                <div className="space-y-3">
                  <div className="flex flex-wrap justify-between gap-1 text-xs text-text-secondary">
                    <span>All conditions must match</span>
                    <span>Case insensitive</span>
                  </div>
                  {selectedRule.conditions.map((condition, index) => (
                    <div key={index} className="space-y-2 border-l-2 border-border-default pl-3">
                      <div className="flex flex-wrap gap-2">
                        <select
                          aria-label={`Condition ${index + 1} field`}
                          className={`${controlClass} min-w-32 flex-1`}
                          value={condition.field}
                          onChange={(event) =>
                            updateCondition(index, {
                              field: event.target.value as DetectionField,
                            })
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
                            className="flex size-9 shrink-0 items-center justify-center text-text-secondary hover:text-severity-critical"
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
                        className="h-10 font-mono text-base sm:h-9 sm:text-sm"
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
                <div className="flex flex-wrap justify-between gap-2">
                  <Button
                    size="sm"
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
                                  {
                                    field: 'CommandLine',
                                    operator: 'contains',
                                    value: '',
                                  },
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
                    size="sm"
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
                <div className="border-t border-border-panel pt-3 text-sm leading-6 text-text-secondary">
                  <h3 className="mb-1 font-medium text-text-primary">False-positive review</h3>
                  <ul className="list-disc space-y-1 pl-4">
                    {selectedRule.falsepositives.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
                <div className="space-y-2 border-t border-border-panel pt-3">
                  <button
                    className="flex min-h-9 w-full items-center justify-between text-sm text-accent-primary"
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
                      className="max-h-80 overflow-auto bg-bg-surface p-3 font-mono text-xs leading-5 text-text-secondary"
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
                  <p className="text-xs leading-5 text-text-secondary">
                    Draft rules require analyst review, SIEM field mapping and backend validation.
                    Edits live in this tab and reset on reload.
                  </p>
                </div>
              </div>
            )}
          </aside>
        </div>
        <details className="border-t border-border-panel py-4 text-sm text-text-secondary">
          <summary className="min-h-6 cursor-pointer font-medium">
            Telemetry format & analysis limits
          </summary>
          <div className="mt-3 space-y-3 leading-5">
            <p>
              Local files stay in memory in this tab: JSON arrays, an object with an events array, a
              single event, or JSONL; up to 500 events and 2 MB. Use the SentinelBoard event format
              with a title and a timezone-qualified event_time. Nothing is written to your
              workspace.
            </p>
            <pre className="overflow-x-auto bg-bg-surface p-3 font-mono text-xs leading-5">
              {
                '{ "title": "Process observed", "event_time": "2026-11-16T10:00:00Z",\n  "source": "windows_event", "hostname": "YOUR_HOST",\n  "raw_data": { "EventID": 1, "ProviderName": "Microsoft-Windows-Sysmon",\n    "Image": "YOUR_PROCESS_PATH", "CommandLine": "YOUR_COMMAND_LINE" } }'
              }
            </pre>
            <p>
              The starter rules support Sysmon Event ID 1, Windows Security 4688 and explicit
              Windows process_creation records, including Wazuh Windows event data. Missing
              telemetry cannot establish that a threat is absent. Rule matches are investigation
              leads, not confirmed incidents. ATT&CK tags describe the rule hypothesis and are not
              automatically written to events.
            </p>
            <p>
              Workspace analysis is a snapshot of the latest 500 events. Replay and filters narrow
              the investigation export. Graphs show up to six hosts and six IPs by event count; the
              evidence list still includes every loaded event. All timestamps are shown in UTC.
            </p>
            <a
              className="inline-flex min-h-6 items-center text-accent-primary hover:underline"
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
