import { normalizeEvent } from '@/lib/parsers/events'
import { validateIOC } from '@/lib/validators/ioc'
import type { Event, Json } from '@/types/database'

export interface HuntNode {
  id: string
  kind: 'host' | 'ip'
  value: string
  eventIds: string[]
}

export interface HuntEdge {
  id: string
  source: string
  target: string
  eventIds: string[]
}

const MAX_FILE_BYTES = 2 * 1024 * 1024
const MAX_EVENTS = 500

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function canonicalIP(value: string | null) {
  if (!value) return null
  const checked = validateIOC('ip', value)
  if (!checked.valid) return null
  // URL implements IPv6 canonical serialization; no request is made.
  return checked.normalizedValue.includes(':')
    ? new URL(`http://[${checked.normalizedValue}]/`).hostname.slice(1, -1)
    : checked.normalizedValue
}

/** Undirected co-occurrence only: these edges do not assert traffic or identity. */
export function buildEvidenceGraph(events: Event[]): { nodes: HuntNode[]; edges: HuntEdge[] } {
  const nodes = new Map<string, HuntNode>()
  const edges = new Map<string, HuntEdge>()
  for (const event of events) {
    const entities = new Map<string, { kind: HuntNode['kind']; value: string }>()
    const hostname = event.hostname?.trim().toLowerCase().replace(/\.$/, '')
    if (hostname) entities.set(`host:${hostname}`, { kind: 'host', value: hostname })
    for (const address of [event.source_ip, event.dest_ip]) {
      const ip = canonicalIP(address)
      if (ip) entities.set(`ip:${ip}`, { kind: 'ip', value: ip })
    }
    const ids = [...entities.keys()].sort()
    for (const id of ids) {
      const entity = entities.get(id)!
      const node = nodes.get(id) ?? { id, ...entity, eventIds: [] }
      if (!node.eventIds.includes(event.id)) node.eventIds.push(event.id)
      nodes.set(id, node)
    }
    for (let left = 0; left < ids.length; left += 1) {
      for (let right = left + 1; right < ids.length; right += 1) {
        // JSON tuple encoding avoids ambiguity when untrusted hostnames contain separators.
        const id = JSON.stringify([ids[left], ids[right]])
        const edge = edges.get(id) ?? { id, source: ids[left], target: ids[right], eventIds: [] }
        if (!edge.eventIds.includes(event.id)) edge.eventIds.push(event.id)
        edges.set(id, edge)
      }
    }
  }
  return {
    nodes: [...nodes.values()].sort((a, b) => a.id.localeCompare(b.id)),
    edges: [...edges.values()].sort((a, b) => a.id.localeCompare(b.id)),
  }
}

function explicitTimestamp(value: unknown): value is string {
  if (typeof value !== 'string') return false
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/i.exec(
    value.trim(),
  )
  if (!match || !Number.isFinite(Date.parse(value))) return false
  const [, year, month, day, hour, minute, second] = match.map(Number)
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0)
  const days = [31, leapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
  return (
    month >= 1 && month <= 12 && day >= 1 && day <= days[month - 1] && hour < 24 && minute < 60 && second < 60
  )
}

function fingerprint(value: string) {
  // A stable local identifier, not a cryptographic integrity digest.
  let hash = 2166136261
  for (let index = 0; index < value.length; index += 1)
    hash = Math.imul(hash ^ value.charCodeAt(index), 16777619)
  return (hash >>> 0).toString(16).padStart(8, '0')
}

function eventRows(text: string, filename: string): unknown[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    const lines = text
      .split(/\r?\n/)
      .map((line, index) => ({ line: line.trim(), number: index + 1 }))
      .filter(({ line }) => line)
    if (lines.length > MAX_EVENTS)
      throw new Error('A hunt can contain at most 500 events. Split the file into smaller batches.')
    return lines.map(({ line, number }) => {
      try {
        return JSON.parse(line) as unknown
      } catch {
        throw new Error(
          `Invalid JSON on line ${number}. Use SentinelBoard event JSON or JSONL, not raw vendor logs.`,
        )
      }
    })
  }
  if (Array.isArray(parsed)) return parsed
  if (record(parsed) && Object.hasOwn(parsed, 'events')) {
    if (!Array.isArray(parsed.events))
      throw new Error('The events field must be an array of SentinelBoard event objects.')
    return parsed.events
  }
  if (record(parsed)) return [parsed]
  throw new Error(
    `${filename || 'The file'} must contain an event object, an event array, or an object with an events array.`,
  )
}

/** Parse a local, read-only evidence file. This function never writes to Supabase. */
export function parseHuntFile(text: string, filename: string): Event[] {
  if (text.length > MAX_FILE_BYTES || new TextEncoder().encode(text).byteLength > MAX_FILE_BYTES) {
    throw new Error('Evidence files must be 2 MB or smaller.')
  }
  const content = text.replace(/^\uFEFF/, '').trim()
  if (!content) throw new Error('The evidence file is empty. Add at least one SentinelBoard event.')
  const rows = eventRows(content, filename)
  if (rows.length === 0) throw new Error('The evidence file contains no events.')
  if (rows.length > MAX_EVENTS)
    throw new Error('A hunt can contain at most 500 events. Split the file into smaller batches.')
  const fileId = fingerprint(`${filename}\n${content}`)
  return rows.map((raw, index) => {
    const prefix = `Event ${index + 1}: `
    if (!record(raw)) throw new Error(`${prefix}each event must be a JSON object.`)
    if (!explicitTimestamp(raw.event_time)) {
      throw new Error(
        `${prefix}event_time must be a valid ISO 8601 timestamp with a timezone, such as 2026-01-01T10:00:00Z.`,
      )
    }
    for (const key of [
      'title',
      'description',
      'source',
      'severity',
      'category',
      'source_ip',
      'dest_ip',
      'hostname',
      'id',
      'external_id',
    ]) {
      if (raw[key] !== undefined && raw[key] !== null && typeof raw[key] !== 'string') {
        throw new Error(`${prefix}${key} must be a string.`)
      }
    }
    if (typeof raw.title === 'string' && raw.title.trim().length > 200)
      throw new Error(`${prefix}title must be 200 characters or fewer.`)
    if (raw.is_sample !== undefined && typeof raw.is_sample !== 'boolean')
      throw new Error(`${prefix}is_sample must be true or false when supplied.`)
    const normalized = normalizeEvent(raw, new Date(raw.event_time))
    if (!normalized.event) throw new Error(`${prefix}${normalized.error ?? 'Invalid event.'}`)
    // Missing source/severity use the existing normalizer's manual/info defaults.
    // Explicit invalid fields must not silently disappear from the evidence.
    const warnings = normalized.warnings.filter(
      (warning) => !(warning === 'Missing or unknown severity defaulted to info.' && !raw.severity),
    )
    if (warnings.length)
      throw new Error(`${prefix}${warnings.join(' ')} Correct the original field before loading.`)
    return {
      ...normalized.event,
      id: `local-${fileId}-${index + 1}`,
      user_id: '',
      external_id:
        typeof raw.external_id === 'string' ? raw.external_id : typeof raw.id === 'string' ? raw.id : null,
      // Keep the parsed JSON intact, including unusual property names. Do not copy
      // untrusted keys through a mutable object's prototype setter.
      raw_data: (raw.raw_data === undefined ? raw : raw.raw_data) as Json,
      is_sample: raw.is_sample === true,
      created_at: explicitTimestamp(raw.created_at)
        ? new Date(raw.created_at).toISOString()
        : normalized.event.event_time,
      updated_at: explicitTimestamp(raw.updated_at)
        ? new Date(raw.updated_at).toISOString()
        : normalized.event.event_time,
    }
  })
}

function codeCell(value: string | null | undefined) {
  // Strip control characters so supplied values cannot create report rows.
  // eslint-disable-next-line no-control-regex
  const clean = (value ?? '—').replace(/[\r\n\t\u0000-\u001f\u007f]+/g, ' ').trim() || '—'
  const longestBackticks = [...clean.matchAll(/`+/g)].reduce(
    (longest, [run]) => Math.max(longest, run.length),
    0,
  )
  const delimiter = '`'.repeat(longestBackticks + 1)
  // Code spans keep URLs, Markdown links, HTML, and email addresses inert. A
  // varying delimiter prevents a supplied backtick from ending the code span.
  return `${delimiter} ${clean.replaceAll('|', '\\|')} ${delimiter}`
}

export interface HuntReportInput {
  events: Event[]
  matches: Array<{ ruleId: string; eventId: string; reasons: string[] }>
  rules: Array<{ id: string; title: string }>
  sourceLabel: string
  generatedAt?: string
}

export function buildHuntReport({
  events,
  matches,
  rules,
  sourceLabel,
  generatedAt = new Date().toISOString(),
}: HuntReportInput): string {
  const ordered = [...events].sort(
    (a, b) => Date.parse(a.event_time) - Date.parse(b.event_time) || a.id.localeCompare(b.id),
  )
  const byId = new Map(events.map((event) => [event.id, event]))
  const ruleTitles = new Map(rules.map((rule) => [rule.id, rule.title]))
  for (const match of matches) {
    if (!byId.has(match.eventId))
      throw new Error('Cannot export a match without its supporting event. Refresh the hunt and try again.')
  }
  const graph = buildEvidenceGraph(events)
  const matchedEvents = new Set(matches.map((match) => match.eventId))
  return [
    '# SentinelBoard investigation brief',
    '',
    `Source: ${codeCell(sourceLabel)}`,
    `Generated: ${codeCell(generatedAt)}`,
    '',
    '## Scope',
    '',
    '| Measure | Value |',
    '| :--- | :--- |',
    `| Events examined | ${events.length} |`,
    `| Events matching detector conditions | ${matchedEvents.size} |`,
    `| Detector matches | ${matches.length} |`,
    `| Events explicitly marked as sample | ${events.filter((event) => event.is_sample).length} |`,
    `| Earliest event | ${codeCell(ordered[0]?.event_time)} |`,
    `| Latest event | ${codeCell(ordered.at(-1)?.event_time)} |`,
    `| Observed entities | ${graph.nodes.length} |`,
    `| Co-occurring entity pairs | ${graph.edges.length} |`,
    '',
    'This is a read-only analysis of the supplied event set. Detector matches are investigation leads, not confirmed compromise. No matches does not establish that activity is safe. Counts describe only this evidence set, not the full environment.',
    '',
    '## Detector evidence',
    '',
    '| Rule ID | Rule | Event ID | Event time | Match reasons |',
    '| :--- | :--- | :--- | :--- | :--- |',
    ...(matches.length
      ? matches.map(
          (match) =>
            `| ${codeCell(match.ruleId)} | ${codeCell(ruleTitles.get(match.ruleId) ?? 'Rule title unavailable')} | ${codeCell(match.eventId)} | ${codeCell(byId.get(match.eventId)?.event_time)} | ${codeCell(match.reasons.join('; '))} |`,
        )
      : ['| — | No detector matches in this evidence set | — | — | — |']),
    '',
    '## Chronological evidence',
    '',
    '| Event ID | Original / external ID | Event time | Title | Source | Severity | Explicit sample marker | Source IP | Destination IP | Hostname |',
    '| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
    ...ordered.map(
      (event) =>
        `| ${codeCell(event.id)} | ${codeCell(event.external_id)} | ${codeCell(event.event_time)} | ${codeCell(event.title)} | ${codeCell(event.source)} | ${codeCell(event.severity)} | ${event.is_sample ? 'true' : 'false'} | ${codeCell(event.source_ip)} | ${codeCell(event.dest_ip)} | ${codeCell(event.hostname)} |`,
    ),
    ...(ordered.length ? [] : ['| — | — | — | No events supplied | — | — | — | — | — | — |']),
    '',
    '## Relationship interpretation',
    '',
    'Graph edges mean only that two entities occurred in the same event. They do not establish network direction, IP-to-host identity, causality, lateral movement, or malicious intent. Hostnames are compared without case or a final dot; equivalent IPv6 spellings are normalized. Missing entity fields produce no relationship.',
    '',
    'File-local event IDs identify rows in the loaded file; they are not cryptographic signatures. Original identifiers are retained where supplied. Values are rendered as inert code spans so evidence URLs are not active links. Explicit sample markers are preserved; their absence does not verify that data is authentic.',
    '',
  ].join('\n')
}
