import { describe, expect, it } from 'vitest'
import { buildEvidenceGraph, buildHuntReport, parseHuntFile } from '@/lib/hunt-workbench'
import type { Event } from '@/types/database'

function event(overrides: Partial<Event> = {}): Event {
  return {
    id: 'e-1',
    user_id: 'analyst-1',
    title: 'Firewall record',
    source: 'firewall',
    severity: 'info',
    category: 'network',
    description: null,
    raw_data: null,
    source_ip: null,
    dest_ip: null,
    hostname: null,
    event_time: '2026-01-01T10:00:00.000Z',
    is_sample: false,
    external_id: null,
    created_at: '2026-01-01T10:01:00.000Z',
    updated_at: '2026-01-01T10:01:00.000Z',
    ...overrides,
  }
}

const fileEvent = {
  title: 'Observed login',
  event_time: '2026-01-01T10:00:00Z',
  severity: 'high',
  source: 'syslog',
}

describe('buildEvidenceGraph', () => {
  it('connects entities only when a single event contains both, without transitive links', () => {
    const graph = buildEvidenceGraph([
      event({ id: 'first', hostname: 'EDGE-01.', source_ip: '203.0.113.1' }),
      event({ id: 'second', hostname: 'edge-01', source_ip: '203.0.113.2' }),
      event({ id: 'alone', hostname: 'isolated' }),
    ])
    expect(graph.nodes).toHaveLength(4)
    expect(graph.edges).toHaveLength(2)
    expect(graph.nodes.find((node) => node.id === 'host:edge-01')?.eventIds).toEqual(['first', 'second'])
    expect(graph.edges.find((edge) => edge.eventIds.includes('first'))).toMatchObject({
      source: 'host:edge-01',
      target: 'ip:203.0.113.1',
      eventIds: ['first'],
    })
    expect(graph.edges.some((edge) => edge.source.startsWith('ip:') && edge.target.startsWith('ip:'))).toBe(
      false,
    )
    expect(
      graph.edges.some((edge) => edge.source === 'host:isolated' || edge.target === 'host:isolated'),
    ).toBe(false)
  })

  it('normalizes IPv6 spelling, deduplicates same-address source/destination and duplicate rows', () => {
    const first = event({ source_ip: '2001:0DB8:0:0:0:0:0:1', dest_ip: '2001:db8::1', hostname: 'edge' })
    const graph = buildEvidenceGraph([
      first,
      first,
      event({ id: 'e-2', source_ip: '2001:db8::1', hostname: 'EDGE' }),
    ])
    expect(graph.nodes).toHaveLength(2)
    expect(graph.nodes.find((node) => node.kind === 'ip')?.value).toBe('2001:db8::1')
    expect(graph.edges).toHaveLength(1)
    expect(graph.edges[0].eventIds).toEqual(['e-1', 'e-2'])
  })

  it('keeps a hostname separate from an identically spelled IP and ignores invalid IP fields', () => {
    const graph = buildEvidenceGraph([
      event({ hostname: '203.0.113.1', source_ip: '203.0.113.1', dest_ip: 'invalid' }),
    ])
    expect(graph.nodes.map((node) => node.kind).sort()).toEqual(['host', 'ip'])
    expect(graph.edges).toHaveLength(1)
    expect(buildEvidenceGraph([event()])).toEqual({ nodes: [], edges: [] })
  })
})

describe('parseHuntFile', () => {
  it.each([
    ['array', JSON.stringify([fileEvent])],
    ['wrapper', JSON.stringify({ events: [fileEvent] })],
    ['single', JSON.stringify(fileEvent)],
    ['JSONL', `${JSON.stringify(fileEvent)}\n${JSON.stringify(fileEvent)}`],
  ])('accepts %s without using wall-clock timestamps or altering source provenance', (_kind, content) => {
    const result = parseHuntFile(content, 'telemetry.json')
    expect(result[0]).toMatchObject({
      title: fileEvent.title,
      event_time: '2026-01-01T10:00:00.000Z',
      source: 'syslog',
      is_sample: false,
      user_id: '',
      created_at: '2026-01-01T10:00:00.000Z',
    })
    expect(result[0].raw_data).toEqual(fileEvent)
  })

  it('assigns stable unique local IDs even when exported IDs repeat and retains original identifiers', () => {
    const text = JSON.stringify([
      { ...fileEvent, id: 'original', raw_data: { action: 'deny' } },
      { ...fileEvent, id: 'original', external_id: 'upstream', is_sample: true },
    ])
    const rows = parseHuntFile(text, 'events.json')
    expect(new Set(rows.map((row) => row.id)).size).toBe(2)
    expect(rows.map((row) => row.id)).toEqual(parseHuntFile(text, 'events.json').map((row) => row.id))
    expect(rows[0].external_id).toBe('original')
    expect(rows[0].raw_data).toEqual({ action: 'deny' })
    expect(rows[1]).toMatchObject({ external_id: 'upstream', is_sample: true })
    expect(rows[0].id).not.toBe(parseHuntFile(text, 'different.json')[0].id)
  })

  it.each([
    undefined,
    'yesterday',
    '2026-01-01',
    '2026-01-01T10:00:00',
    '2026-02-30T10:00:00Z',
    '2026-01-01T24:00:00Z',
  ])('rejects missing, ambiguous, or invalid timestamp %s', (event_time) => {
    expect(() => parseHuntFile(JSON.stringify([{ ...fileEvent, event_time }]), 'events.json')).toThrow(
      'Event 1: event_time',
    )
  })

  it('accepts timezone offsets and leap days while retaining the actual instant', () => {
    const rows = parseHuntFile(
      JSON.stringify({ ...fileEvent, event_time: '2024-02-29T15:30:00+05:30' }),
      'events.json',
    )
    expect(rows[0].event_time).toBe('2024-02-29T10:00:00.000Z')
  })

  it.each([
    { title: '' },
    { source_ip: 'wrong' },
    { severity: 'emergency' },
    { category: 'unknown' },
    { source: 'unmapped_vendor' },
    { hostname: 123 },
    { title: 'x'.repeat(201) },
    { is_sample: 'false' },
  ])('rejects invalid fields rather than silently changing or skipping evidence: %j', (invalid) => {
    expect(() =>
      parseHuntFile(JSON.stringify([fileEvent, { ...fileEvent, ...invalid }]), 'events.json'),
    ).toThrow('Event 2:')
  })

  it('defaults only omitted optional metadata and never assumes a sample marker', () => {
    const [row] = parseHuntFile(
      JSON.stringify({ title: 'Record', event_time: fileEvent.event_time }),
      'events.json',
    )
    expect(row).toMatchObject({ source: 'manual', severity: 'info', is_sample: false })
    const [sampleSource] = parseHuntFile(
      JSON.stringify({ ...fileEvent, source: 'sample_dataset' }),
      'events.json',
    )
    expect(sampleSource.is_sample).toBe(false)
  })

  it('enforces event and byte limits, including multi-byte payloads', () => {
    expect(
      parseHuntFile(JSON.stringify(Array.from({ length: 500 }, () => fileEvent)), 'events.json'),
    ).toHaveLength(500)
    expect(() =>
      parseHuntFile(JSON.stringify(Array.from({ length: 501 }, () => fileEvent)), 'events.json'),
    ).toThrow('at most 500')
    expect(() =>
      parseHuntFile(JSON.stringify({ ...fileEvent, raw_data: '界'.repeat(700_000) }), 'events.json'),
    ).toThrow('2 MB')
    expect(() => parseHuntFile(' '.repeat(2 * 1024 * 1024 + 1), 'events.json')).toThrow('2 MB')
  })

  it('reports invalid JSONL line numbers, empty input, invalid wrappers, and unsupported raw vendor logs', () => {
    expect(() => parseHuntFile(`${JSON.stringify(fileEvent)}\n\nnot json`, 'events.jsonl')).toThrow('line 3')
    expect(() => parseHuntFile('', 'events.json')).toThrow('empty')
    expect(() => parseHuntFile('[]', 'events.json')).toThrow('no events')
    expect(() => parseHuntFile('{"events":{}}', 'events.json')).toThrow('events field must be an array')
    expect(() =>
      parseHuntFile('{"timestamp":"2026-01-01T10:00:00Z","event_type":"alert"}', 'eve.json'),
    ).toThrow('event_time')
  })

  it('preserves unusual raw JSON property names without prototype mutation', () => {
    const content = `{"title":"Raw record","event_time":"${fileEvent.event_time}","raw_data":{"__proto__":{"injected":true},"constructor":"original"}}`
    const rows = parseHuntFile(content, 'events.json')
    expect(JSON.stringify(rows[0].raw_data)).toBe('{"__proto__":{"injected":true},"constructor":"original"}')
    expect(Object.hasOwn({}, 'injected')).toBe(false)
  })
})

describe('buildHuntReport', () => {
  it('reports exact evidence scope, chronological time, reasons and provenance without claiming compromise', () => {
    const rows = [
      event({ id: 'later', event_time: '2026-01-01T09:00:00Z' }),
      event({
        id: 'earlier',
        event_time: '2026-01-01T10:00:00+05:30',
        is_sample: true,
        external_id: 'upstream-1',
      }),
    ]
    const report = buildHuntReport({
      events: rows,
      matches: [{ ruleId: 'r-1', eventId: 'earlier', reasons: ['Field action equals deny'] }],
      rules: [{ id: 'r-1', title: 'Denied connection' }],
      sourceLabel: 'Local file: firewall.json',
      generatedAt: '2026-01-02T00:00:00Z',
    })
    expect(report).toContain('| Events examined | 2 |')
    expect(report).toContain('| Events matching detector conditions | 1 |')
    expect(report).toContain('| Events explicitly marked as sample | 1 |')
    expect(report).toContain('| Earliest event | ` 2026-01-01T10:00:00+05:30 ` |')
    expect(report).toContain('upstream-1')
    expect(report).toContain('Field action equals deny')
    expect(report).toContain('not confirmed compromise')
    expect(report).toContain('do not establish network direction')
    expect(report).toContain('absence does not verify that data is authentic')
    expect(rows[0].id).toBe('later')
  })

  it('renders untrusted titles, URLs, HTML, delimiter escapes, and source labels inside inert code spans', () => {
    const report = buildHuntReport({
      events: [
        event({
          title: '` [link](https://bad.invalid) <img src=x> | forged\n# heading',
          hostname: 'www.bad.invalid',
        }),
      ],
      matches: [],
      rules: [],
      sourceLabel: '``` [download](https://bad.invalid) | source',
    })
    expect(report).toContain('`` ` [link](https://bad.invalid) <img src=x> \\| forged # heading ``')
    expect(report).toContain('Source: ```` ``` [download](https://bad.invalid) \\| source ````')
    expect(report).toContain('` www.bad.invalid `')
    expect(report).not.toContain('\n# heading')
  })

  it('makes zero matches explicit and refuses results whose supporting event is absent', () => {
    expect(buildHuntReport({ events: [], matches: [], rules: [], sourceLabel: 'Empty evidence' })).toContain(
      'No detector matches in this evidence set',
    )
    expect(() =>
      buildHuntReport({
        events: [],
        matches: [{ ruleId: 'rule', eventId: 'missing', reasons: [] }],
        rules: [],
        sourceLabel: 'Evidence',
      }),
    ).toThrow('without its supporting event')
  })
})
