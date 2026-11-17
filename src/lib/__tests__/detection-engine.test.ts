import { describe, expect, it } from 'vitest'
import {
  DETECTION_RULES,
  evaluateDetections,
  evaluateRule,
  generateSigma,
  isWindowsProcessCreationEvent,
  normalizeDetectionFields,
  type DetectionRule,
} from '@/lib/detection-engine'
import type { Event, Json } from '@/types/database'

function event(raw: Json, overrides: Partial<Event> = {}): Event {
  return {
    id: 'evidence-1',
    user_id: 'analyst-1',
    source: 'windows_event',
    severity: 'info',
    category: 'system',
    title: 'Process creation',
    description: null,
    raw_data: raw,
    external_id: null,
    source_ip: null,
    dest_ip: null,
    hostname: 'workstation-01',
    event_time: '2026-11-16T08:00:00Z',
    is_sample: false,
    created_at: '2026-11-16T08:00:00Z',
    updated_at: '2026-11-16T08:00:00Z',
    ...overrides,
  }
}

const process = {
  EventID: 1,
  Provider_Name: 'Microsoft-Windows-Sysmon',
  Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  ParentImage: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE',
  CommandLine: 'powershell.exe -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAA=',
}

describe('Windows process-creation source recognition', () => {
  it('requires a supported source schema rather than matching titles or arbitrary raw fields', () => {
    const word = DETECTION_RULES[0]
    expect(evaluateRule(word, event({ ...process, EventID: 3 }))).toBeNull()
    expect(evaluateRule(word, event({ ...process, Provider_Name: 'unrelated-provider' }))).toBeNull()
    expect(evaluateRule(word, event(null, { title: JSON.stringify(process) }))).toBeNull()
    expect(evaluateRule(word, event({ text: JSON.stringify(process) }))).toBeNull()
    expect(
      evaluateRule(
        word,
        event({ ...process, logsource: { product: 'linux', category: 'process_creation' } }),
      ),
    ).toBeNull()
    expect(
      evaluateRule(
        word,
        event({ ...process, logsource: { product: 'windows', category: 'network_connection' } }),
      ),
    ).toBeNull()
  })

  it('accepts declared normalized Windows process telemetry without inventing missing fields', () => {
    expect(
      isWindowsProcessCreationEvent(
        event({ logsource: { product: 'windows', category: 'process_creation' } }),
      ),
    ).toBe(true)
    expect(
      evaluateRule(
        DETECTION_RULES[0],
        event({ logsource: { product: 'windows', category: 'process_creation' } }),
      ),
    ).toBeNull()
    expect(
      evaluateRule(
        DETECTION_RULES[0],
        event({
          ...process,
          EventID: undefined,
          Provider_Name: undefined,
          logsource: { product: 'windows', category: 'process_creation' },
        }),
      ),
    ).not.toBeNull()
  })

  it('maps Wazuh Windows event data and recognizes Sysmon from its channel', () => {
    const row = event(
      {
        data: {
          win: {
            system: { eventID: '1', channel: 'Microsoft-Windows-Sysmon/Operational' },
            eventdata: {
              image: process.Image,
              parentImage: process.ParentImage,
              commandLine: process.CommandLine,
              user: 'LAB\\analyst',
              destinationPort: 443,
            },
          },
        },
      },
      { source: 'webhook' },
    )
    expect(normalizeDetectionFields(row)).toEqual({
      Image: process.Image,
      ParentImage: process.ParentImage,
      CommandLine: process.CommandLine,
      User: 'LAB\\analyst',
      DestinationPort: '443',
    })
    expect(evaluateDetections([row])).toHaveLength(2)
  })

  it('maps Security 4688 fields and rejects an unrelated source with the same numeric ID', () => {
    const row = event({
      EventID: 4688,
      NewProcessName: process.Image,
      ParentProcessName: process.ParentImage,
      CommandLine: process.CommandLine,
    })
    expect(evaluateDetections([row])).toHaveLength(2)
    expect(evaluateDetections([{ ...row, source: 'syslog' }])).toEqual([])
    expect(
      evaluateDetections([
        event(
          { ...(row.raw_data as object), Provider_Name: 'Microsoft-Windows-Security-Auditing' },
          { source: 'webhook' },
        ),
      ]),
    ).toHaveLength(2)
  })

  it('never overrides contradictory 4688 provider or channel metadata with the generic Windows source', () => {
    const fields = { EventID: 4688, NewProcessName: process.Image, ParentProcessName: process.ParentImage }
    for (const metadata of [
      { ProviderName: 'Microsoft-Windows-Sysmon' },
      { Channel: 'Microsoft-Windows-Sysmon/Operational' },
      { ProviderName: 'Microsoft-Windows-Sysmon', Channel: 'Security' },
      { ProviderName: 'Microsoft-Windows-Security-Auditing', Channel: 'Application' },
    ]) {
      expect(isWindowsProcessCreationEvent(event({ ...fields, ...metadata }))).toBe(false)
      expect(evaluateRule(DETECTION_RULES[0], event({ ...fields, ...metadata }))).toBeNull()
    }
    expect(
      isWindowsProcessCreationEvent(event({ ...fields, Channel: 'Security' }, { source: 'webhook' })),
    ).toBe(true)
    expect(isWindowsProcessCreationEvent(event(fields))).toBe(true)
    expect(isWindowsProcessCreationEvent(event(fields, { source: 'webhook' }))).toBe(false)
  })

  it('maps a structured Windows event export with System and EventData objects', () => {
    const row = event({
      Event: {
        System: { EventID: 1, Provider: { Name: 'Microsoft-Windows-Sysmon' } },
        EventData: { Image: 'C:\\Windows\\System32\\whoami.exe' },
      },
    })
    expect(evaluateDetections([row]).map((match) => match.ruleId)).toEqual([DETECTION_RULES[3].id])
  })
})

describe('explainable detection evaluation', () => {
  it('uses case-insensitive AND matching and provides the observed evidence for every match', () => {
    const match = evaluateRule(DETECTION_RULES[0], event({ ...process, Image: process.Image.toUpperCase() }))
    expect(match?.eventId).toBe('evidence-1')
    expect(match?.reasons).toHaveLength(2)
    expect(match?.reasons[0]).toContain(process.ParentImage)
    expect(
      evaluateRule(DETECTION_RULES[0], event({ ...process, ParentImage: 'C:\\Windows\\explorer.exe' })),
    ).toBeNull()
  })

  it('does not match a missing field, empty condition, whitespace-only value, or invalid operator', () => {
    const rule = DETECTION_RULES[0]
    expect(evaluateRule(rule, event({ ...process, ParentImage: null }))).toBeNull()
    expect(evaluateRule({ ...rule, conditions: [] }, event(process))).toBeNull()
    expect(
      evaluateRule(
        { ...rule, conditions: [{ field: 'Image', operator: 'contains', value: ' ' }] },
        event(process),
      ),
    ).toBeNull()
    const invalid = {
      ...rule,
      conditions: [{ field: 'Image', operator: 'regex', value: '.*' }],
    } as unknown as DetectionRule
    expect(evaluateRule(invalid, event(process))).toBeNull()
    expect(() => generateSigma(invalid)).toThrow()
  })

  it('treats user-entered wildcard characters as literal text and keeps significant spaces', () => {
    const rule = {
      ...DETECTION_RULES[0],
      conditions: [{ field: 'CommandLine', operator: 'contains', value: ' *? ' }],
    } satisfies DetectionRule
    expect(evaluateRule(rule, event({ ...process, CommandLine: 'program.exe *? argument' }))).not.toBeNull()
    expect(evaluateRule(rule, event({ ...process, CommandLine: 'program.exe ab argument' }))).toBeNull()
    expect(evaluateRule(rule, event({ ...process, CommandLine: 'program.exe*?argument' }))).toBeNull()
  })

  it('only matches full image endings and supports exact conditions', () => {
    const rule = DETECTION_RULES[3]
    expect(evaluateRule(rule, event({ ...process, Image: 'C:\\Windows\\whoami.exe.backup' }))).toBeNull()
    const exact = {
      ...rule,
      conditions: [{ field: 'User', operator: 'equals', value: 'DOMAIN\\analyst' }],
    } satisfies DetectionRule
    expect(evaluateRule(exact, event({ ...process, User: 'domain\\ANALYST' }))).not.toBeNull()
    expect(evaluateRule(exact, event({ ...process, User: 'DOMAIN\\analyst2' }))).toBeNull()
  })

  it('keeps all suspicious findings as independent matches across multiple events', () => {
    const events = [
      event(process),
      event(
        {
          ...process,
          Image: 'C:\\Windows\\System32\\vssadmin.exe',
          CommandLine: 'vssadmin.exe delete shadows /all',
        },
        { id: 'evidence-2' },
      ),
    ]
    expect(evaluateDetections(events).map((match) => [match.eventId, match.ruleId])).toEqual([
      ['evidence-1', DETECTION_RULES[0].id],
      ['evidence-1', DETECTION_RULES[1].id],
      ['evidence-2', DETECTION_RULES[5].id],
    ])
  })
})

describe('Sigma draft export', () => {
  it('omits inherited ATT&CK claims for custom rules while retaining other validation', () => {
    const custom = {
      ...DETECTION_RULES[3],
      custom: true,
      title: 'Custom Windows process detection',
      description: 'Analyst-authored hypothesis.',
    }
    const sigma = generateSigma(custom)
    expect(sigma).not.toContain('references:')
    expect(sigma).not.toContain('tags:')
    expect(sigma).not.toContain('attack.')
    expect(sigma).toContain('status: experimental')
    expect(sigma).toContain('    category: process_creation\n    product: windows')
    expect(() => generateSigma({ ...custom, techniqueId: '', tactic: '' })).not.toThrow()
    expect(() => generateSigma({ ...custom, title: '' })).toThrow()
    expect(() => generateSigma({ ...custom, id: 'invalid' })).toThrow()
    expect(() => generateSigma({ ...custom, conditions: [] })).toThrow()
    expect(generateSigma(DETECTION_RULES[3])).toContain("'attack.t1033'")
  })

  it('exports the same AND conditions, including repeated fields, with an explicit process log source', () => {
    const rule = {
      ...DETECTION_RULES[0],
      conditions: [
        { field: 'CommandLine', operator: 'contains', value: '-urlcache' },
        { field: 'CommandLine', operator: 'contains', value: '-split' },
      ],
    } satisfies DetectionRule
    const sigma = generateSigma(rule)
    expect(sigma).toContain('status: experimental')
    expect(sigma).toContain('    category: process_creation\n    product: windows')
    expect(sigma).toContain("    selection_1:\n        CommandLine|contains: '-urlcache'")
    expect(sigma).toContain("    selection_2:\n        CommandLine|contains: '-split'")
    expect(sigma).toContain('    condition: selection_1 and selection_2')
  })

  it('escapes Sigma wildcard metacharacters and backslashes independently of YAML quoting', () => {
    const value = String.raw`C:\folder\*?.exe`
    const rule = {
      ...DETECTION_RULES[0],
      conditions: [{ field: 'CommandLine', operator: 'equals', value }],
    } satisfies DetectionRule
    expect(generateSigma(rule)).toContain(String.raw`CommandLine: 'C:\\folder\\\*\?.exe'`)
  })

  it('cannot introduce YAML keys through user-controlled scalar values', () => {
    const rule = {
      ...DETECTION_RULES[0],
      title: "Analyst's rule",
      description: 'line 1\nlogsource: injected\n---',
      conditions: [{ field: 'CommandLine', operator: 'equals', value: "'\ncondition: true\n#" }],
    } satisfies DetectionRule
    const sigma = generateSigma(rule)
    expect(sigma).toContain("title: 'Analyst''s rule'")
    expect(sigma).toContain('description: "line 1\\nlogsource: injected\\n---"')
    expect(sigma).not.toContain('\ncondition: true\n')
    expect(sigma.match(/^logsource:/gm)).toHaveLength(1)
  })

  it('escapes YAML-specific line separators and control characters without changing the literal', () => {
    const sigma = generateSigma({ ...DETECTION_RULES[0], description: 'before\u0085middle\u2028after\u009f' })
    expect(sigma).toContain('description: "before\\u0085middle\\u2028after\\u009f"')
    expect(sigma).not.toContain('\u0085')
    expect(sigma).not.toContain('\u2028')
  })

  it('rejects invalid structured metadata and maps informational severity correctly', () => {
    expect(() => generateSigma({ ...DETECTION_RULES[0], conditions: [] })).toThrow()
    expect(() => generateSigma({ ...DETECTION_RULES[0], title: ' ' })).toThrow()
    expect(() => generateSigma({ ...DETECTION_RULES[0], id: 'id\nstatus: stable' })).toThrow()
    expect(() => generateSigma({ ...DETECTION_RULES[0], techniqueId: 'T1000\ninjected: true' })).toThrow()
    expect(generateSigma({ ...DETECTION_RULES[0], level: 'info' })).toContain('level: informational')
    for (const rule of DETECTION_RULES) expect(generateSigma(rule)).toContain(`id: ${rule.id}`)
  })
})
