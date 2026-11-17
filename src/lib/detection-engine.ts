import type { Event, Json, Severity } from '@/types/database'

export type DetectionField =
  | 'Image'
  | 'CommandLine'
  | 'ParentImage'
  | 'User'
  | 'DestinationIp'
  | 'DestinationPort'

export interface DetectionCondition {
  field: DetectionField
  operator: 'equals' | 'contains' | 'endswith'
  value: string
}

export interface DetectionRule {
  id: string
  title: string
  description: string
  level: Severity
  techniqueId: string
  tactic: string
  conditions: DetectionCondition[]
  falsepositives: string[]
  /** Edited logic has no inherited ATT&CK classification until analyst review. */
  custom?: boolean
}

export interface DetectionMatch {
  ruleId: string
  eventId: string
  reasons: string[]
}

/** Original, deliberately narrow starting points. Matches are leads for analyst review. */
export const DETECTION_RULES: DetectionRule[] = [
  {
    id: 'fb1700bb-a90c-4ec2-948a-a52ba2a04001',
    title: 'Word spawning Windows PowerShell',
    description:
      'Windows PowerShell launched directly by Microsoft Word. Review document origin, user intent, and command arguments.',
    level: 'high',
    techniqueId: 'T1059.001',
    tactic: 'execution',
    conditions: [
      { field: 'ParentImage', operator: 'endswith', value: '\\WINWORD.EXE' },
      { field: 'Image', operator: 'endswith', value: '\\powershell.exe' },
    ],
    falsepositives: ['Approved Word macros or document automation that launches PowerShell.'],
  },
  {
    id: 'fb1700bb-a90c-4ec2-948a-a52ba2a04002',
    title: 'PowerShell encoded command',
    description:
      'Windows PowerShell with the full -EncodedCommand option. Abbreviated, quoted, or differently spaced switches are outside this narrow rule.',
    level: 'medium',
    techniqueId: 'T1059.001',
    tactic: 'execution',
    conditions: [
      { field: 'Image', operator: 'endswith', value: '\\powershell.exe' },
      { field: 'CommandLine', operator: 'contains', value: ' -EncodedCommand ' },
    ],
    falsepositives: ['Legitimate deployment, management, and administrative scripts using encoded commands.'],
  },
  {
    id: 'fb1700bb-a90c-4ec2-948a-a52ba2a04003',
    title: 'Scheduled task creation',
    description:
      'Task creation through schtasks.exe. Inspect the task action, account, and trigger before assessing persistence.',
    level: 'medium',
    techniqueId: 'T1053.005',
    tactic: 'persistence',
    conditions: [
      { field: 'Image', operator: 'endswith', value: '\\schtasks.exe' },
      { field: 'CommandLine', operator: 'contains', value: '/create ' },
    ],
    falsepositives: ['Software installers and authorized administrators creating scheduled tasks.'],
  },
  {
    id: 'fb1700bb-a90c-4ec2-948a-a52ba2a04004',
    title: 'User discovery with whoami',
    description:
      'Execution of whoami.exe. This common administrative command requires surrounding evidence to distinguish discovery from normal activity.',
    level: 'low',
    techniqueId: 'T1033',
    tactic: 'discovery',
    conditions: [{ field: 'Image', operator: 'endswith', value: '\\whoami.exe' }],
    falsepositives: ['Interactive troubleshooting, inventory scripts, and helpdesk activity.'],
  },
  {
    id: 'fb1700bb-a90c-4ec2-948a-a52ba2a04005',
    title: 'Certutil URL cache activity',
    description:
      'Certutil invoked with -urlcache. Review the URL and output file; this alone does not prove a file was transferred.',
    level: 'medium',
    techniqueId: 'T1105',
    tactic: 'command-and-control',
    conditions: [
      { field: 'Image', operator: 'endswith', value: '\\certutil.exe' },
      { field: 'CommandLine', operator: 'contains', value: ' -urlcache ' },
    ],
    falsepositives: ['Certificate troubleshooting and authorized retrieval or inspection of cached objects.'],
  },
  {
    id: 'fb1700bb-a90c-4ec2-948a-a52ba2a04006',
    title: 'Shadow copy deletion request',
    description:
      'Vssadmin requested deletion of shadow copies. Confirm outcome and authorization; process creation does not prove deletion succeeded.',
    level: 'high',
    techniqueId: 'T1490',
    tactic: 'impact',
    conditions: [
      { field: 'Image', operator: 'endswith', value: '\\vssadmin.exe' },
      { field: 'CommandLine', operator: 'contains', value: 'delete shadows' },
    ],
    falsepositives: ['Approved backup maintenance or recovery operations.'],
  },
]

type RecordValue = { [key: string]: Json | undefined }

function record(value: Json | undefined): RecordValue {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value : {}
}

function at(value: RecordValue, key: string): Json | undefined {
  // Exact paths only: untrusted nested payloads are never recursively searched.
  return Object.hasOwn(value, key) ? value[key] : undefined
}

function scalar(value: Json | undefined): string | undefined {
  if (typeof value === 'string') return value
  if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  return undefined
}

function first(objects: RecordValue[], keys: string[]): string | undefined {
  for (const object of objects) {
    for (const key of keys) {
      const value = scalar(at(object, key))
      if (value !== undefined && value !== '') return value
    }
  }
  return undefined
}

function payload(event: Event) {
  const raw = record(event.raw_data)
  const win = record(at(record(at(raw, 'data')), 'win'))
  const directWin = record(at(raw, 'win'))
  const xmlEvent = record(at(raw, 'Event'))
  const fields = [
    record(at(win, 'eventdata')),
    record(at(directWin, 'eventdata')),
    record(at(xmlEvent, 'EventData')),
    record(at(raw, 'EventData')),
    record(at(raw, 'event_data')),
    record(at(raw, 'eventdata')),
    raw,
  ]
  const systems = [
    record(at(win, 'system')),
    record(at(directWin, 'system')),
    record(at(xmlEvent, 'System')),
    record(at(raw, 'System')),
    raw,
  ]
  return { raw, fields, systems }
}

/** Recognizes supported telemetry schemas, not the trustworthiness of the sender. */
export function isWindowsProcessCreationEvent(event: Event): boolean {
  const { raw, systems } = payload(event)
  const logsource = record(at(raw, 'logsource'))
  const product = scalar(at(logsource, 'product'))?.toLowerCase()
  const category = scalar(at(logsource, 'category'))?.toLowerCase()
  // An explicitly different log source must not be relabeled by coincidental EventIDs.
  if (product && product !== 'windows') return false
  if (category && category !== 'process_creation') return false
  if (product === 'windows' && category === 'process_creation') return true

  const eventId = first(systems, ['EventID', 'eventID', 'event_id', 'eventId'])
  const provider = (
    first(systems, ['Provider_Name', 'ProviderName', 'providerName', 'provider']) ??
    first(
      systems.map((system) => record(at(system, 'Provider'))),
      ['Name', '@Name'],
    )
  )?.toLowerCase()
  const channel = first(systems, ['Channel', 'channel'])?.toLowerCase()
  const sysmon = provider === 'microsoft-windows-sysmon' || channel === 'microsoft-windows-sysmon/operational'
  const security = provider === 'microsoft-windows-security-auditing' || channel === 'security'
  if (eventId === '1') return sysmon
  if (eventId === '4688') {
    // A generic Windows source is a fallback only when the actual provider and
    // channel are absent. Explicitly contradictory metadata must not be hidden
    // by the normalized source label or by one matching metadata field.
    if (provider && provider !== 'microsoft-windows-security-auditing') return false
    if (channel && channel !== 'security') return false
    return security || (!provider && !channel && event.source === 'windows_event')
  }
  return false
}

export function normalizeDetectionFields(event: Event): Partial<Record<DetectionField, string>> {
  const { fields } = payload(event)
  const aliases: Record<DetectionField, string[]> = {
    Image: ['Image', 'image', 'NewProcessName', 'newProcessName'],
    CommandLine: ['CommandLine', 'commandLine', 'commandline', 'ProcessCommandLine', 'processCommandLine'],
    ParentImage: ['ParentImage', 'parentImage', 'ParentProcessName', 'parentProcessName'],
    User: ['User', 'user', 'SubjectUserName', 'subjectUserName'],
    DestinationIp: ['DestinationIp', 'DestinationIP', 'destinationIp', 'destinationIP'],
    DestinationPort: ['DestinationPort', 'destinationPort'],
  }
  const normalized: Partial<Record<DetectionField, string>> = {}
  for (const [field, keys] of Object.entries(aliases)) {
    const value = first(fields, keys)
    if (value !== undefined) normalized[field as DetectionField] = value
  }
  return normalized
}

const detectionFields = new Set<DetectionField>([
  'Image',
  'CommandLine',
  'ParentImage',
  'User',
  'DestinationIp',
  'DestinationPort',
])
const operators = new Set(['equals', 'contains', 'endswith'])

function validConditions(conditions: DetectionCondition[]): boolean {
  return (
    conditions.length > 0 &&
    conditions.length <= 32 &&
    conditions.every(
      (condition) =>
        detectionFields.has(condition.field) &&
        operators.has(condition.operator) &&
        typeof condition.value === 'string' &&
        condition.value.trim().length > 0 &&
        condition.value.length <= 4096,
    )
  )
}

export function evaluateRule(rule: DetectionRule, event: Event): DetectionMatch | null {
  if (!validConditions(rule.conditions) || !isWindowsProcessCreationEvent(event)) return null
  const fields = normalizeDetectionFields(event)
  const reasons: string[] = []
  for (const condition of rule.conditions) {
    const observed = fields[condition.field]
    if (observed === undefined) return null
    const actual = observed.toLowerCase()
    const expected = condition.value.toLowerCase()
    const matched =
      condition.operator === 'equals'
        ? actual === expected
        : condition.operator === 'contains'
          ? actual.includes(expected)
          : actual.endsWith(expected)
    if (!matched) return null
    reasons.push(
      `${condition.field} ${condition.operator === 'endswith' ? 'ends with' : condition.operator} ${JSON.stringify(condition.value)} (case insensitive). Observed: ${observed}`,
    )
  }
  return { ruleId: rule.id, eventId: event.id, reasons }
}

export function evaluateDetections(
  events: Event[],
  rules: DetectionRule[] = DETECTION_RULES,
): DetectionMatch[] {
  return events.flatMap((event) =>
    rules.flatMap((rule) => {
      const match = evaluateRule(rule, event)
      return match ? [match] : []
    }),
  )
}

function yamlString(value: string): string {
  // Control characters and line separators must not create new YAML structure.
  // eslint-disable-next-line no-control-regex -- Detect untrusted control characters so YAML can escape them safely.
  if (/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(value)) {
    return JSON.stringify(value).replace(
      /[\u007f-\u009f\u2028\u2029]/g,
      (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`,
    )
  }
  return `'${value.replaceAll("'", "''")}'`
}

function sigmaLiteral(value: string): string {
  // The UI treats * and ? literally, so escape Sigma's wildcard syntax as well
  // as every backslash. YAML quoting then preserves the escaped Sigma value.
  return value.replaceAll('\\', '\\\\').replaceAll('*', '\\*').replaceAll('?', '\\?')
}

/** Exports this engine's supported subset; a backend pipeline still needs validation. */
export function generateSigma(rule: DetectionRule): string {
  if (!validConditions(rule.conditions))
    throw new Error('A rule needs 1–32 conditions with nonempty literal values of at most 4096 characters.')
  if (!rule.title.trim() || rule.title.length > 256)
    throw new Error('The rule title must contain 1–256 characters.')
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(rule.id))
    throw new Error('The rule needs a UUID v4 identifier.')
  if (!rule.custom && !/^T\d{4}(\.\d{3})?$/.test(rule.techniqueId))
    throw new Error('The rule needs a valid ATT&CK technique identifier.')
  if (!rule.custom && !/^[a-z]+(?:-[a-z]+)*$/.test(rule.tactic))
    throw new Error('The rule needs a valid ATT&CK tactic.')
  if (!['critical', 'high', 'medium', 'low', 'info'].includes(rule.level))
    throw new Error('The rule severity is invalid.')
  const selectionNames = rule.conditions.map((_, index) => `selection_${index + 1}`)
  const lines = [
    '# Experimental draft. Review false positives, field mapping, and backend conversion before deployment.',
    'title: ' + yamlString(rule.title),
    'id: ' + rule.id,
    'status: experimental',
    'description: ' + yamlString(rule.description),
    'author: SentinelBoard',
    ...(rule.custom
      ? []
      : [
          'references:',
          '    - ' + yamlString(`https://attack.mitre.org/techniques/${rule.techniqueId.replace('.', '/')}/`),
          'tags:',
          '    - ' + yamlString(`attack.${rule.tactic.replaceAll('-', '_')}`),
          '    - ' + yamlString(`attack.${rule.techniqueId.toLowerCase()}`),
        ]),
    'logsource:',
    '    category: process_creation',
    '    product: windows',
    '    definition: ' +
      yamlString(
        'Requires Windows process creation telemetry and the Sigma field mappings used by this rule. Command-line auditing is needed for CommandLine conditions.',
      ),
    'detection:',
  ]
  rule.conditions.forEach((condition, index) => {
    const modifier = condition.operator === 'equals' ? '' : `|${condition.operator}`
    lines.push(
      `    ${selectionNames[index]}:`,
      `        ${condition.field}${modifier}: ${yamlString(sigmaLiteral(condition.value))}`,
    )
  })
  lines.push('    condition: ' + selectionNames.join(' and '), 'falsepositives:')
  for (const entry of rule.falsepositives.length
    ? rule.falsepositives
    : ['Environment-specific legitimate activity; analyst review required.'])
    lines.push('    - ' + yamlString(entry))
  lines.push('level: ' + (rule.level === 'info' ? 'informational' : rule.level), '')
  return lines.join('\n')
}
