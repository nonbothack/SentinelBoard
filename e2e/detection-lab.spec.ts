import { expect, test, type Download, type Page } from '@playwright/test'

const user = {
  id: 'a1111111-1111-4111-8111-111111111111',
  aud: 'authenticated',
  role: 'authenticated',
  email: 'detection-test@example.test',
  app_metadata: { provider: 'email', providers: ['email'] },
  user_metadata: {},
  created_at: '2026-01-01T00:00:00.000Z',
}

// Synthetic telemetry is limited to this regression suite; it is never seeded into the app.
function event(
  index: number,
  title: string,
  image: string,
  command: string,
  overrides: Record<string, unknown> = {},
) {
  const timestamp = `2026-01-01T10:0${index}:00.000Z`
  return {
    id: `event-${index}`,
    user_id: user.id,
    title,
    source: 'windows_event',
    severity: 'medium',
    category: 'system',
    description: 'Synthetic browser-test event',
    external_id: `original-${index}`,
    hostname: 'test-host-a',
    source_ip: '198.51.100.8',
    dest_ip: '192.0.2.10',
    event_time: timestamp,
    is_sample: true,
    created_at: timestamp,
    updated_at: timestamp,
    raw_data: {
      EventID: 1,
      ProviderName: 'Microsoft-Windows-Sysmon',
      Image: image,
      CommandLine: command,
      ParentImage: 'C:\\Windows\\explorer.exe',
    },
    ...overrides,
  }
}

const events = [
  event(
    1,
    'Synthetic Word child process',
    'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    'powershell.exe -EncodedCommand VABlAHMAdAA=',
    {
      raw_data: {
        EventID: 1,
        ProviderName: 'Microsoft-Windows-Sysmon',
        Image: 'C:\\Windows\\powershell.exe',
        ParentImage: 'C:\\Office\\WINWORD.EXE',
        CommandLine: 'powershell.exe -EncodedCommand VABlAHMAdAA=',
      },
    },
  ),
  event(2, 'Synthetic identity discovery', 'C:\\Windows\\System32\\whoami.exe', 'whoami.exe /all'),
  event(
    3,
    'Synthetic scheduled task',
    'C:\\Windows\\System32\\schtasks.exe',
    'schtasks.exe /create /tn Test',
    { hostname: 'test-host-b', dest_ip: '192.0.2.20' },
  ),
  event(4, 'Synthetic network observation', 'C:\\Windows\\System32\\whoami.exe', 'whoami.exe', {
    source: 'firewall',
    category: 'network',
    hostname: null,
    raw_data: {
      logsource: { product: 'windows', category: 'network_connection' },
      Image: 'C:\\Windows\\System32\\whoami.exe',
    },
  }),
  event(5, 'Synthetic text editor', 'C:\\Windows\\System32\\notepad.exe', 'notepad.exe'),
]

async function mockWorkspace(page: Page, options: { rows?: typeof events; fail?: boolean } = {}) {
  const requests: Array<{ path: string; method: string }> = []
  await page.addInitScript(
    (value) => localStorage.setItem('sb-sentinelboard-test-auth-token', JSON.stringify(value)),
    {
      access_token: 'test-access-token',
      refresh_token: 'test-refresh-token',
      token_type: 'bearer',
      expires_in: 3600,
      expires_at: Math.floor(Date.now() / 1000) + 3600,
      user,
    },
  )
  await page.route('**/*', async (route) => {
    const url = new URL(route.request().url())
    if (url.origin === 'http://127.0.0.1:5173') return route.continue()
    // Never allow this test to reach a production backend or provider.
    if (url.origin !== 'https://sentinelboard-test.supabase.co') return route.abort()
    requests.push({ path: url.pathname, method: route.request().method() })
    if (url.pathname.startsWith('/auth/v1/'))
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(user),
      })
    if (url.pathname === '/rest/v1/events') {
      expect(url.searchParams.get('user_id')).toBe(`eq.${user.id}`)
      expect(url.searchParams.get('limit')).toBe('500')
      return route.fulfill({
        status: options.fail ? 500 : 200,
        contentType: 'application/json',
        body: JSON.stringify(options.fail ? { message: 'Test outage' } : (options.rows ?? events)),
      })
    }
    return route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: '[]',
    })
  })
  await page.goto('/detections')
  await expect(page.getByRole('heading', { name: 'Detection Lab' })).toBeVisible()
  return requests
}

function stat(page: Page, name: string) {
  return page
    .locator('dt')
    .filter({ hasText: new RegExp(`^${name}$`) })
    .locator('..')
    .locator('dd')
    .first()
}

function evidence(page: Page) {
  return page.getByRole('region', { name: 'Event evidence', exact: true })
}

async function readDownload(download: Download) {
  const stream = await download.createReadStream()
  if (!stream) throw new Error('Download stream was unavailable')
  const chunks: Buffer[] = []
  for await (const chunk of stream) chunks.push(Buffer.from(chunk))
  return Buffer.concat(chunks).toString('utf8')
}

test('analyzes real telemetry fields, filters graph entities, and preserves source scope', async ({
  page,
}) => {
  const requests = await mockWorkspace(page)
  await expect(stat(page, 'Events replayed')).toHaveText('5')
  await expect(stat(page, 'Rule matches')).toHaveText('4')
  await expect(stat(page, 'Eligible telemetry')).toHaveText('4')
  await page.getByRole('button', { name: 'host test-host-b, 1 events', exact: true }).click()
  await expect(
    evidence(page).getByRole('button', { name: /Synthetic scheduled task/ }),
  ).toBeVisible()
  await expect(
    evidence(page).getByRole('button', {
      name: /Synthetic Word child process/,
    }),
  ).toHaveCount(0)
  await page.getByRole('slider', { name: 'Replay position' }).fill('2')
  await expect(evidence(page).getByRole('button', { name: /Synthetic/ })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Export investigation' })).toBeDisabled()
  await expect(evidence(page)).toContainText('test-host-b')
  await page.getByRole('button', { name: 'Show full timeline' }).click()
  await expect(
    evidence(page).getByRole('button', { name: /Synthetic scheduled task/ }),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Clear entity filter' }).click()
  await page.getByRole('button', { name: 'Matches only', exact: true }).click()
  await expect(evidence(page).getByRole('button', { name: /Synthetic/ })).toHaveCount(3)
  await page.getByRole('button', { name: 'Matches only', exact: true }).click()
  await evidence(page)
    .getByRole('button', { name: /Synthetic network observation/ })
    .click()
  await expect(page.getByRole('tabpanel')).toContainText('Outside the starter rules’ scope')
  await evidence(page)
    .getByRole('button', { name: /Synthetic Word child process/ })
    .click()
  await expect(page.getByRole('tabpanel')).toContainText('ParentImage ends with')
  await expect(page.getByRole('tabpanel')).toContainText('PowerShell encoded command')
  expect(requests.filter((request) => request.method !== 'GET')).toEqual([])
})

test('replay and search export only the evidence currently visible', async ({ page }) => {
  await mockWorkspace(page)
  await expect(stat(page, 'Events replayed')).toHaveText('5')
  await page.getByRole('slider', { name: 'Replay position' }).fill('2')
  await expect(stat(page, 'Events replayed')).toHaveText('2')
  await expect(stat(page, 'Rule matches')).toHaveText('3')
  await expect(
    evidence(page).getByRole('button', { name: /Synthetic scheduled task/ }),
  ).toHaveCount(0)
  await page.getByRole('textbox', { name: 'Search evidence' }).fill('identity')
  await expect(evidence(page).getByRole('button', { name: /Synthetic/ })).toHaveCount(1)
  const downloadPromise = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export investigation', exact: true }).click()
  const download = await downloadPromise
  expect(download.suggestedFilename()).toBe('sentinelboard-investigation.md')
  const report = await readDownload(download)
  expect(report).toContain('| Events examined | 1 |')
  expect(report).toContain('replay 2/5')
  expect(report).toContain('Synthetic identity discovery')
  expect(report).not.toContain('Synthetic Word child process')
  expect(report).not.toContain('Synthetic scheduled task')
  expect(report).toContain('not confirmed compromise')
  await page.getByRole('button', { name: 'Show full timeline' }).click()
  await page.getByRole('textbox', { name: 'Search evidence' }).fill('')
  await expect(evidence(page).getByRole('button', { name: /Synthetic/ })).toHaveCount(5)
  await page.getByRole('button', { name: 'Play replay' }).click()
  await expect(page.getByRole('button', { name: 'Pause replay' })).toBeVisible()
  await expect(stat(page, 'Events replayed')).toHaveText('0')
  await expect(page.getByRole('button', { name: 'Play replay' })).toBeVisible({
    timeout: 8000,
  })
  await expect(stat(page, 'Events replayed')).toHaveText('5')
})

test('rule tuning changes matches and exports a derived, safely quoted Sigma draft', async ({
  page,
}) => {
  await mockWorkspace(page)
  await page.getByRole('tab', { name: 'Evidence', exact: true }).focus()
  await page.keyboard.press('ArrowRight')
  await expect(page.getByRole('tab', { name: 'Rule studio' })).toBeFocused()
  await expect(page.getByRole('tab', { name: 'Rule studio' })).toHaveAttribute(
    'aria-selected',
    'true',
  )
  await page.getByLabel('Detection hypothesis').selectOption('1')
  const studio = page.getByRole('tabpanel')
  await expect(studio).toContainText('1 event matches this rule')
  await page.getByLabel('Condition 2 value').fill(" -EncodedCommand missing' *?")
  await expect(page.getByLabel('Custom rule title')).toHaveValue(
    'Custom Windows process detection 2',
  )
  await expect(studio).toContainText('0 events match this rule')
  await expect(stat(page, 'Rule matches')).toHaveText('3')
  const downloadPromise = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export Sigma draft' }).click()
  const download = await downloadPromise
  const sigma = await readDownload(download)
  expect(download.suggestedFilename()).toBe('sentinelboard_detection_2.yml')
  expect(sigma).toContain('status: experimental')
  expect(sigma).toContain('category: process_creation')
  expect(sigma).toContain('product: windows')
  expect(sigma).toContain('condition: selection_1 and selection_2')
  expect(sigma).toContain("missing'' \\*\\?")
  expect(sigma).not.toContain('id: fb1700bb-a90c-4ec2-948a-a52ba2a04002')
  expect(sigma).not.toContain('attack.t1059.001')
  expect(sigma).not.toContain('attack.execution')
  await page.getByLabel('Condition 2 value').fill('')
  await expect(page.getByRole('button', { name: 'Export Sigma draft' })).toBeDisabled()
  await page.getByRole('button', { name: 'Reset rule' }).click()
  await expect(studio).toContainText('1 event matches this rule')
  await expect(stat(page, 'Rule matches')).toHaveText('4')
})

test('loads local JSONL without uploads and keeps evidence after a malformed file', async ({
  page,
}) => {
  const requests = await mockWorkspace(page, { rows: [] })
  await expect(page.getByText('No events in this snapshot')).toBeVisible()
  await page.getByLabel('Load local event file').setInputFiles({
    name: 'private-test.jsonl',
    mimeType: 'application/x-ndjson',
    buffer: Buffer.from(
      events
        .slice(0, 2)
        .map((row) => JSON.stringify(row))
        .join('\n'),
    ),
  })
  await expect(page.getByText('Local analysis', { exact: true })).toBeVisible()
  await expect(stat(page, 'Events replayed')).toHaveText('2')
  await expect(stat(page, 'Rule matches')).toHaveText('3')
  await expect(page.getByRole('link', { name: 'Open in event feed' })).toHaveCount(0)
  await page.getByLabel('Load local event file').setInputFiles({
    name: 'broken.json',
    mimeType: 'application/json',
    buffer: Buffer.from('{"title":'),
  })
  await expect(page.getByRole('alert')).toContainText('Invalid JSON')
  await expect(stat(page, 'Events replayed')).toHaveText('2')
  await expect(page.getByText('private-test.jsonl', { exact: true })).toBeVisible()
  expect(requests.filter((request) => request.method !== 'GET')).toEqual([])
  expect(
    requests.some(
      (request) => request.path.startsWith('/storage/') || request.path.startsWith('/functions/'),
    ),
  ).toBe(false)
  await page.getByRole('button', { name: 'Return to workspace' }).click()
  await expect(page.getByText('Workspace snapshot', { exact: true })).toBeVisible()
  await expect(stat(page, 'Events replayed')).toHaveText('0')
})

test('shows actionable empty and failure states and accepts local analysis during an outage', async ({
  page,
}) => {
  await mockWorkspace(page, { fail: true })
  await expect(page.getByRole('alert')).toContainText('Workspace events could not be loaded')
  await expect(page.getByRole('button', { name: 'Export investigation' })).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Retry', exact: true })).toBeVisible()
  await page.getByLabel('Load local event file').setInputFiles({
    name: 'offline.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(events.slice(0, 1))),
  })
  await expect(stat(page, 'Events replayed')).toHaveText('1')
  await expect(page.getByRole('button', { name: 'Export investigation' })).toBeEnabled()
  await expect(
    page.getByText('Workspace events could not be loaded', { exact: false }),
  ).toHaveCount(0)
})

test('keeps entity filters and evidence usable with long values on narrow screens', async ({
  page,
}) => {
  const hostname = `${'long-investigation-host-'.repeat(6)}example.test`
  await page.setViewportSize({ width: 375, height: 812 })
  await mockWorkspace(page, {
    rows: [
      event(
        1,
        'Synthetic long hostname observation',
        'C:\\Windows\\whoami.exe',
        'whoami.exe /all',
        { hostname },
      ),
    ],
  })
  // Move off the rail's hover expansion before targeting the nearby jump link.
  await page.getByRole('button', { name: 'Export investigation' }).hover()
  await page.getByRole('link', { name: 'View events ↓' }).click()
  await expect(evidence(page)).toBeFocused()
  const node = page.getByRole('button', { name: `host ${hostname}, 1 events`, exact: true })
  await node.focus()
  await page.keyboard.press('Enter')
  await expect(node).toHaveAttribute('aria-pressed', 'true')
  await expect(evidence(page)).toContainText(hostname)
  await expect(page.getByRole('button', { name: 'Clear entity filter' })).toBeVisible()
  await evidence(page)
    .getByRole('button', { name: /Synthetic long hostname observation/ })
    .click()
  await expect(page.getByRole('tabpanel')).toBeFocused()
  await expect(page.getByRole('tabpanel')).toContainText(hostname)
  await page.getByRole('button', { name: 'Rule studio ↓' }).click()
  await expect(page.getByRole('tabpanel')).toBeFocused()
  await page.getByLabel('Condition 1 value').fill('whoami.exe')
  await expect(page.getByLabel('Custom rule title')).toBeVisible()
  for (const width of [375, 768, 1280, 1920]) {
    await page.setViewportSize({ width, height: 900 })
    const overflow = await page
      .locator('[aria-labelledby="detection-lab-title"]')
      .evaluate((el) => el.scrollWidth - el.clientWidth)
    expect(overflow, `Detection Lab overflow at ${width}px`).toBeLessThanOrEqual(1)
    for (const label of ['Condition 1 field', 'Condition 1 operator', 'Condition 1 value']) {
      const bounds = await page.getByLabel(label).boundingBox()
      expect(bounds).not.toBeNull()
      expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(width)
      expect(bounds!.width).toBeGreaterThanOrEqual(24)
    }
  }
})

test('rule controls reflow with 200 percent text scaling', async ({ page }) => {
  await mockWorkspace(page)
  await page.setViewportSize({ width: 1280, height: 900 })
  await page.getByRole('tab', { name: 'Rule studio' }).click()
  await page.addStyleTag({ content: 'html { font-size: 200%; }' })
  await expect(page.getByLabel('Condition 1 field')).toBeVisible()
  const field = await page.getByLabel('Condition 1 field').boundingBox()
  expect(field!.width).toBeGreaterThan(200)
  expect(
    await page
      .locator('[aria-labelledby="detection-lab-title"]')
      .evaluate((el) => el.scrollWidth - el.clientWidth),
  ).toBeLessThanOrEqual(1)
  await page.getByRole('button', { name: 'Reset rule' }).click()
  await expect(page.getByRole('button', { name: 'Export Sigma draft' })).toBeEnabled()
})
