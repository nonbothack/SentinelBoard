import { expect, test, type Page, type Route } from '@playwright/test'

const user = {
  id: '11111111-1111-4111-8111-111111111111',
  aud: 'authenticated',
  role: 'authenticated',
  email: 'analyst@example.test',
  app_metadata: { provider: 'email', providers: ['email'] },
  user_metadata: {},
  created_at: '2026-01-01T00:00:00.000Z',
}

function session(expiresAt = Math.floor(Date.now() / 1000) + 3600) {
  return {
    access_token: 'test-access-token',
    refresh_token: 'test-refresh-token',
    token_type: 'bearer',
    expires_in: expiresAt - Math.floor(Date.now() / 1000),
    expires_at: expiresAt,
    user,
  }
}

function eventRow(overrides: Record<string, unknown> = {}) {
  return {
    id: '22222222-2222-4222-8222-222222222222', user_id: user.id, source: 'ids', severity: 'high', category: 'authentication',
    title: 'SSH login failure', description: 'Repeated failed authentication', raw_data: { sensor: 'ids-01' }, source_ip: '203.0.113.8', dest_ip: '192.0.2.10', hostname: 'edge-01',
    event_time: '2026-01-01T12:00:00.000Z', is_sample: false, created_at: '2026-01-01T12:00:00.000Z', updated_at: '2026-01-01T12:00:00.000Z', external_id: null,
    ...overrides,
  }
}

function incidentRow() {
  return {
    id: '33333333-3333-4333-8333-333333333333', user_id: user.id, title: 'Suspicious authentication activity', description: 'Review the affected account', severity: 'high', status: 'investigating',
    created_at: '2026-01-01T12:00:00.000Z', updated_at: '2026-01-01T12:00:00.000Z',
  }
}

async function fulfill(route: Route, body: unknown, status = 200) {
  await route.fulfill({ status, contentType: 'application/json', body: body === null ? '' : JSON.stringify(body) })
}

async function mockSupabase(page: Page, options: { seedSession?: boolean; events?: ReturnType<typeof eventRow>[]; onTable?: (table: string, route: Route) => Promise<boolean> } = {}) {
  if (options.seedSession) {
    await page.addInitScript((value) => localStorage.setItem('sb-sentinelboard-test-auth-token', JSON.stringify(value)), session())
  }
  const events = options.events ?? []
  let scanUpload: Record<string, unknown> | null = null
  let tagged = false
  let ingestToken: Record<string, unknown> | null = null
  const incidentActivities: Array<Record<string, unknown>> = []

  await page.route('https://sentinelboard-test.supabase.co/**', async (route) => {
    const url = new URL(route.request().url())
    const method = route.request().method()
    if (url.pathname.startsWith('/auth/v1/')) {
      if (url.pathname.endsWith('/token') && url.searchParams.get('grant_type') === 'password') return fulfill(route, session())
      if (url.pathname.endsWith('/token') && url.searchParams.get('grant_type') === 'refresh_token') return fulfill(route, session())
      if (url.pathname.endsWith('/user')) return fulfill(route, user)
      return fulfill(route, {})
    }
    if (url.pathname.startsWith('/functions/v1/')) {
      if (url.pathname.endsWith('/enrich-ioc')) {
        const now = new Date().toISOString()
        return fulfill(route, {
          cached: false, allProvidersFailed: false, suggestedSeverity: 'high',
          ioc: { id: '44444444-4444-4444-8444-444444444444', user_id: user.id, type: 'ip', value: '8.8.8.8', severity: null, tags: [], notes: null, created_at: now, updated_at: now },
          enrichments: [{ id: '55555555-5555-4555-8555-555555555555', ioc_id: '44444444-4444-4444-8444-444444444444', provider: 'virustotal', status: 'success', raw_response: {}, summary: { malicious: 3, suspicious: 1, harmless: 50, undetected: 20, total_engines: 74, detection_ratio: '3/74', reputation: 0 }, error_message: null, queried_at: now }],
        })
      }
      if (url.pathname.endsWith('/manage-ingest-token')) {
        const input = route.request().postDataJSON() as Record<string, unknown>
        if (input.action === 'create') {
          ingestToken = { id: '99999999-9999-4999-8999-999999999999', label: input.label, token_prefix: 'sb_ingest_abcdef', created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 60_000).toISOString(), last_used_at: null, revoked_at: null }
          return fulfill(route, { token: ingestToken, secret: 'sb_ingest_abcdefghijklmnopqrstuvwxyz0123456789abcdef0123456789abcdef' }, 201)
        }
        if (input.action === 'revoke') return fulfill(route, { revoked: true })
        return fulfill(route, { tokens: ingestToken ? [ingestToken] : [] })
      }
      return fulfill(route, {})
    }
    if (url.pathname.startsWith('/storage/v1/')) return fulfill(route, { Key: url.pathname.split('/object/')[1] ?? 'scan-files' })

    const table = decodeURIComponent(url.pathname.split('/rest/v1/')[1]?.split('/')[0] ?? '')
    if (options.onTable && await options.onTable(table, route)) return
    if (table === 'events' && method === 'GET') return fulfill(route, events)
    if (table === 'event_techniques' && method === 'GET') return fulfill(route, tagged ? [{ id: '66666666-6666-4666-8666-666666666666', event_id: events[0]?.id, technique_id: 'T1059', confidence: 'suggested', assigned_by: user.id, created_at: new Date().toISOString() }] : [])
    if (table === 'event_techniques' && (method === 'POST' || method === 'PATCH')) { tagged = true; return fulfill(route, null, 204) }
    if (table === 'ioc_enrichments') return fulfill(route, [{ id: '55555555-5555-4555-8555-555555555555', ioc_id: '44444444-4444-4444-8444-444444444444', provider: 'virustotal', status: 'success', raw_response: {}, summary: { malicious: 3, suspicious: 1, harmless: 50, undetected: 20, total_engines: 74, detection_ratio: '3/74', reputation: 0 }, error_message: null, queried_at: new Date().toISOString() }])
    if (table === 'scan_uploads') {
      if (method === 'GET') return fulfill(route, scanUpload ? [scanUpload] : [])
      const input = route.request().postDataJSON() as Record<string, unknown>
      if (method === 'POST') scanUpload = { ...input, id: input.id ?? '77777777-7777-4777-8777-777777777777', created_at: new Date().toISOString(), total_findings: 0, parse_status: 'pending' }
      if (method === 'PATCH' && scanUpload) scanUpload = { ...scanUpload, ...input }
      const response = scanUpload ?? {}
      return (route.request().headers().accept ?? '').includes('vnd.pgrst.object') ? fulfill(route, response) : fulfill(route, [response])
    }
    if (table === 'scan_findings' && method === 'GET') return fulfill(route, [{ id: '88888888-8888-4888-8888-888888888888', scan_upload_id: '77777777-7777-4777-8777-777777777777', host: 'app.example.test', port: 443, severity: 'critical', title: 'Apache Log4j RCE', description: 'Remote code execution vulnerability', cve_ids: ['CVE-2021-44228'], reference_urls: [], matched_at: 'https://app.example.test/', raw_finding: {}, created_at: new Date().toISOString() }])
    if (table === 'cisa_kev_entries') return fulfill(route, [{ cve_id: 'CVE-2021-44228', vendor_project: 'Apache', product: 'Log4j', vulnerability_name: 'Apache Log4j remote code execution', date_added: '2021-12-10', short_description: 'Remote code execution', required_action: 'Apply updates.', due_date: '2021-12-24', known_ransomware_campaign_use: 'Known', notes: null, cwes: ['CWE-917'], catalog_version: 'test', catalog_released: '2026-01-01', synced_at: new Date().toISOString() }])
    if (table === 'incidents' && method === 'GET') return fulfill(route, [incidentRow()])
    if (table === 'incidents' && method === 'PATCH') return fulfill(route, incidentRow())
    if (table === 'incident_activity' && method === 'GET') return fulfill(route, incidentActivities)
    if (table === 'incident_activity' && method === 'POST') {
      const input = route.request().postDataJSON() as Record<string, unknown> | Array<Record<string, unknown>>
      for (const row of Array.isArray(input) ? input : [input]) incidentActivities.push({ id: crypto.randomUUID(), ...row, created_at: new Date().toISOString() })
      return fulfill(route, null, 204)
    }
    if (table === 'incident_iocs' || table === 'incident_events' || table === 'ioc_enrichments') return fulfill(route, [])
    if (method === 'HEAD') return route.fulfill({ status: 200, headers: { 'content-range': '0-0/0' } })
    return fulfill(route, [])
  })
}

test('signs in and restores the authenticated session after reload', async ({ page }) => {
  let passwordGrant = false
  await mockSupabase(page, { onTable: async () => false })
  await page.route('https://sentinelboard-test.supabase.co/auth/v1/token?grant_type=password', async (route) => {
    passwordGrant = true
    await fulfill(route, session())
  })
  await page.goto('/login')
  await page.getByLabel('Email').fill(user.email)
  await page.getByLabel('Password').fill('not-a-real-password')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page).toHaveURL(/\/dashboard$/)
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  expect(passwordGrant).toBe(true)
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
})

test('protects every workspace route and returns to the requested page after sign-in', async ({ page }) => {
  await mockSupabase(page)
  for (const path of ['/dashboard', '/ioc', '/attack', '/scans', '/incidents', '/settings', '/detections', '/events']) {
    await page.goto(path)
    await expect(page).toHaveURL(/\/login$/)
    await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible()
    await expect(page.getByRole('navigation', { name: 'Primary navigation' })).toHaveCount(0)
  }
  await page.getByLabel('Email').fill(user.email)
  await page.getByLabel('Password').fill('not-a-real-password')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page).toHaveURL(/\/events$/)
  await expect(page.getByRole('heading', { name: 'Security events' })).toBeVisible()
  await page.getByRole('button', { name: 'Sign Out', exact: true }).click()
  await expect(page).toHaveURL(/\/login$/)
  await page.goto('/events')
  await expect(page).toHaveURL(/\/login$/)
})

test('navigates lazy workspace routes and redirects authenticated public and unknown paths', async ({ page }) => {
  const errors: string[] = []
  page.on('pageerror', (error) => errors.push(error.message))
  await mockSupabase(page, { seedSession: true })
  await page.goto('/dashboard')
  const navigation = page.getByRole('navigation', { name: 'Primary navigation' })
  for (const [name, path] of [
    ['IOC Enrichment', '/ioc'], ['Event Feed', '/events'], ['Detection Lab', '/detections'],
    ['ATT&CK Map', '/attack'], ['Scan Results', '/scans'], ['Incidents', '/incidents'],
    ['Settings', '/settings'], ['Dashboard', '/dashboard'],
  ]) {
    const link = navigation.getByRole('link', { name, exact: true })
    await link.click()
    await expect(page).toHaveURL(new RegExp(`${path}$`))
    await expect(link).toHaveAttribute('aria-current', 'page')
    await expect(page.getByRole('status', { name: 'Loading page' })).toHaveCount(0)
  }
  for (const path of ['/login', '/signup', '/', '/unknown/nested/path']) {
    await page.goto(path)
    await expect(page).toHaveURL(/\/dashboard$/)
    await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toBeVisible()
  }
  expect(errors).toEqual([])
})

test('refreshes an expired session before showing the protected event feed', async ({ page }) => {
  await page.addInitScript((value) => localStorage.setItem('sb-sentinelboard-test-auth-token', JSON.stringify(value)), session(Math.floor(Date.now() / 1000) - 10))
  let refreshed = false
  await mockSupabase(page)
  await page.route('https://sentinelboard-test.supabase.co/auth/v1/token?grant_type=refresh_token', async (route) => {
    refreshed = true
    await fulfill(route, session())
  })
  await page.goto('/events')
  await expect(page.getByRole('heading', { name: 'Security events' })).toBeVisible()
  expect(refreshed).toBe(true)
})

test('enriches an IOC and renders provider results', async ({ page }) => {
  await mockSupabase(page, { seedSession: true })
  await page.goto('/ioc')
  await page.getByLabel('Indicator of compromise value').fill('8.8.8.8')
  await page.getByRole('button', { name: 'Enrich' }).click()
  await expect(page.getByRole('heading', { name: '8.8.8.8' })).toBeVisible()
  await expect(page.getByText('VirusTotal', { exact: false }).first()).toBeVisible()
})

test('uploads scan results and displays the CISA KEV match', async ({ page }) => {
  await mockSupabase(page, { seedSession: true })
  await page.goto('/scans')
  await page.getByRole('button', { name: 'Upload scan' }).click()
  await page.locator('#nuclei-scan-file').setInputFiles({
    name: 'nuclei.json', mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify({ host: 'https://app.example.test', 'template-id': 'CVE-2021-44228', info: { name: 'Apache Log4j RCE', severity: 'critical', classification: { 'cve-id': ['CVE-2021-44228'] } } })),
  })
  await page.getByRole('button', { name: 'Parse and upload' }).click()
  await page.locator('summary').filter({ hasText: 'app.example.test' }).click()
  await expect(page.getByText('Known exploited · CISA KEV')).toBeVisible()
  await expect(page.getByText('CISA notes known ransomware campaign use.')).toBeVisible()
})

test('tags an event with an ATT&CK technique', async ({ page }) => {
  const event = eventRow()
  await mockSupabase(page, { seedSession: true, events: [event] })
  await page.goto('/events')
  await page.getByRole('button', { name: /SSH login failure/ }).click()
  await page.getByRole('button', { name: 'Tag ATT&CK technique' }).click()
  await page.getByRole('combobox', { name: 'Search ATT&CK techniques by ID or name' }).fill('T1059')
  await page.getByRole('option').getByRole('button', { name: /T1059 Command and Scripting/ }).click()
  await expect(page.getByRole('link', { name: /T1059/ })).toBeVisible()
})

test('recovers recent event data when the tab receives focus', async ({ page }) => {
  let eventReads = 0
  const event = eventRow()
  await mockSupabase(page, {
    seedSession: true, events: [event],
    onTable: async (table, route) => {
      if (table === 'events' && route.request().method() === 'GET') eventReads += 1
      return false
    },
  })
  await page.goto('/events')
  await expect(page.getByRole('button', { name: /SSH login failure/ })).toBeVisible()
  const initialReads = eventReads
  await page.evaluate(() => window.dispatchEvent(new Event('focus')))
  await expect.poll(() => eventReads).toBeGreaterThan(initialReads)
})

test('exports an incident investigation report', async ({ page }) => {
  await mockSupabase(page, { seedSession: true })
  await page.goto('/incidents')
  await page.getByRole('button', { name: /Suspicious authentication activity/ }).click()
  await expect(page.getByRole('heading', { name: 'Suspicious authentication activity' })).toBeVisible()
  await page.locator('#incident-playbook-select').selectOption('phishing')
  await page.getByRole('checkbox').first().click()
  await expect(page.getByRole('checkbox').first()).toBeChecked()
  await page.getByRole('tab', { name: 'Report' }).click()
  const downloadPromise = page.waitForEvent('download')
  await page.getByRole('button', { name: /Generate & download/ }).click()
  const download = await downloadPromise
  expect(download.suggestedFilename()).toMatch(/incident-.*\.md/)
  const stream = await download.createReadStream()
  if (!stream) throw new Error('Report download stream is unavailable.')
  const chunks: Buffer[] = []
  for await (const chunk of stream) chunks.push(Buffer.from(chunk))
  const markdown = Buffer.concat(chunks).toString('utf8')
  expect(markdown).toContain('Selected response playbook: Phishing or credential theft')
  expect(markdown).toContain('Completed response checklist: Assign an incident lead')
})

test('creates and revokes a one-time event ingestion token', async ({ page }) => {
  await mockSupabase(page, { seedSession: true })
  await page.goto('/settings')
  await page.getByLabel('Token name').fill('Production SIEM')
  await page.getByRole('button', { name: 'Create token' }).click()
  await expect(page.getByLabel('New event ingestion token')).toHaveValue(/^sb_ingest_/)
  await expect(page.getByText('Copy this token now. It will not be shown again.')).toBeVisible()
  await page.getByRole('button', { name: 'Revoke' }).click()
  await expect(page.getByText('Revoked', { exact: true })).toBeVisible()
})

test('dashboard opens the selected evidence and keeps the workspace stable during navigation', async ({ page }) => {
  const event = eventRow()
  await mockSupabase(page, { seedSession: true, events: [event] })
  await page.goto('/dashboard')
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  await expect(page.getByRole('textbox')).toHaveCount(0)
  const before = await page.locator('main').boundingBox()
  await page.getByRole('navigation', { name: 'Primary navigation' }).getByRole('link', { name: 'Event Feed' }).hover()
  const after = await page.locator('main').boundingBox()
  expect(after?.x).toBe(before?.x)
  expect(after?.width).toBe(before?.width)
  await page.getByRole('link', { name: /SSH login failure/ }).click()
  await expect(page).toHaveURL(new RegExp(`event=${event.id}`))
  await expect(page.getByRole('heading', { name: event.title, exact: true })).toBeVisible()
  await page.reload()
  await expect(page.getByRole('heading', { name: event.title, exact: true })).toBeVisible()
  await page.goBack()
  await expect(page).toHaveURL(/\/dashboard$/)
  await page.goForward()
  await expect(page.getByRole('heading', { name: event.title, exact: true })).toBeVisible()
  await page.goBack()
  await page.getByRole('link', { name: /Suspicious authentication activity/ }).click()
  await expect(page).toHaveURL(new RegExp(`incident=${incidentRow().id}`))
  await expect(page.getByRole('heading', { name: incidentRow().title, exact: true })).toBeVisible()
})

test('dashboard distinguishes an empty workspace from a failed load and can retry', async ({ page }) => {
  let unavailable = true
  await mockSupabase(page, {
    seedSession: true,
    onTable: async (_table, route) => {
      if (unavailable) { await fulfill(route, { message: 'Database temporarily unavailable' }, 503); return true }
      if (route.request().method() === 'HEAD') {
        await route.fulfill({ status: 200, headers: { 'content-range': '*/0' } }); return true
      }
      await fulfill(route, []); return true
    },
  })
  await page.goto('/dashboard')
  await expect(page.getByRole('alert')).toContainText('Dashboard data could not be loaded', { timeout: 25_000 })
  await expect(page.getByLabel('Unavailable')).toHaveCount(5)
  await expect(page.getByText('No events recorded yet')).toHaveCount(0)
  unavailable = false
  await page.getByRole('button', { name: 'Retry', exact: true }).click()
  await expect(page.getByText('No events recorded yet')).toBeVisible()
  await expect(page.getByText('No investigations opened')).toBeVisible()
  await expect(page.getByRole('alert')).toHaveCount(0)
})

test('signup announces email confirmation without leaving a duplicate submit action', async ({ page }) => {
  await mockSupabase(page)
  let signupRequests = 0
  await page.route('https://sentinelboard-test.supabase.co/auth/v1/signup**', async (route) => {
    signupRequests += 1
    await fulfill(route, { user, session: null })
  })
  await page.goto('/signup')
  await expect(page.getByText('You’ll verify your email before signing in.')).toBeVisible()
  await page.getByLabel('Display name').fill('Test analyst')
  await page.getByLabel('Email').fill(user.email)
  await page.getByLabel('Password').fill('not-a-real-password')
  await page.getByRole('button', { name: 'Create account', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Check your email' })).toBeFocused()
  await expect(page.getByRole('status')).toContainText('spam folder')
  await expect(page.getByRole('button', { name: 'Create account' })).toHaveCount(0)
  expect(signupRequests).toBe(1)
  await page.getByRole('link', { name: 'Go to sign in' }).click()
  await expect(page).toHaveURL(/\/login$/)
})

test('login distinguishes unverified email from invalid credentials and service errors', async ({ page }) => {
  await mockSupabase(page)
  let code = 'email_not_confirmed'
  await page.route('https://sentinelboard-test.supabase.co/auth/v1/token?grant_type=password', async (route) => {
    await route.fulfill({ status: 400, contentType: 'application/json', headers: { 'x-supabase-api-version': '2024-01-01', 'access-control-expose-headers': 'x-supabase-api-version' }, body: JSON.stringify({ code, msg: code }) })
  })
  await page.goto('/login')
  await page.getByLabel('Email').fill(user.email)
  await page.getByLabel('Password').fill('not-a-real-password')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('Your email is not verified yet')
  code = 'invalid_credentials'
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('Check your email and password')
  code = 'unexpected_failure'
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('Check your connection and try again')
  await expect(page.getByLabel('Email')).toHaveValue(user.email)
  await expect(page.getByLabel('Password')).toHaveValue('not-a-real-password')
})

test('dashboard reflows at narrow widths and keeps a visible keyboard path', async ({ page }) => {
  await mockSupabase(page, { seedSession: true, events: [eventRow({ title: 'A'.repeat(180), hostname: 'B'.repeat(200) })] })
  for (const width of [320, 375, 768, 1280, 1920]) {
    await page.setViewportSize({ width, height: 900 })
    await page.goto('/dashboard')
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
    const overflow = await page.locator('main').evaluate((element) => element.scrollWidth > element.clientWidth)
    expect(overflow, `dashboard overflows at ${width}px`).toBe(false)
  }
  await page.setViewportSize({ width: 375, height: 812 })
  await page.goto('/dashboard')
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('link', { name: 'Skip to content' })).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.locator('main')).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('link', { name: /Detection Lab Replay/ })).toBeFocused()
  const outline = await page.locator(':focus').evaluate((element) => getComputedStyle(element).outlineStyle)
  expect(outline).toBe('solid')
})

test('auth forms reflow with named controls and honor reduced motion', async ({ page }) => {
  await mockSupabase(page)
  await page.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' })
  for (const path of ['/login', '/signup']) {
    for (const width of [320, 375, 768, 1280, 1920]) {
      await page.setViewportSize({ width, height: 900 })
      await page.goto(path)
      await expect(page.getByRole('heading', { name: path === '/login' ? 'Sign in' : 'Create account', exact: true })).toBeVisible()
      await expect(page.getByLabel('Email')).toBeVisible()
      await expect(page.getByLabel('Password')).toBeVisible()
      const layout = await page.locator('main').evaluate((element) => ({
        overflow: element.scrollWidth > element.clientWidth,
        scheme: getComputedStyle(document.documentElement).colorScheme,
      }))
      expect(layout.overflow, `${path} overflows at ${width}px`).toBe(false)
      expect(layout.scheme).toBe('dark')
    }
  }
  const duration = await page.getByRole('button', { name: 'Create account', exact: true }).evaluate((element) => getComputedStyle(element).transitionDuration)
  expect(Number.parseFloat(duration)).toBeLessThan(0.001)
})
