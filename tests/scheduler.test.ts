import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { AccountPublic, AnalyzeResult, ReportRow } from '../src/shared/types'
import type { NewSendingSourceGroup } from '../src/shared/sending-services'

const settings = vi.hoisted(() => ({
  current: null as unknown as {
    activeAccountId: string | null
    accounts: Array<Partial<AccountPublic>>
    global: Record<string, unknown>
  }
}))

const cache = vi.hoisted(() => ({
  LOCAL_IMPORT_ACCOUNT_KEY: '__local__',
  accountKeyFor: (user: string, host: string, mailbox: string) => `${user}@${host}/${mailbox}`,
  getCachedReportDomains: vi.fn(),
  getDnsHealthCache: vi.fn(),
  getDomainDkimSelectors: vi.fn(),
  getLatestDnsHistoryCheckAt: vi.fn(),
  lastFetchAtFor: vi.fn(),
  loadCachedReports: vi.fn(),
  pruneExpiredReports: vi.fn(),
  recordDnsHistory: vi.fn(),
  recordTransportHistory: vi.fn(),
  upsertDnsHealthCache: vi.fn()
}))
const imap = vi.hoisted(() => ({
  fetchAndAnalyze: vi.fn(),
  loadCombinedCachedAnalyzeResult: vi.fn()
}))
const checkDomainDns = vi.hoisted(() => vi.fn())
const checkTransportSecurity = vi.hoisted(() => vi.fn())
const setMonthlyReportRun = vi.hoisted(() => vi.fn())
const pdf = vi.hoisted(() => ({
  slices: [] as Array<Record<string, unknown>>,
  build: vi.fn(),
  write: vi.fn()
}))

vi.mock('../src/main/cache', () => cache)
vi.mock('../src/main/imap', () => imap)
vi.mock('../src/main/dnscheck', () => ({ checkDomainDns }))
vi.mock('../src/main/transport', () => ({ checkTransportSecurity }))
vi.mock('../src/main/pdf-report', () => ({
  buildPdfReport: pdf.build,
  defaultReportDir: () => '/reports',
  domainHealthFromReports: vi.fn(),
  forensicInPeriod: () => [],
  groupReportsByDomain: () => pdf.slices,
  reportsInPeriod: (rows: unknown[]) => rows,
  writeReportFile: pdf.write
}))
vi.mock('../src/main/settings', async () => {
  const actual =
    await vi.importActual<typeof import('../src/main/settings')>('../src/main/settings')
  return {
    isIgnoredSource: actual.isIgnoredSource,
    parseIgnoredSources: actual.parseIgnoredSources,
    loadSettings: () => settings.current,
    resolveAccountConnection: vi.fn(async (id: string) => ({ id })),
    setMonthlyReportRun
  }
})
vi.mock('electron', () => ({ app: { getPath: () => '/tmp' } }))

type Scheduler = typeof import('../src/main/scheduler')

let scheduler: Scheduler
const notify = vi.fn()
const markTray = vi.fn()
const sent: Array<[string, unknown]> = []

function account(id: string, overrides: Partial<AccountPublic> = {}): Partial<AccountPublic> {
  return {
    id,
    label: id,
    user: `${id}@example.com`,
    host: 'imap.example.com',
    mailbox: 'INBOX',
    hasPassword: true,
    hasOAuth: false,
    ...overrides
  }
}

function globals(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    notifyOnFail: false,
    passRateAlertThreshold: 0,
    notifyNewSource: false,
    ignoredSources: '',
    reportRetentionDays: 0,
    autoFetchMinutes: 0,
    pdfMonthlyEnabled: false,
    pdfMonthlyLastRun: '',
    pdfMonthlyDir: '',
    ...overrides
  }
}

function report(total: number, passing: number, daysAgo = 1): ReportRow {
  const end = new Date(Date.now() - daysAgo * 86_400_000).toISOString()
  return { total, passing, dateBegin: end, dateEnd: end } as ReportRow
}

function result(overrides: Partial<AnalyzeResult> = {}): AnalyzeResult {
  return {
    aggregate: { failing: 0 },
    reports: [],
    errors: [],
    newReports: 0,
    ...overrides
  } as unknown as AnalyzeResult
}

function group(
  ips: string[],
  overrides: Partial<NewSendingSourceGroup> = {}
): NewSendingSourceGroup {
  return {
    provider: 'Example Cloud',
    domain: 'example.com',
    ips,
    status: 'new',
    asn: null,
    ...overrides
  }
}

beforeEach(async () => {
  vi.useFakeTimers()
  for (const fn of [...Object.values(cache), ...Object.values(imap)]) {
    if (typeof fn === 'function' && 'mockReset' in fn) fn.mockReset()
  }
  checkDomainDns.mockReset()
  checkTransportSecurity.mockReset()
  setMonthlyReportRun.mockReset()
  pdf.slices = []
  pdf.build.mockReset()
  pdf.write.mockReset().mockImplementation((_dir: string, name: string) => name)
  notify.mockReset()
  markTray.mockReset()
  sent.length = 0
  imap.fetchAndAnalyze.mockResolvedValue(result())
  cache.getCachedReportDomains.mockReturnValue([])
  cache.getDomainDkimSelectors.mockReturnValue([])
  cache.loadCachedReports.mockReturnValue({ reports: [], forensicReports: [] })
  settings.current = { activeAccountId: 'a', accounts: [account('a')], global: globals() }

  vi.resetModules()
  scheduler = await import('../src/main/scheduler')
  // Same module instance as the scheduler after resetModules: assert on English texts.
  ;(await import('../src/shared/i18n')).setLocale('en')
  scheduler.configureScheduler({
    getMainWindow: () =>
      ({
        webContents: { send: (ch: string, payload: unknown) => sent.push([ch, payload]) }
      }) as never,
    notify,
    markTrayAttentionIfHidden: markTray
  })
})

afterEach(() => {
  scheduler.stopAutoFetch()
  scheduler.stopDnsAutoCheck()
  scheduler.stopMonthlyReport()
  vi.useRealTimers()
})

describe('account helpers', () => {
  it('treats an account as ready with a user and a password or OAuth token', () => {
    expect(scheduler.accountReady(account('a') as AccountPublic)).toBe(true)
    expect(
      scheduler.accountReady(account('a', { hasPassword: false, hasOAuth: true }) as AccountPublic)
    ).toBe(true)
    expect(scheduler.accountReady(account('a', { hasPassword: false }) as AccountPublic)).toBe(
      false
    )
    expect(scheduler.accountReady(account('a', { user: '' }) as AccountPublic)).toBe(false)
  })

  it('picks the import target from the requested or the active account', () => {
    settings.current.accounts = [account('a'), account('b', { mailbox: 'DMARC' })]

    expect(scheduler.importTargetAccount('b')).toEqual({
      user: 'b@example.com',
      host: 'imap.example.com',
      mailbox: 'DMARC'
    })
    expect(scheduler.importTargetAccount()).toMatchObject({ user: 'a@example.com' })
    expect(scheduler.importTargetAccount('missing')).toBeNull()
    expect(scheduler.importTargetAccount('__local__')).toBeNull()
  })

  it('lists every configured account plus the local import slot once', () => {
    settings.current.accounts = [
      account('a'),
      account('a2', { id: 'a2' }),
      account('x', { host: '' })
    ]
    settings.current.accounts[1]!.user = 'a@example.com'

    expect(scheduler.allAccountsCacheKeys()).toEqual([
      'a@example.com@imap.example.com/INBOX',
      '__local__'
    ])
  })
})

describe('runSavedFetch', () => {
  it('rejects a second fetch while one is running', async () => {
    let finish: (r: AnalyzeResult) => void = () => {}
    imap.fetchAndAnalyze.mockReturnValue(new Promise((resolve) => (finish = resolve)))

    const first = scheduler.runSavedFetch()
    await expect(scheduler.runSavedFetch()).rejects.toThrow('A fetch is already running.')
    finish(result())
    await first

    await expect(scheduler.runSavedFetch()).resolves.toMatchObject({ accountId: 'a' })
  })

  it('fails for an unknown account', async () => {
    await expect(scheduler.runSavedFetch('nope')).rejects.toThrow('No IMAP account configured.')
  })

  it('prunes expired reports and flags the tray when new reports arrived', async () => {
    settings.current.global = globals({ reportRetentionDays: 90 })
    imap.fetchAndAnalyze.mockResolvedValue(result({ newReports: 2 }))

    await scheduler.runSavedFetch()

    // The fetch has to know the retention: reports past it are no news.
    expect(imap.fetchAndAnalyze.mock.calls[0][2]).toEqual({ retentionDays: 90 })
    expect(cache.pruneExpiredReports).toHaveBeenCalledWith(90)
    expect(markTray).toHaveBeenCalledTimes(1)
    expect(sent.map(([ch]) => ch)).toEqual(['imap:result'])
  })
})

describe('alerts after a fetch', () => {
  it('reports the failures of the reports a fetch added', async () => {
    settings.current.global = globals({ notifyOnFail: true })
    imap.fetchAndAnalyze.mockResolvedValue(
      result({ aggregate: { failing: 15 }, newFailing: 5 } as never)
    )

    await scheduler.runSavedFetch()

    expect(notify).toHaveBeenCalledWith('New failures: +5 messages (total 15 fail).')
  })

  it('reports new failures although the total fell because old reports expired', async () => {
    settings.current.global = globals({ notifyOnFail: true, reportRetentionDays: 30 })
    // 40 failures left the retention window, 5 new ones arrived: the total went down.
    imap.fetchAndAnalyze.mockResolvedValue(
      result({ aggregate: { failing: 15 }, newFailing: 5 } as never)
    )

    await scheduler.runSavedFetch()

    expect(notify).toHaveBeenCalledWith('New failures: +5 messages (total 15 fail).')
  })

  it('stays quiet when the fetch brought no new failures', async () => {
    settings.current.global = globals({ notifyOnFail: true })
    imap.fetchAndAnalyze.mockResolvedValue(
      result({ aggregate: { failing: 15 }, newFailing: 0 } as never)
    )

    await scheduler.runSavedFetch()

    expect(notify).not.toHaveBeenCalled()
  })

  it('names the account when several are configured', async () => {
    settings.current.accounts = [account('a', { label: 'Work' }), account('b')]
    settings.current.global = globals({ notifyOnFail: true })
    imap.fetchAndAnalyze.mockResolvedValue(
      result({ aggregate: { failing: 1 }, newFailing: 1 } as never)
    )

    await scheduler.runSavedFetch()

    expect(notify).toHaveBeenCalledWith('New failures: +1 messages (total 1 fail) (Work).')
  })

  it('warns about a low 7-day pass rate, ignoring older reports', async () => {
    settings.current.global = globals({ passRateAlertThreshold: 95 })
    imap.fetchAndAnalyze.mockResolvedValue(
      result({ newReports: 1, reports: [report(100, 90), report(1000, 1000, 30)] })
    )

    await scheduler.runSavedFetch()

    expect(notify).toHaveBeenCalledWith('7-day pass rate at 90.0% — below threshold of 95%.')
  })

  it('checks the pass rate only when new reports arrived', async () => {
    settings.current.global = globals({ passRateAlertThreshold: 95 })
    imap.fetchAndAnalyze.mockResolvedValue(result({ newReports: 0, reports: [report(100, 50)] }))

    await scheduler.runSavedFetch()

    expect(notify).not.toHaveBeenCalled()
  })

  it('lists new sending sources and skips ignored and known ones', async () => {
    settings.current.global = globals({ notifyNewSource: true, ignoredSources: '198.51.100.*' })
    imap.fetchAndAnalyze.mockResolvedValue(
      result({
        newSourceIps: ['203.0.113.1', '198.51.100.9', '192.0.2.5'],
        newSendingSources: [
          group(['203.0.113.1'], { provider: 'Example Cloud' }),
          group(['198.51.100.9']),
          group(['192.0.2.5'], { status: 'known' })
        ]
      })
    )

    await scheduler.runSavedFetch()

    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenCalledWith(
      'New source IP detected: IP at Example-Cloud for example.com.'
    )
  })

  it('shows at most three sources and counts the rest', async () => {
    settings.current.global = globals({ notifyNewSource: true })
    const ips = ['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4', '192.0.2.5']
    imap.fetchAndAnalyze.mockResolvedValue(
      result({
        newSourceIps: ips,
        newSendingSources: ips.map((ip, i) =>
          group([ip], { provider: null, domain: i === 0 ? null : `d${i}.example` })
        )
      })
    )

    await scheduler.runSavedFetch()

    expect(notify).toHaveBeenCalledWith(
      'New source IP detected: IP at unknown network (unknown domain), ' +
        'IP at unknown network for d1.example, IP at unknown network for d2.example and 2 more.'
    )
  })

  it('falls back to plain IPs when the source enrichment is missing', async () => {
    settings.current.global = globals({ notifyNewSource: true, ignoredSources: '192.0.2.2' })
    imap.fetchAndAnalyze.mockResolvedValue(
      result({ newSourceIps: ['192.0.2.1', '192.0.2.2'], newSendingSources: undefined })
    )

    await scheduler.runSavedFetch()

    expect(notify).toHaveBeenCalledWith('New source detected: 192.0.2.1.')
  })
})

describe('fetching all accounts', () => {
  beforeEach(() => {
    settings.current.activeAccountId = '__all__'
    settings.current.accounts = [account('a'), account('b'), account('c', { hasPassword: false })]
    imap.loadCombinedCachedAnalyzeResult.mockImplementation(async (_keys, extra) => result(extra))
  })

  it('fetches every ready account and sums the counters', async () => {
    imap.fetchAndAnalyze.mockImplementation(async (conn: { id: string }) =>
      conn.id === 'b'
        ? Promise.reject(new Error('auth failed'))
        : result({ newReports: 3, skipped: 1, errors: ['bad zip'] })
    )
    const { ALL_ACCOUNTS_ID } = await import('../src/shared/account')
    settings.current.activeAccountId = ALL_ACCOUNTS_ID

    const combined = await scheduler.runSavedFetch()

    expect(imap.fetchAndAnalyze).toHaveBeenCalledTimes(2)
    expect(combined).toMatchObject({
      accountId: ALL_ACCOUNTS_ID,
      newReports: 3,
      skipped: 1,
      errors: ['a: bad zip', 'b: auth failed']
    })
    expect(sent.filter(([ch]) => ch === 'imap:progress')).toHaveLength(1)
  })
})

describe('scheduleAutoFetch', () => {
  it('fetches every ready account on the configured interval', async () => {
    settings.current.accounts = [account('a'), account('b'), account('c', { user: '' })]
    settings.current.global = globals({ autoFetchMinutes: 15 })

    scheduler.scheduleAutoFetch()
    await vi.advanceTimersByTimeAsync(14 * 60_000)
    expect(imap.fetchAndAnalyze).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(60_000)
    expect(imap.fetchAndAnalyze).toHaveBeenCalledTimes(2)
  })

  it('does not schedule without an interval or a ready account', async () => {
    settings.current.global = globals({ autoFetchMinutes: 0 })
    scheduler.scheduleAutoFetch()
    settings.current.global = globals({ autoFetchMinutes: 5 })
    settings.current.accounts = [account('a', { hasPassword: false })]
    scheduler.scheduleAutoFetch()

    await vi.advanceTimersByTimeAsync(60 * 60_000)
    expect(imap.fetchAndAnalyze).not.toHaveBeenCalled()
  })

  it('reports a failing account and continues with the next', async () => {
    settings.current.accounts = [account('a'), account('b')]
    imap.fetchAndAnalyze.mockImplementation(async (conn: { id: string }) => {
      if (conn.id === 'a') throw new Error('timeout')
      return result()
    })

    await scheduler.runAutoFetchAll()

    expect(imap.fetchAndAnalyze).toHaveBeenCalledTimes(2)
    expect(sent[0]).toEqual([
      'imap:progress',
      expect.objectContaining({ phase: 'error', message: 'a: timeout' })
    ])
  })
})

describe('scheduleDnsAutoCheck', () => {
  const recent = (): string => new Date(Date.now() - 60 * 60_000).toISOString()
  const old = (): string => new Date(Date.now() - 25 * 60 * 60_000).toISOString()

  beforeEach(() => {
    checkDomainDns.mockImplementation(async (domain: string) => ({ domain }))
    checkTransportSecurity.mockImplementation(async (domain: string) => ({ domain }))
  })

  it('checks only domains whose last check is older than a day', async () => {
    cache.getCachedReportDomains.mockReturnValue(['fresh.example', 'stale.example', 'new.example'])
    cache.getLatestDnsHistoryCheckAt.mockImplementation((domain: string, kind: string) => {
      if (domain === 'fresh.example') return recent()
      if (domain === 'stale.example') return kind === 'dns' ? old() : recent()
      return null
    })
    cache.getDomainDkimSelectors.mockReturnValue([
      { selector: 's1', enabled: true, verified: true },
      { selector: 'off', enabled: false, verified: true }
    ])

    scheduler.scheduleDnsAutoCheck()
    await vi.advanceTimersByTimeAsync(30_000)

    expect(checkDomainDns.mock.calls).toEqual([
      ['stale.example', ['s1']],
      ['new.example', ['s1']]
    ])
    expect(checkTransportSecurity.mock.calls).toEqual([['new.example']])
    expect(cache.upsertDnsHealthCache).toHaveBeenCalledTimes(2)
    expect(notify).not.toHaveBeenCalled()
  })

  it('stores nothing when the resolver did not answer', async () => {
    cache.getCachedReportDomains.mockReturnValue(['a.example'])
    cache.getLatestDnsHistoryCheckAt.mockReturnValue(null)
    // Offline: every record looks missing. Stored, that would log them all as removed.
    checkDomainDns.mockResolvedValue({ domain: 'a.example', lookupFailed: true })
    checkTransportSecurity.mockResolvedValue({ domain: 'a.example', lookupFailed: true })

    scheduler.scheduleDnsAutoCheck()
    await vi.advanceTimersByTimeAsync(30_000)

    expect(checkDomainDns).toHaveBeenCalledTimes(1)
    expect(cache.recordDnsHistory).not.toHaveBeenCalled()
    expect(cache.upsertDnsHealthCache).not.toHaveBeenCalled()
    expect(cache.recordTransportHistory).not.toHaveBeenCalled()
    expect(notify).not.toHaveBeenCalled()
  })

  it('reports failures in one notification and keeps checking', async () => {
    cache.getCachedReportDomains.mockReturnValue(['a.example', 'b.example'])
    cache.getLatestDnsHistoryCheckAt.mockReturnValue('not a date')
    checkDomainDns.mockRejectedValue(new Error('SERVFAIL'))
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})

    scheduler.scheduleDnsAutoCheck()
    await vi.advanceTimersByTimeAsync(30_000)

    expect(checkTransportSecurity).toHaveBeenCalledTimes(2)
    expect(notify).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenCalledWith(
      'Automatic DNS checks failed for 2 domain(s). Example: a.example: SERVFAIL'
    )
    error.mockRestore()
  })

  it('repeats hourly', async () => {
    scheduler.scheduleDnsAutoCheck()
    await vi.advanceTimersByTimeAsync(30_000 + 2 * 60 * 60_000)

    expect(cache.getCachedReportDomains).toHaveBeenCalledTimes(3)
  })

  it('does not run the first check after being stopped', async () => {
    scheduler.scheduleDnsAutoCheck()
    scheduler.stopDnsAutoCheck()
    await vi.advanceTimersByTimeAsync(2 * 60 * 60_000)

    expect(cache.getCachedReportDomains).not.toHaveBeenCalled()
  })

  it('runs the first check only once when rescheduled', async () => {
    scheduler.scheduleDnsAutoCheck()
    scheduler.scheduleDnsAutoCheck()
    await vi.advanceTimersByTimeAsync(30_000)

    expect(cache.getCachedReportDomains).toHaveBeenCalledTimes(1)
  })
})

describe('scheduleMonthlyReport', () => {
  it('runs a due report shortly after start', async () => {
    settings.current.global = globals({ pdfMonthlyEnabled: true })

    scheduler.scheduleMonthlyReport()
    await vi.advanceTimersByTimeAsync(30_000)

    expect(setMonthlyReportRun).toHaveBeenCalledTimes(1)
  })

  it('waits for the last reports of the month and for a fetch that could bring them', async () => {
    const lastRun = new Date(2026, 6, 6).toISOString()
    settings.current.global = globals({ pdfMonthlyEnabled: true, pdfMonthlyLastRun: lastRun })

    // 1 August: the reports for 31 July are still on their way.
    vi.setSystemTime(new Date(2026, 7, 1, 8))
    cache.lastFetchAtFor.mockReturnValue(new Date(2026, 7, 1, 7).toISOString())
    scheduler.scheduleMonthlyReport()
    await vi.advanceTimersByTimeAsync(30_000)
    expect(setMonthlyReportRun).not.toHaveBeenCalled()

    // 5 August, but the mailbox was last fetched on 1 August (the laptop slept): the
    // cache ends there, so the PDF would miss the last days of July.
    vi.setSystemTime(new Date(2026, 7, 5, 8))
    await vi.advanceTimersByTimeAsync(60 * 60_000)
    expect(setMonthlyReportRun).not.toHaveBeenCalled()

    cache.lastFetchAtFor.mockReturnValue(new Date(2026, 7, 5, 8, 30).toISOString())
    await vi.advanceTimersByTimeAsync(60 * 60_000)
    expect(setMonthlyReportRun).toHaveBeenCalledTimes(1)
  })

  it('reports after a week even when a mailbox is no longer fetched', async () => {
    settings.current.global = globals({
      pdfMonthlyEnabled: true,
      pdfMonthlyLastRun: new Date(2026, 6, 6).toISOString()
    })
    cache.lastFetchAtFor.mockReturnValue(null)

    vi.setSystemTime(new Date(2026, 7, 7, 12))
    scheduler.scheduleMonthlyReport()
    await vi.advanceTimersByTimeAsync(30_000)
    expect(setMonthlyReportRun).not.toHaveBeenCalled()

    vi.setSystemTime(new Date(2026, 7, 8, 12))
    await vi.advanceTimersByTimeAsync(60 * 60_000)
    expect(setMonthlyReportRun).toHaveBeenCalledTimes(1)
  })

  it('writes a file again that was made before the month was complete', async () => {
    settings.current.global = globals({ pdfMonthlyEnabled: true })
    pdf.slices = ['a.example', 'b.example'].map((domain) => ({
      domain,
      accountLabels: [],
      reports: [{ ...report(1, 1), records: [] }],
      forensicReports: []
    }))
    pdf.write.mockImplementationOnce((_dir: string, name: string) => name)
    pdf.build.mockResolvedValueOnce(null).mockRejectedValueOnce(new Error('print failed'))

    vi.setSystemTime(new Date(2026, 7, 3, 12))
    scheduler.scheduleMonthlyReport()
    await vi.advanceTimersByTimeAsync(30_000)
    expect(pdf.write).toHaveBeenCalledTimes(1)

    await vi.advanceTimersByTimeAsync(25 * 60 * 60_000)
    // On the 4th: both, a.example included.
    expect(pdf.write).toHaveBeenCalledTimes(3)
  })

  it('asks the mailboxes once before it reports with old data', async () => {
    settings.current.global = globals({
      pdfMonthlyEnabled: true,
      pdfMonthlyLastRun: new Date(2026, 6, 6).toISOString(),
      autoFetchMinutes: 24 * 60
    })
    cache.lastFetchAtFor.mockReturnValue(new Date(2026, 6, 20).toISOString())
    const order: string[] = []
    imap.fetchAndAnalyze.mockImplementation(async () => {
      order.push('fetch')
      return result()
    })
    setMonthlyReportRun.mockImplementation(() => order.push('report'))

    // Started for the first time in weeks, past the deadline.
    vi.setSystemTime(new Date(2026, 7, 12, 8))
    scheduler.scheduleMonthlyReport()
    await vi.advanceTimersByTimeAsync(30_000)

    expect(order).toEqual(['fetch', 'report'])
  })

  it('writes the other domains when one fails and retries only that one a day later', async () => {
    settings.current.global = globals({ pdfMonthlyEnabled: true })
    const slice = (domain: string): Record<string, unknown> => ({
      domain,
      accountLabels: [],
      reports: [{ ...report(1, 1), records: [] }],
      forensicReports: []
    })
    pdf.slices = [slice('a.example'), slice('b.example')]
    pdf.build.mockRejectedValueOnce(new Error('print failed'))

    scheduler.scheduleMonthlyReport()
    await vi.advanceTimersByTimeAsync(30_000)
    expect(pdf.write).toHaveBeenCalledTimes(1)
    expect(setMonthlyReportRun).not.toHaveBeenCalled()
    expect(notify.mock.calls.flat().join(' ')).toContain('a.example: print failed')

    const notified = notify.mock.calls.length
    await vi.advanceTimersByTimeAsync(20 * 60 * 60_000)
    expect(pdf.build).toHaveBeenCalledTimes(2)
    expect(notify).toHaveBeenCalledTimes(notified)

    await vi.advanceTimersByTimeAsync(5 * 60 * 60_000)
    expect(pdf.write).toHaveBeenCalledTimes(2)
    expect(String(pdf.write.mock.calls[1][1])).toContain('a.example')
    expect(setMonthlyReportRun).toHaveBeenCalledTimes(1)
  })

  it('does nothing when monthly reports are off', async () => {
    scheduler.scheduleMonthlyReport()
    await vi.advanceTimersByTimeAsync(2 * 60 * 60_000)

    expect(setMonthlyReportRun).not.toHaveBeenCalled()
  })

  it('runs once when settings are saved several times in a row', async () => {
    settings.current.global = globals({ pdfMonthlyEnabled: true })

    scheduler.scheduleMonthlyReport()
    scheduler.scheduleMonthlyReport()
    scheduler.scheduleMonthlyReport()
    await vi.advanceTimersByTimeAsync(30_000)

    expect(setMonthlyReportRun).toHaveBeenCalledTimes(1)
  })

  it('does not run after being stopped', async () => {
    settings.current.global = globals({ pdfMonthlyEnabled: true })

    scheduler.scheduleMonthlyReport()
    scheduler.stopMonthlyReport()
    await vi.advanceTimersByTimeAsync(2 * 60 * 60_000)

    expect(setMonthlyReportRun).not.toHaveBeenCalled()
  })
})
