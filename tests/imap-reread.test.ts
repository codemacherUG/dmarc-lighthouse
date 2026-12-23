import { mkdtempSync, rmSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('electron', () => ({ app: { getPath: () => '/tmp', isReady: () => false } }))

/** Mailbox of the fake server: UID → raw mail. */
const mails = new Map<number, Buffer>()
const searches: Array<Record<string, unknown>> = []

vi.mock('imapflow', async () => {
  const { EventEmitter } = await import('events')
  class FakeImapFlow extends EventEmitter {
    mailbox: { uidValidity: bigint } | false = false
    connect(): Promise<void> {
      return Promise.resolve()
    }
    logout(): Promise<void> {
      return Promise.resolve()
    }
    close(): void {
      this.removeAllListeners()
    }
    list(): Promise<Array<{ path: string; flags: Set<string> }>> {
      return Promise.resolve([{ path: 'INBOX', flags: new Set<string>() }])
    }
    getMailboxLock(): Promise<{ release: () => void }> {
      this.mailbox = { uidValidity: 7n }
      return Promise.resolve({ release: () => undefined })
    }
    search(query: Record<string, unknown>): Promise<number[]> {
      searches.push(query)
      const from = typeof query.uid === 'string' ? Number(query.uid.split(':')[0]) : 1
      return Promise.resolve([...mails.keys()].filter((uid) => uid >= from))
    }
    async *fetch(uids: number[]): AsyncGenerator<{ uid: number; source: Buffer }> {
      for (const uid of uids) yield { uid, source: mails.get(uid)! }
    }
  }
  return { ImapFlow: FakeImapFlow }
})

import {
  accountKeyFor,
  closeCacheDb,
  lastFetchAtFor,
  loadCachedReports,
  requestFullReread,
  saveCache,
  setCacheUserDataForTests
} from '../src/main/cache'
import { fetchAndAnalyze } from '../src/main/imap'
import { reportToAggregateXml } from '../src/main/report-xml'
import type { ReportRow, SerializedRecord } from '../src/shared/types'

const settings = {
  host: 'imap.example.com',
  port: 993,
  secure: true,
  user: 'reports@example.com',
  password: 'secret',
  mailbox: 'INBOX',
  subjectFilter: ''
} as Parameters<typeof fetchAndAnalyze>[0]
const accountKey = accountKeyFor(settings.user, settings.host, settings.mailbox)

function record(overrides: Partial<SerializedRecord> = {}): SerializedRecord {
  return {
    sourceIp: '192.0.2.10',
    count: 2,
    disposition: 'none',
    dkimResult: 'pass',
    spfResult: 'pass',
    headerFrom: 'example.com',
    dkimDomain: 'example.com',
    spfDomain: 'example.com',
    dkimSelectors: ['s1'],
    dkimRawResult: 'pass',
    spfRawResult: 'pass',
    passesDmarc: true,
    reasons: [],
    ...overrides
  }
}

function report(
  reportId: string,
  records: SerializedRecord[],
  overrides: Partial<ReportRow> = {}
): ReportRow {
  const total = records.reduce((sum, r) => sum + r.count, 0)
  const passing = records.reduce((sum, r) => sum + (r.passesDmarc ? r.count : 0), 0)
  return {
    reportId,
    orgName: 'Receiver',
    domain: 'example.com',
    dateBegin: '2026-12-01T00:00:00.000Z',
    dateEnd: '2026-12-02T00:00:00.000Z',
    total,
    passing,
    failing: total - passing,
    passRate: total ? Math.round((passing / total) * 1000) / 10 : 0,
    policyP: 'none',
    ...overrides,
    records
  }
}

/** A record that fails DMARC `count` times. */
function failing(count: number, sourceIp = '203.0.113.5'): SerializedRecord {
  return record({
    sourceIp,
    count,
    dkimResult: 'fail',
    spfResult: 'fail',
    dkimRawResult: 'fail',
    spfRawResult: 'fail',
    passesDmarc: false
  })
}

/** ISO time `days` before now. */
function daysAgo(days: number): string {
  return new Date(Date.now() - days * 86_400_000).toISOString()
}

function reportMail(row: ReportRow): Buffer {
  const xml = Buffer.from(reportToAggregateXml(row)).toString('base64')
  return Buffer.from(
    [
      'From: noreply@receiver.example',
      'To: reports@example.com',
      `Subject: Report domain: example.com Report-ID: ${row.reportId}`,
      'MIME-Version: 1.0',
      'Content-Type: multipart/mixed; boundary="part"',
      '',
      '--part',
      'Content-Type: text/plain; charset=utf-8',
      '',
      'DMARC aggregate report',
      '--part',
      'Content-Type: application/xml; name="report.xml"',
      'Content-Disposition: attachment; filename="report.xml"',
      'Content-Transfer-Encoding: base64',
      '',
      ...(xml.match(/.{1,76}/g) ?? []),
      '--part--',
      ''
    ].join('\r\n')
  )
}

describe('full re-read of a mailbox', () => {
  let dir: string | null = null

  afterEach(() => {
    closeCacheDb()
    setCacheUserDataForTests(null)
    if (dir) rmSync(dir, { recursive: true, force: true })
    dir = null
    mails.clear()
    searches.length = 0
  })

  it('reads every mail again, fills in the recipient domain and reports nothing as new', async () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-reread-'))
    setCacheUserDataForTests(dir)
    // Cached by an earlier version: the report is known, the recipient domain is not.
    saveCache({
      accountKey,
      reports: [report('r1', [record()]), report('gone', [record({ sourceIp: '192.0.2.20' })])],
      lastUid: 5,
      uidValidity: 7,
      lastFailingTotal: 0,
      knownSourceIps: ['192.0.2.10', '192.0.2.20']
    })
    mails.set(5, reportMail(report('r1', [record({ envelopeTo: 'recipient.example' })])))

    const unchanged = await fetchAndAnalyze(settings, () => undefined)
    expect(searches.at(-1)).toMatchObject({ uid: '6:*' })
    expect(
      unchanged.reports.find((r) => r.reportId === 'r1')?.records[0].envelopeTo
    ).toBeUndefined()

    requestFullReread([accountKey])
    const result = await fetchAndAnalyze(settings, () => undefined)

    expect(searches.at(-1)).not.toHaveProperty('uid')
    expect(result.newReports).toBe(0)
    expect(result.newSourceIps).toEqual([])
    expect(result.reports.find((r) => r.reportId === 'r1')?.records[0].envelopeTo).toBe(
      'recipient.example'
    )
    const cached = loadCachedReports(accountKey)
    expect(cached.reports.find((r) => r.reportId === 'r1')?.records[0].envelopeTo).toBe(
      'recipient.example'
    )
    // A report whose mail is gone from the mailbox stays in the cache.
    expect(cached.reports.map((r) => r.reportId).sort()).toEqual(['gone', 'r1'])
    expect(cached.meta).toMatchObject({ lastUid: 5, fullRereadPending: false })

    await fetchAndAnalyze(settings, () => undefined)
    expect(searches.at(-1)).toMatchObject({ uid: '6:*' })
  })

  it('keeps the request when the server does not answer the search', async () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-reread-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey,
      reports: [report('r1', [record()])],
      lastUid: 5,
      uidValidity: 7,
      lastFailingTotal: 0,
      knownSourceIps: ['192.0.2.10']
    })
    requestFullReread([accountKey])
    mails.set(5, reportMail(report('r1', [record({ envelopeTo: 'recipient.example' })])))
    const { ImapFlow } = await import('imapflow')
    // imapflow answers a rejected or broken SEARCH with `false` instead of throwing.
    const search = vi
      .spyOn(ImapFlow.prototype, 'search')
      .mockResolvedValueOnce(false as unknown as number[])

    await expect(fetchAndAnalyze(settings, () => undefined)).rejects.toThrow(/INBOX/)
    // Taken for an empty mailbox, the failed search would have ended the re-read.
    expect(loadCachedReports(accountKey).meta.fullRereadPending).toBe(true)
    search.mockRestore()

    const result = await fetchAndAnalyze(settings, () => undefined)
    expect(result.reports.find((r) => r.reportId === 'r1')?.records[0].envelopeTo).toBe(
      'recipient.example'
    )
  })

  it('keeps the request when the mailbox cannot be read', async () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-reread-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey,
      reports: [report('r1', [record()])],
      lastUid: 5,
      uidValidity: 7,
      lastFailingTotal: 0,
      knownSourceIps: ['192.0.2.10']
    })
    requestFullReread([accountKey])
    mails.set(5, Buffer.from('not a mail'))
    const { ImapFlow } = await import('imapflow')
    const search = vi
      .spyOn(ImapFlow.prototype, 'search')
      .mockRejectedValueOnce(new Error('Connection not available'))

    await expect(fetchAndAnalyze(settings, () => undefined)).rejects.toThrow(
      'Connection not available'
    )
    expect(loadCachedReports(accountKey).meta.fullRereadPending).toBe(true)
    search.mockRestore()
  })
})

describe('time of the last fetch', () => {
  let dir = ''
  afterEach(() => {
    closeCacheDb()
    setCacheUserDataForTests(null)
    rmSync(dir, { recursive: true, force: true })
    mails.clear()
  })

  it('moves on when a fetch finds no new mail', async () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-fetch-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey,
      reports: [report('r1', [record()])],
      lastUid: 5,
      uidValidity: 7,
      lastFailingTotal: 0,
      knownSourceIps: ['192.0.2.10']
    })
    const before = Date.parse(lastFetchAtFor(accountKey)!)
    await new Promise((resolve) => setTimeout(resolve, 5))

    await fetchAndAnalyze(settings, () => undefined)

    expect(Date.parse(lastFetchAtFor(accountKey)!)).toBeGreaterThan(before)
    expect(loadCachedReports(accountKey).reports).toHaveLength(1)
  })
})

describe('failures a fetch brings in', () => {
  let dir: string | null = null

  afterEach(() => {
    closeCacheDb()
    setCacheUserDataForTests(null)
    if (dir) rmSync(dir, { recursive: true, force: true })
    dir = null
    mails.clear()
    searches.length = 0
  })

  it('counts the failures of new reports, whatever the total in the cache did', async () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-fetch-'))
    setCacheUserDataForTests(dir)
    const window = { dateBegin: daysAgo(2), dateEnd: daysAgo(1) }
    saveCache({
      accountKey,
      reports: [report('known', [record(), failing(40)], window)],
      lastUid: 5,
      uidValidity: 7,
      lastFailingTotal: 40,
      knownSourceIps: ['192.0.2.10', '203.0.113.5']
    })
    // The same report arrives twice (two rua addresses), next to one read before.
    mails.set(6, reportMail(report('new', [record(), failing(5)], window)))
    mails.set(7, reportMail(report('new', [record(), failing(5)], window)))
    mails.set(8, reportMail(report('known', [record(), failing(40)], window)))

    const result = await fetchAndAnalyze(settings, () => undefined)

    expect(result.newReports).toBe(1)
    expect(result.newFailing).toBe(5)
    expect(result.aggregate.failing).toBe(45)
  })

  it('leaves out reports that are past the retention and deleted right away', async () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-fetch-'))
    setCacheUserDataForTests(dir)
    mails.set(
      1,
      reportMail(
        report('expired', [failing(70)], { dateBegin: daysAgo(401), dateEnd: daysAgo(400) })
      )
    )
    mails.set(
      2,
      reportMail(report('recent', [failing(3)], { dateBegin: daysAgo(2), dateEnd: daysAgo(1) }))
    )

    const result = await fetchAndAnalyze(settings, () => undefined, { retentionDays: 90 })

    expect(result.newFailing).toBe(3)
  })
})
