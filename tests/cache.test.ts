import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, describe, expect, it } from 'vitest'
import {
  acknowledgePendingSourceIps,
  accountKeyFor,
  accountKeysWithReports,
  addPendingSourceIps,
  LOCAL_IMPORT_ACCOUNT_KEY,
  clearCache,
  clearFullRereadPending,
  clearKnownIpsResetPending,
  closeCacheDb,
  closeRereadOffer,
  addDiscoveredDomainDkimSelectors,
  getDomainDkimSelectors,
  saveDomainDkimSelectors,
  setVerifiedDomainDkimSelectors,
  getIpEnrichment,
  getCachedReportDomains,
  getDnsHealthCache,
  getDnsHistory,
  getLatestDnsHistoryCheckAt,
  importReports,
  isRereadOfferOpen,
  lastFetchAtFor,
  listAllDomainDkimSelectors,
  loadCachedReports,
  mergeReports,
  pruneExpiredReports,
  recordDnsHistory,
  recordTransportHistory,
  requestFullReread,
  reseedKnownIps,
  resetKnownSourceIps,
  saveCache,
  setCacheUserDataForTests,
  upsertDnsHealthCache,
  upsertIpEnrichment,
  upsertSendingService
} from '../src/main/cache'
import { loadCombinedCachedAnalyzeResult } from '../src/main/imap'
import type {
  DnsCheckResult,
  ReportRow,
  TlsRptReportRow,
  TransportSecurityResult
} from '../src/shared/types'
import { loadCachedAnalyzeResult } from '../src/main/imap'
import { importLocalFiles } from '../src/main/import'
import { clearIpInfoMemoryCache } from '../src/main/ipinfo'

/** Schema version as stored in the database file (after the cache module closed it). */
function schemaVersionOf(databasePath: string): string | undefined {
  closeCacheDb()
  const database = new DatabaseSync(databasePath)
  const row = database.prepare("SELECT value FROM schema_meta WHERE key = 'version'").get() as
    { value?: string } | undefined
  database.close()
  return row?.value
}

function sampleReport(id: string): ReportRow {
  return {
    reportId: id,
    orgName: 'google.com',
    domain: 'example.com',
    dateBegin: '2026-07-01T00:00:00.000Z',
    dateEnd: '2026-07-02T00:00:00.000Z',
    total: 2,
    passing: 1,
    failing: 1,
    passRate: 50,
    policyP: 'none',
    records: [
      {
        sourceIp: '192.0.2.1',
        count: 1,
        disposition: 'none',
        dkimResult: 'pass',
        spfResult: 'pass',
        headerFrom: 'example.com',
        dkimDomain: 'example.com',
        spfDomain: 'example.com',
        dkimRawResult: 'pass',
        spfRawResult: 'pass',
        dkimSelectors: ['s1'],
        dkimPassSelectors: ['s1'],
        passesDmarc: true,
        reasons: []
      }
    ]
  }
}

function sampleTlsRptReport(): TlsRptReportRow {
  return {
    id: 'tls-hash',
    reportId: 'tls-1',
    orgName: 'mx.example.net',
    dateBegin: '2026-07-01T00:00:00.000Z',
    dateEnd: '2026-07-02T00:00:00.000Z',
    successfulSessions: 15,
    failedSessions: 2,
    policies: [
      {
        policyType: 'sts',
        policyString: ['version: STSv1'],
        policyDomain: 'example.com',
        mxHosts: ['mail.example.com'],
        successfulSessions: 15,
        failedSessions: 2,
        failureDetails: []
      }
    ]
  }
}

function reportWithFailureRate(
  id: string,
  dateBegin: string,
  dateEnd: string,
  total: number,
  failing: number
): ReportRow {
  const report = sampleReport(id)
  return {
    ...report,
    dateBegin,
    dateEnd,
    total,
    failing,
    passing: total - failing,
    passRate: Math.round(((total - failing) / total) * 1000) / 10
  }
}

function dnsResult(input: {
  checkedAt: string
  dmarc?: string
  spf?: string
  dkim?: Array<{ selector: string; record: string | null; error?: string }>
}): DnsCheckResult {
  return {
    domain: 'example.com',
    checkedAt: input.checkedAt,
    dmarc: {
      found: Boolean(input.dmarc),
      records: input.dmarc ? [input.dmarc] : [],
      policy: input.dmarc ? 'none' : null,
      rua: null,
      ruf: null,
      host: '_dmarc.example.com'
    },
    spf: { found: Boolean(input.spf), records: input.spf ? [input.spf] : [] },
    dkim: {
      selectors: (input.dkim ?? []).map((item) => ({
        selector: item.selector,
        found: Boolean(item.record),
        ...(item.error ? { error: item.error } : {}),
        record: item.record
      }))
    },
    bimi: {
      domain: 'example.com',
      selector: 'default',
      host: 'default._bimi.example.com',
      found: false,
      records: [],
      location: null,
      authority: null
    }
  }
}

function transportResult(checkedAt: string, mode: 'testing' | 'enforce'): TransportSecurityResult {
  return {
    domain: 'example.com',
    checkedAt,
    tlsrpt: {
      found: true,
      records: ['v=TLSRPTv1; rua=mailto:tls@example.com'],
      rua: ['mailto:tls@example.com']
    },
    mtaSts: {
      found: true,
      id: checkedAt,
      records: [`v=STSv1; id=${checkedAt}`],
      policyUrl: 'https://mta-sts.example.com/.well-known/mta-sts.txt',
      policy: { version: 'STSv1', mode, mx: ['mail.example.com'], maxAgeSeconds: 604800 }
    },
    dane: { mx: [] },
    status: mode === 'enforce' ? 'ok' : 'warn',
    reasons: []
  }
}

describe('sqlite cache', () => {
  let dir: string

  afterEach(() => {
    clearIpInfoMemoryCache()
    closeCacheDb()
    setCacheUserDataForTests(null)
    if (dir) rmSync(dir, { recursive: true, force: true })
  })

  it('tracks manual and verified DKIM selectors separately from the enabled state', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)

    addDiscoveredDomainDkimSelectors('example.com', ['real', 'forged'])
    setVerifiedDomainDkimSelectors('Example.com', ['real'])
    // Saving user settings must not drop the report-derived verified flag.
    saveDomainDkimSelectors('example.com', [
      { selector: 'real', enabled: true },
      { selector: 'forged', enabled: true },
      { selector: 'byhand', enabled: true, manual: true }
    ])
    expect(getDomainDkimSelectors('example.com')).toEqual([
      { selector: 'byhand', enabled: true, manual: true },
      { selector: 'forged', enabled: true },
      { selector: 'real', enabled: true, verified: true }
    ])

    // A rotated key no longer passes in the window and loses the flag.
    setVerifiedDomainDkimSelectors('example.com', [])
    expect(getDomainDkimSelectors('example.com').filter((s) => s.verified)).toEqual([])
  })

  it('preserves per-domain DKIM selector settings and adds newly discovered selectors', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)

    addDiscoveredDomainDkimSelectors('Example.com', ['old-selector', 'current'])
    saveDomainDkimSelectors('example.com', [
      { selector: 'old-selector', enabled: false },
      { selector: 'current', enabled: true },
      { selector: 'manual', enabled: true }
    ])
    addDiscoveredDomainDkimSelectors('EXAMPLE.COM', ['old-selector', 'current', 'new-selector'])

    closeCacheDb()
    setCacheUserDataForTests(dir)
    expect(getDomainDkimSelectors('example.com')).toEqual([
      { selector: 'current', enabled: true },
      { selector: 'manual', enabled: true },
      { selector: 'new-selector', enabled: true },
      { selector: 'old-selector', enabled: false }
    ])
  })

  it('saves and loads reports + forensic rows', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)

    saveCache({
      accountKey: 'acct1',
      reports: [sampleReport('r1')],
      tlsRptReports: [sampleTlsRptReport()],
      forensicReports: [
        {
          id: 'f1',
          reportId: null,
          orgName: 'google.com',
          reportedDomain: 'example.com',
          arrivalDate: '2026-07-30T10:00:00.000Z',
          sourceIp: '203.0.113.1',
          authFailure: 'dmarc',
          deliveryResult: 'delivered',
          envelopeFrom: 'a@evil.example',
          headerFrom: 'a@evil.example',
          originalRcptTo: 'u@example.com',
          authenticationResults: 'dmarc=fail',
          subject: 'Hi',
          feedbackType: 'auth-failure'
        }
      ],
      lastUid: 42,
      lastUidArchive: 7,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })

    const loaded = loadCachedReports('acct1')
    expect(loaded.meta.lastUid).toBe(42)
    expect(loaded.meta.lastUidArchive).toBe(7)
    expect(loaded.meta.knownSourceIps).toEqual(['192.0.2.1', '203.0.113.1'])
    expect(loaded.reports).toHaveLength(1)
    expect(loaded.reports[0].records[0].dkimSelectors).toEqual(['s1'])
    expect(loaded.reports[0].records[0].dkimPassSelectors).toEqual(['s1'])
    expect(loaded.reports[0].records[0].dkimRawResult).toBe('pass')
    expect(loaded.reports[0].records[0].spfRawResult).toBe('pass')
    expect(loaded.forensicReports).toHaveLength(1)
    expect(loaded.forensicReports[0].sourceIp).toBe('203.0.113.1')
    expect(loaded.tlsRptReports).toEqual([sampleTlsRptReport()])
  })

  it('keeps the recipient domain and recognizes recipient relays again after loading', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)

    const base = sampleReport('r1')
    const direct = { ...base.records[0], envelopeTo: 'recipient.example' }
    const relayHop = {
      ...direct,
      sourceIp: '40.93.64.92',
      dkimResult: 'fail',
      spfResult: 'fail',
      dkimRawResult: 'fail',
      spfRawResult: 'fail',
      dkimPassSelectors: [],
      passesDmarc: false
    }
    const report = { ...base, records: [direct, relayHop, base.records[0]] }
    saveCache({
      accountKey: 'acct1',
      reports: [report],
      forensicReports: [],
      lastUid: 1,
      lastFailingTotal: 1,
      knownSourceIps: []
    })
    importReports({ accountKey: 'acct2', reports: [report] })

    for (const key of ['acct1', 'acct2']) {
      const records = loadCachedReports(key).reports[0].records
      expect(records.map((r) => [r.envelopeTo, r.recipientRelay])).toEqual([
        ['recipient.example', undefined],
        ['recipient.example', true],
        [undefined, undefined]
      ])
    }
  })

  it('migrates version 10 report records to retain raw authentication results', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    const cacheDir = join(dir, 'cache')
    mkdirSync(cacheDir, { recursive: true })
    const databasePath = join(cacheDir, 'dmarc-lighthouse.sqlite')
    const legacy = new DatabaseSync(databasePath)
    legacy.exec(`
      CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      INSERT INTO schema_meta(key, value) VALUES ('version', '10');
      CREATE TABLE cache_meta (
        account_key TEXT PRIMARY KEY,
        last_uid INTEGER NOT NULL DEFAULT 0,
        last_uid_archive INTEGER NOT NULL DEFAULT 0,
        last_fetch_at TEXT,
        last_failing_total INTEGER NOT NULL DEFAULT 0,
        known_ips_reset_pending INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE report_records (
        account_key TEXT NOT NULL,
        report_id TEXT NOT NULL,
        ordinal INTEGER NOT NULL,
        source_ip TEXT NOT NULL,
        count INTEGER NOT NULL,
        disposition TEXT,
        dkim_result TEXT,
        spf_result TEXT,
        header_from TEXT,
        dkim_domain TEXT,
        spf_domain TEXT,
        passes_dmarc INTEGER NOT NULL,
        reasons_json TEXT NOT NULL,
        selectors_json TEXT NOT NULL,
        PRIMARY KEY (account_key, report_id, ordinal)
      );
    `)
    legacy.close()
    setCacheUserDataForTests(dir)

    loadCachedReports('acct1')
    closeCacheDb()

    const migrated = new DatabaseSync(databasePath)
    const columns = migrated.prepare('PRAGMA table_info(report_records)').all() as Array<{
      name: string
    }>
    const version = migrated
      .prepare("SELECT value FROM schema_meta WHERE key = 'version'")
      .get() as { value: string }
    expect(columns.map((column) => column.name)).toEqual(
      expect.arrayContaining(['dkim_raw_result', 'spf_raw_result', 'envelope_to'])
    )
    expect(version.value).toBe('18')
    expect(
      migrated
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'tlsrpt_reports'")
        .get()
    ).toBeTruthy()
    const indexes = (
      migrated.prepare("SELECT name FROM sqlite_master WHERE type = 'index'").all() as Array<{
        name: string
      }>
    ).map((r) => r.name)
    expect(indexes).toEqual(
      expect.arrayContaining([
        'reports_account_date_idx',
        'reports_domain_date_idx',
        'forensic_account_date_idx',
        'tlsrpt_account_date_idx'
      ])
    )
    migrated.close()
  })

  it('persists pending source IPs until they are acknowledged or the cache is cleared', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [sampleReport('r1')],
      lastUid: 42,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })

    addPendingSourceIps('acct1', ['203.0.113.10', '203.0.113.20'])
    closeCacheDb()
    expect(loadCachedReports('acct1').meta.pendingSourceIps).toEqual([
      '203.0.113.10',
      '203.0.113.20'
    ])

    acknowledgePendingSourceIps('acct1', ['203.0.113.10'])
    expect(loadCachedReports('acct1').meta.pendingSourceIps).toEqual(['203.0.113.20'])

    clearCache('acct1')
    expect(loadCachedReports('acct1').meta.pendingSourceIps).toEqual([])
  })

  it('migrates historical sources for non-known services into the pending queue', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    const accountKey = 'pre-pending-services'
    saveCache({
      accountKey,
      reports: [sampleReport('historical-service')],
      lastUid: 42,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })
    upsertIpEnrichment([
      {
        ip: '192.0.2.1',
        ptr: 'mail.example.net',
        provider: 'Example Mail',
        senderKind: 'esp',
        country: null,
        countryCode: null,
        city: null,
        lat: null,
        lon: null,
        asn: 64500,
        asOrg: 'Example Network',
        cloudProvider: null,
        dnsblHits: [],
        geoSource: 'none'
      }
    ])
    upsertSendingService({
      provider: 'Example Mail',
      domain: 'example.com',
      cidr: null,
      asn: null,
      status: 'investigate',
      note: null,
      team: null
    })
    expect(loadCachedReports(accountKey).meta.pendingSourceIps).toEqual([])

    closeCacheDb()
    const databasePath = join(dir, 'cache', 'dmarc-lighthouse.sqlite')
    const legacy = new DatabaseSync(databasePath)
    legacy.prepare("UPDATE schema_meta SET value = '11' WHERE key = 'version'").run()
    legacy.close()

    expect(loadCachedReports(accountKey).meta.pendingSourceIps).toEqual(['192.0.2.1'])
  })

  it('reconstructs pending sending sources when cached analysis is loaded after restart', async () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    const settings = {
      provider: 'custom' as const,
      host: 'imap.example.com',
      port: 993,
      secure: true,
      user: 'user@example.com',
      authMode: 'password' as const,
      mailbox: 'INBOX',
      archiveMailbox: '',
      subjectFilter: '',
      markSeenAfterFetch: false
    }
    const accountKey = accountKeyFor(settings.user, settings.host, settings.mailbox)
    saveCache({
      accountKey,
      reports: [sampleReport('r1')],
      lastUid: 42,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })
    addPendingSourceIps(accountKey, ['192.0.2.1'])
    upsertIpEnrichment([
      {
        ip: '192.0.2.1',
        ptr: 'mail.example.net',
        provider: 'Example Mail',
        senderKind: 'esp',
        country: null,
        countryCode: null,
        city: null,
        lat: null,
        lon: null,
        asn: 64500,
        asOrg: 'Example Network',
        cloudProvider: null,
        dnsblHits: [],
        geoSource: 'none'
      }
    ])
    closeCacheDb()
    clearIpInfoMemoryCache()

    expect(loadCachedReports(accountKey).meta.pendingSourceIps).toEqual(['192.0.2.1'])
    expect(getIpEnrichment(['192.0.2.1']).get('192.0.2.1')?.provider).toBe('Example Mail')
    const result = await loadCachedAnalyzeResult(settings)
    expect(result.newSourceIps).toEqual([])
    expect(result.newSendingSources).toEqual([
      {
        provider: 'Example Mail',
        domain: 'example.com',
        ips: ['192.0.2.1'],
        status: 'unknown',
        asn: 64500
      }
    ])
  })

  it('keeps mailbox forwarding noise pending until its sender service is resolved', async () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    const settings = {
      provider: 'custom' as const,
      host: 'imap.example.com',
      port: 993,
      secure: true,
      user: 'user@example.com',
      authMode: 'password' as const,
      mailbox: 'INBOX',
      archiveMailbox: '',
      subjectFilter: '',
      markSeenAfterFetch: false
    }
    const accountKey = accountKeyFor(settings.user, settings.host, settings.mailbox)
    const noiseIp = '2a00:1450:4864:20::346'
    const noiseReport = sampleReport('noise')
    noiseReport.records = [
      {
        ...noiseReport.records[0],
        sourceIp: noiseIp,
        dkimResult: 'fail',
        spfResult: 'fail',
        passesDmarc: false,
        reasons: [{ type: 'local_policy', comment: 'arc=pass' }]
      }
    ]
    saveCache({
      accountKey,
      reports: [noiseReport],
      lastUid: 42,
      lastFailingTotal: 1,
      knownSourceIps: [noiseIp]
    })
    addPendingSourceIps(accountKey, [noiseIp])
    upsertIpEnrichment([
      {
        ip: noiseIp,
        ptr: 'mailout.gmx.net',
        provider: 'GMX',
        senderKind: 'mailbox',
        country: null,
        countryCode: null,
        city: null,
        lat: null,
        lon: null,
        asn: 3209,
        asOrg: 'GMX GmbH',
        cloudProvider: null,
        dnsblHits: [],
        geoSource: 'none'
      }
    ])

    const result = await loadCachedAnalyzeResult(settings)
    expect(result.newSendingSources).toEqual([
      {
        provider: 'GMX',
        domain: 'example.com',
        ips: [noiseIp],
        status: 'unknown',
        asn: 3209
      }
    ])
    expect(loadCachedReports(accountKey).meta.pendingSourceIps).toEqual([noiseIp])
  })

  it('migrates legacy JSON cache files', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    const cacheDir = join(dir, 'cache')
    mkdirSync(cacheDir, { recursive: true })
    writeFileSync(
      join(cacheDir, 'legacykey.json'),
      JSON.stringify({
        version: 1,
        accountKey: 'legacykey',
        lastUid: 9,
        lastFetchAt: '2026-07-01T00:00:00.000Z',
        lastFailingTotal: 3,
        knownSourceIps: ['10.0.0.1'],
        reports: [sampleReport('legacy-r')]
      })
    )
    setCacheUserDataForTests(dir)

    const loaded = loadCachedReports('legacykey')
    expect(loaded.reports[0].reportId).toBe('legacy-r')
    expect(loaded.meta.lastUid).toBe(9)
    expect(loaded.meta.knownSourceIps).toEqual(['10.0.0.1'])
  })

  it('clears an account cache', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [sampleReport('r1')],
      lastUid: 5,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })
    clearCache('acct1')
    const loaded = loadCachedReports('acct1')
    expect(loaded.reports).toEqual([])
    expect(loaded.meta.lastUid).toBe(0)
  })

  it('offers one re-read after an upgrade with cached reports and keeps the cache for it', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [sampleReport('r1')],
      lastUid: 5,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })
    expect(isRereadOfferOpen()).toBe(false)
    closeCacheDb()

    // Back to the schema before the recipient domain was stored.
    const databasePath = join(dir, 'cache', 'dmarc-lighthouse.sqlite')
    const previous = new DatabaseSync(databasePath)
    previous.exec(`
      ALTER TABLE report_records DROP COLUMN envelope_to;
      ALTER TABLE cache_meta DROP COLUMN full_reread_pending;
      UPDATE schema_meta SET value = '16' WHERE key = 'version';
    `)
    previous.close()

    expect(isRereadOfferOpen()).toBe(true)
    expect(schemaVersionOf(databasePath)).toBe('18')
    expect(accountKeysWithReports(['acct1', 'acct2'])).toEqual(['acct1'])
    expect(loadCachedReports('acct1').meta.fullRereadPending).toBe(false)

    requestFullReread(['acct1', 'acct2'])
    closeRereadOffer()
    const loaded = loadCachedReports('acct1')
    expect(loaded.meta.fullRereadPending).toBe(true)
    expect(loaded.reports).toHaveLength(1)
    expect(loaded.meta.lastUid).toBe(5)
    expect(loaded.meta.knownSourceIps).toEqual(['192.0.2.1'])
    expect(isRereadOfferOpen()).toBe(false)

    clearFullRereadPending('acct1')
    expect(loadCachedReports('acct1').meta.fullRereadPending).toBe(false)
  })

  it('makes no re-read offer when the cache already holds recipient domains', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    const report = sampleReport('r1')
    report.records[0].envelopeTo = 'recipient.example'
    saveCache({
      accountKey: 'acct1',
      reports: [report],
      lastUid: 5,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })
    closeCacheDb()

    // A cache that stores the recipient domain but cannot yet request a re-read.
    const databasePath = join(dir, 'cache', 'dmarc-lighthouse.sqlite')
    const previous = new DatabaseSync(databasePath)
    previous.exec(`
      ALTER TABLE cache_meta DROP COLUMN full_reread_pending;
      UPDATE schema_meta SET value = '17' WHERE key = 'version';
    `)
    previous.close()

    expect(isRereadOfferOpen()).toBe(false)
    expect(loadCachedReports('acct1').meta.fullRereadPending).toBe(false)
    expect(schemaVersionOf(databasePath)).toBe('18')
  })

  it('resets known source IPs and flags a pending reset until reseeded', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [sampleReport('r1')],
      lastUid: 5,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })

    resetKnownSourceIps('acct1')
    let loaded = loadCachedReports('acct1')
    expect(loaded.meta.knownSourceIps).toEqual([])
    expect(loaded.meta.knownIpsResetPending).toBe(true)
    // Reports and the UID watermark stay untouched by a reset.
    expect(loaded.reports).toHaveLength(1)
    expect(loaded.meta.lastUid).toBe(5)

    reseedKnownIps('acct1', ['192.0.2.1', '198.51.100.9'])
    loaded = loadCachedReports('acct1')
    expect(loaded.meta.knownSourceIps).toEqual(['192.0.2.1', '198.51.100.9'])
    expect(loaded.meta.knownIpsResetPending).toBe(false)
  })

  it('clearKnownIpsResetPending clears the flag without touching known IPs', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [sampleReport('r1')],
      lastUid: 5,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })
    resetKnownSourceIps('acct1')
    clearKnownIpsResetPending('acct1')
    const loaded = loadCachedReports('acct1')
    expect(loaded.meta.knownIpsResetPending).toBe(false)
    expect(loaded.meta.knownSourceIps).toEqual([])
  })

  it('merges reports by reportId', () => {
    const merged = mergeReports([sampleReport('a')], [sampleReport('a'), sampleReport('b')])
    expect(merged.map((r) => r.reportId).sort()).toEqual(['a', 'b'])
  })

  it('imports reports without touching the UID watermarks', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [sampleReport('r1')],
      lastUid: 42,
      lastUidArchive: 7,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })

    const imported = sampleReport('r2')
    imported.records = [{ ...imported.records[0], sourceIp: '198.51.100.9' }]
    const stored = importReports({ accountKey: 'acct1', reports: [imported] })

    expect(stored).toEqual({
      addedReports: 1,
      updatedReports: 0,
      addedForensic: 0,
      addedTlsRpt: 0,
      updatedTlsRpt: 0
    })
    const loaded = loadCachedReports('acct1')
    expect(loaded.reports.map((r) => r.reportId).sort()).toEqual(['r1', 'r2'])
    expect(loaded.meta.lastUid).toBe(42)
    expect(loaded.meta.lastUidArchive).toBe(7)
    expect(loaded.meta.knownSourceIps).toEqual(['192.0.2.1', '198.51.100.9'])
    // Failing baseline follows the cache so imported failures do not trigger alerts.
    expect(loaded.meta.lastFailingTotal).toBe(2)
  })

  it('replaces an already cached report on re-import', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    importReports({ accountKey: 'acct1', reports: [sampleReport('r1')] })

    const again = sampleReport('r1')
    again.records = [...again.records, { ...again.records[0], sourceIp: '198.51.100.9' }]
    const stored = importReports({ accountKey: 'acct1', reports: [again] })

    expect(stored).toEqual({
      addedReports: 0,
      updatedReports: 1,
      addedForensic: 0,
      addedTlsRpt: 0,
      updatedTlsRpt: 0
    })
    const loaded = loadCachedReports('acct1')
    expect(loaded.reports).toHaveLength(1)
    expect(loaded.reports[0].records).toHaveLength(2)
  })

  it('imports into a fresh account slot', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    importReports({
      accountKey: LOCAL_IMPORT_ACCOUNT_KEY,
      reports: [sampleReport('r1')]
    })
    const loaded = loadCachedReports(LOCAL_IMPORT_ACCOUNT_KEY)
    expect(loaded.reports).toHaveLength(1)
    expect(loaded.meta.lastUid).toBe(0)
  })

  it('imports TLS-RPT JSON into the active account cache', async () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    const report = {
      'organization-name': 'mx.example.net',
      'date-range': {
        'start-datetime': '2026-09-29T00:00:00Z',
        'end-datetime': '2026-09-30T00:00:00Z'
      },
      'report-id': 'tls-import-1',
      policies: [
        {
          policy: {
            'policy-type': 'sts',
            'policy-domain': 'example.com',
            'policy-string': ['version: STSv1', 'mode: enforce']
          },
          summary: {
            'total-successful-session-count': 12,
            'total-failure-session-count': 1
          },
          'failure-details': []
        }
      ]
    }
    const account = { user: 'tls@example.com', host: 'imap.example.com', mailbox: 'INBOX' }
    const result = await importLocalFiles(
      [{ name: 'tlsrpt-example.json', data: Buffer.from(JSON.stringify(report)) }],
      account
    )

    expect(result.imported).toMatchObject({ addedTlsRpt: 1, persisted: true })
    expect(result.tlsRptReports).toHaveLength(1)
    expect(result.tlsRptReports[0].failedSessions).toBe(1)
    expect(
      loadCachedReports(accountKeyFor(account.user, account.host, account.mailbox)).tlsRptReports
    ).toHaveLength(1)
  })

  it('keeps permanent DNS history and detects DNS drift outside cache clearing', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [sampleReport('domain-for-scheduled-check')],
      lastUid: 1,
      lastFailingTotal: 0,
      knownSourceIps: []
    })

    recordDnsHistory(
      dnsResult({
        checkedAt: '2026-08-19T08:00:00.000Z',
        dmarc: 'v=DMARC1; p=none',
        spf: 'v=spf1 include:_spf.old.example -all',
        dkim: [{ selector: 's1', record: 'v=DKIM1; p=old' }]
      })
    )
    recordDnsHistory(
      dnsResult({
        checkedAt: '2026-08-19T10:00:00.000Z',
        dmarc: 'v=DMARC1; p=quarantine',
        spf: 'v=spf1 -all',
        dkim: [
          { selector: 's1', record: 'v=DKIM1; p=old' },
          { selector: 's2', record: 'v=DKIM1; p=new' }
        ]
      })
    )

    const history = getDnsHistory('example.com')
    expect(history.snapshots).toHaveLength(2)
    expect(getCachedReportDomains()).toEqual(['example.com'])
    expect(getLatestDnsHistoryCheckAt('example.com', 'dns')).toBe('2026-08-19T10:00:00.000Z')
    expect(getLatestDnsHistoryCheckAt('example.com', 'transport')).toBeNull()
    expect(history.drifts.map((event) => event.title)).toEqual(
      expect.arrayContaining(['DMARC geändert', 'SPF include entfernt', 'Neuer DKIM-Key'])
    )

    clearCache('acct1')
    expect(getDnsHistory('example.com').snapshots).toHaveLength(2)
  })

  it('reports a removed DKIM key only when the selector was looked up again', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    const base = { dmarc: 'v=DMARC1; p=reject', spf: 'v=spf1 -all' }

    recordDnsHistory(
      dnsResult({
        ...base,
        checkedAt: '2026-08-19T08:00:00.000Z',
        dkim: [
          { selector: 's1', record: 'v=DKIM1; p=one' },
          { selector: 's2', record: 'v=DKIM1; p=two' }
        ]
      })
    )
    // s2 was disabled: the next check no longer queries it.
    recordDnsHistory(
      dnsResult({
        ...base,
        checkedAt: '2026-08-19T09:00:00.000Z',
        dkim: [{ selector: 's1', record: 'v=DKIM1; p=one' }]
      })
    )
    expect(getDnsHistory('example.com').drifts).toEqual([])

    // s1 is queried again and has no record any more: a real removal.
    recordDnsHistory(
      dnsResult({
        ...base,
        checkedAt: '2026-08-19T10:00:00.000Z',
        dkim: [{ selector: 's1', record: null }]
      })
    )
    expect(
      getDnsHistory('example.com').drifts.map((event) => [event.kind, event.selector])
    ).toEqual([['dkim-key-removed', 's1']])
  })

  it('reports no DKIM change around a selector lookup that failed', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    const base = { dmarc: 'v=DMARC1; p=reject', spf: 'v=spf1 -all' }
    const key = { selector: 's1', record: 'v=DKIM1; p=one' }

    recordDnsHistory(dnsResult({ ...base, checkedAt: '2026-08-19T08:00:00.000Z', dkim: [key] }))
    // The lookup timed out: nothing is known about the key, so nothing was removed.
    recordDnsHistory(
      dnsResult({
        ...base,
        checkedAt: '2026-08-19T09:00:00.000Z',
        dkim: [{ selector: 's1', record: null, error: 'queryTxt ETIMEOUT' }]
      })
    )
    // And the key that answers again an hour later is not a new one.
    recordDnsHistory(dnsResult({ ...base, checkedAt: '2026-08-19T10:00:00.000Z', dkim: [key] }))

    expect(getDnsHistory('example.com').drifts).toEqual([])

    // A key replaced during the outage of the lookup still shows up afterwards.
    recordDnsHistory(
      dnsResult({
        ...base,
        checkedAt: '2026-08-19T11:00:00.000Z',
        dkim: [{ selector: 's1', record: null, error: 'queryTxt ETIMEOUT' }]
      })
    )
    recordDnsHistory(
      dnsResult({
        ...base,
        checkedAt: '2026-08-19T12:00:00.000Z',
        dkim: [{ selector: 's1', record: 'v=DKIM1; p=two' }]
      })
    )
    expect(getDnsHistory('example.com').drifts.map((e) => e.kind)).toEqual(['dkim-key-changed'])
  })

  it('compares each DKIM selector with the last check that asked for it', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    const base = { dmarc: 'v=DMARC1; p=reject', spf: 'v=spf1 -all' }
    const check = (hour: string, dkim: Array<{ selector: string; record: string | null }>): void =>
      void recordDnsHistory(
        dnsResult({ ...base, checkedAt: `2026-08-19T${hour}:00:00.000Z`, dkim })
      )

    // A check from a wizard, without selectors, is no baseline for DKIM.
    check('07', [])
    check('08', [{ selector: 's1', record: 'v=DKIM1; p=one' }])
    check('09', [])
    check('10', [{ selector: 's1', record: 'v=DKIM1; p=one' }])
    expect(getDnsHistory('example.com').drifts).toEqual([])

    check('11', [])
    check('12', [{ selector: 's1', record: null }])
    expect(getDnsHistory('example.com').drifts.map((e) => e.kind)).toEqual(['dkim-key-removed'])
  })

  it('stores a finite failing total and the time of the fetch', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    expect(lastFetchAtFor('acct1')).toBeNull()

    const before = Date.now()
    // A crafted report can push a sum to Infinity; the column takes no NULL.
    saveCache({
      accountKey: 'acct1',
      reports: [sampleReport('r1')],
      lastUid: 1,
      lastFailingTotal: Number.POSITIVE_INFINITY,
      knownSourceIps: []
    })

    expect(loadCachedReports('acct1').meta.lastFailingTotal).toBe(0)
    expect(Date.parse(lastFetchAtFor('acct1') ?? '')).toBeGreaterThanOrEqual(before)
    expect(lastFetchAtFor('other')).toBeNull()
  })

  it('correlates a DNS drift with a later DMARC fail-rate increase', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [
        reportWithFailureRate(
          'before',
          '2026-08-19T08:00:00.000Z',
          '2026-08-19T09:00:00.000Z',
          1000,
          3
        ),
        reportWithFailureRate(
          'after',
          '2026-08-19T10:00:00.000Z',
          '2026-08-19T12:00:00.000Z',
          1000,
          84
        ),
        reportWithFailureRate(
          'latest',
          '2026-08-20T08:00:00.000Z',
          '2026-08-20T12:00:00.000Z',
          1000,
          200
        )
      ],
      lastUid: 1,
      lastFailingTotal: 87,
      knownSourceIps: []
    })
    recordDnsHistory(
      dnsResult({
        checkedAt: '2026-08-19T08:30:00.000Z',
        spf: 'v=spf1 include:_spf.old.example -all'
      })
    )
    recordDnsHistory(dnsResult({ checkedAt: '2026-08-19T10:00:00.000Z', spf: 'v=spf1 -all' }))

    const [correlation] = getDnsHistory('example.com').correlations
    expect(correlation).toMatchObject({
      beforeReportId: 'before',
      afterReportId: 'latest',
      beforeFailRate: 0.3,
      afterFailRate: 20,
      deltaPercentagePoints: 19.7,
      hoursAfter: 26
    })
  })

  it('does not show a past fail-rate increase after a later report has recovered', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [
        reportWithFailureRate(
          'before',
          '2026-08-19T08:00:00.000Z',
          '2026-08-19T09:00:00.000Z',
          1000,
          3
        ),
        reportWithFailureRate(
          'spike',
          '2026-08-19T10:00:00.000Z',
          '2026-08-19T12:00:00.000Z',
          1000,
          840
        ),
        reportWithFailureRate(
          'latest',
          '2026-08-20T08:00:00.000Z',
          '2026-08-20T09:00:00.000Z',
          1000,
          2
        )
      ],
      lastUid: 1,
      lastFailingTotal: 845,
      knownSourceIps: []
    })
    recordDnsHistory(dnsResult({ checkedAt: '2026-08-19T08:30:00.000Z', spf: 'v=spf1 old' }))
    recordDnsHistory(dnsResult({ checkedAt: '2026-08-19T10:00:00.000Z', spf: 'v=spf1 new' }))

    expect(getDnsHistory('example.com').correlations).toEqual([])
  })

  it('excludes reports that overlap a DNS drift from the before/after comparison', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [
        reportWithFailureRate(
          'before',
          '2026-08-19T08:00:00.000Z',
          '2026-08-19T09:00:00.000Z',
          1000,
          3
        ),
        reportWithFailureRate(
          'overlaps',
          '2026-08-19T09:00:00.000Z',
          '2026-08-19T11:00:00.000Z',
          1000,
          900
        ),
        reportWithFailureRate(
          'after',
          '2026-08-19T11:00:00.000Z',
          '2026-08-19T12:00:00.000Z',
          1000,
          84
        )
      ],
      lastUid: 1,
      lastFailingTotal: 987,
      knownSourceIps: []
    })
    recordDnsHistory(dnsResult({ checkedAt: '2026-08-19T08:30:00.000Z', spf: 'v=spf1 old' }))
    recordDnsHistory(dnsResult({ checkedAt: '2026-08-19T10:00:00.000Z', spf: 'v=spf1 new' }))

    const [correlation] = getDnsHistory('example.com').correlations
    expect(correlation).toMatchObject({
      beforeReportId: 'before',
      afterReportId: 'after',
      afterFailRate: 8.4
    })
  })

  it('detects MTA-STS policy drift in transport history', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)

    recordTransportHistory(transportResult('2026-08-19T08:00:00.000Z', 'testing'))
    recordTransportHistory(transportResult('2026-08-19T09:00:00.000Z', 'enforce'))

    expect(getDnsHistory('example.com').drifts.map((event) => event.title)).toContain(
      'MTA-STS Policy geändert'
    )
  })

  it('reports no MTA-STS change while the policy host does not answer', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    const at = (hour: string, mode: 'testing' | 'enforce' | null): TransportSecurityResult => {
      const result = transportResult(`2026-08-19T${hour}:00:00.000Z`, mode ?? 'testing')
      Object.assign(result.mtaSts, { id: '1', records: ['v=STSv1; id=1'] })
      if (!mode) Object.assign(result.mtaSts, { policy: null, policyUnreachable: true })
      return result
    }
    recordTransportHistory(at('08', 'testing'))
    recordTransportHistory(at('09', null))
    recordTransportHistory(at('10', 'testing'))
    expect(getDnsHistory('example.com').drifts).toEqual([])

    recordTransportHistory(at('11', null))
    recordTransportHistory(at('12', 'enforce'))
    expect(getDnsHistory('example.com').drifts).toHaveLength(1)
  })

  it('appends newly saved reports without dropping the rest', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [sampleReport('r1')],
      lastUid: 1,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })
    const second = sampleReport('r2')
    second.records = [{ ...second.records[0], sourceIp: '198.51.100.9' }]
    saveCache({
      accountKey: 'acct1',
      reports: [second],
      lastUid: 9,
      lastFailingTotal: 2,
      knownSourceIps: ['198.51.100.9']
    })

    const loaded = loadCachedReports('acct1')
    expect(loaded.reports.map((r) => r.reportId).sort()).toEqual(['r1', 'r2'])
    expect(loaded.reports.find((r) => r.reportId === 'r1')?.records[0].sourceIp).toBe('192.0.2.1')
    expect(loaded.reports.find((r) => r.reportId === 'r2')?.records[0].sourceIp).toBe(
      '198.51.100.9'
    )
    expect(loaded.meta.lastUid).toBe(9)
    expect(loaded.meta.knownSourceIps).toEqual(['192.0.2.1', '198.51.100.9'])
  })

  it('persists and updates mailbox uidValidity watermarks', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: 'acct1',
      reports: [sampleReport('r1')],
      lastUid: 12,
      uidValidity: 1001,
      lastUidArchive: 5,
      uidValidityArchive: 2002,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })

    const loaded = loadCachedReports('acct1')
    expect(loaded.meta.uidValidity).toBe(1001)
    expect(loaded.meta.uidValidityArchive).toBe(2002)
  })

  it('combines cached reports across multiple accounts for the all-accounts view', async () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)
    const r1 = sampleReport('r1')
    const r2 = { ...sampleReport('r2'), domain: 'other.org' }
    saveCache({
      accountKey: 'acct1',
      reports: [r1],
      lastUid: 10,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })
    saveCache({
      accountKey: 'acct2',
      reports: [r2],
      lastUid: 5,
      lastFailingTotal: 1,
      knownSourceIps: ['192.0.2.1']
    })

    const combined = await loadCombinedCachedAnalyzeResult([
      'acct1',
      'acct2',
      LOCAL_IMPORT_ACCOUNT_KEY
    ])
    expect(combined.reports.map((r) => r.reportId).sort()).toEqual(['r1', 'r2'])
    expect(combined.aggregate.reportCount).toBe(2)
    expect(combined.aggregate.domains).toEqual(['example.com', 'other.org'])
  })

  it('updates dns_health_cache policy while preserving existing DKIM selectors on selector-less checks', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)

    const initial = dnsResult({
      checkedAt: '2026-08-19T08:00:00.000Z',
      dmarc: 'v=DMARC1; p=none; rua=mailto:dmarc@example.com',
      dkim: [{ selector: 'default', record: 'v=DKIM1; p=abc' }]
    })
    upsertDnsHealthCache('example.com', initial)
    expect(getDnsHealthCache('example.com')?.dmarc.policy).toBe('none')

    const updatedWithoutSelectors: DnsCheckResult = {
      ...dnsResult({
        checkedAt: '2026-08-19T09:00:00.000Z',
        dmarc: 'v=DMARC1; p=reject; rua=mailto:dmarc@example.com',
        dkim: []
      }),
      dmarc: {
        found: true,
        records: ['v=DMARC1; p=reject; rua=mailto:dmarc@example.com'],
        policy: 'reject',
        rua: 'mailto:dmarc@example.com',
        ruf: null,
        host: '_dmarc.example.com'
      }
    }
    upsertDnsHealthCache('example.com', updatedWithoutSelectors)
    const cached = getDnsHealthCache('example.com')
    expect(cached?.dmarc.policy).toBe('reject')
    expect(cached?.dkim.selectors).toEqual([
      { selector: 'default', found: true, record: 'v=DKIM1; p=abc' }
    ])

    // The Ampel passes the authoritative selector set and replaces the cached state.
    upsertDnsHealthCache('example.com', updatedWithoutSelectors, undefined, { replaceDkim: true })
    expect(getDnsHealthCache('example.com')?.dkim.selectors).toEqual([])
  })

  it('prunes expired reports while keeping recent reports, UID watermarks, and DKIM selector configs', () => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-cache-'))
    setCacheUserDataForTests(dir)

    const oldReport: ReportRow = {
      ...sampleReport('old-r1'),
      dateBegin: '2026-01-01T00:00:00.000Z',
      dateEnd: '2026-01-02T00:00:00.000Z'
    }
    const recentReport: ReportRow = {
      ...sampleReport('recent-r2'),
      dateBegin: '2026-10-20T00:00:00.000Z',
      dateEnd: '2026-10-21T00:00:00.000Z'
    }

    saveCache({
      accountKey: 'acct1',
      reports: [oldReport, recentReport],
      lastUid: 42,
      uidValidity: 9001,
      lastFailingTotal: 2,
      knownSourceIps: ['192.0.2.1']
    })
    saveDomainDkimSelectors('example.com', [
      { selector: 's1', enabled: true },
      { selector: 's2', enabled: false }
    ])

    const nowMs = new Date('2026-11-01T00:00:00.000Z').getTime()
    const pruned = pruneExpiredReports(90, nowMs)
    expect(pruned).toEqual({
      deletedReports: 1,
      deletedForensic: 0,
      deletedTlsRpt: 0
    })

    const loaded = loadCachedReports('acct1')
    expect(loaded.reports.map((r) => r.reportId)).toEqual(['recent-r2'])
    expect(loaded.meta.lastUid).toBe(42)
    expect(loaded.meta.uidValidity).toBe(9001)
    expect(loaded.meta.knownSourceIps).toEqual(['192.0.2.1'])

    expect(listAllDomainDkimSelectors()).toEqual({
      'example.com': [
        { selector: 's1', enabled: true },
        { selector: 's2', enabled: false }
      ]
    })
  })
})
