import { mkdtempSync, rmSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  closeCacheDb,
  deleteSendingService,
  getIpEnrichment,
  listSendingServices,
  loadCachedReports,
  saveCache,
  setCacheUserDataForTests,
  upsertIpEnrichment,
  upsertSendingService
} from '../src/main/cache'
import type { IpInfo, ReportRow, SendingServiceInput } from '../src/shared/types'

const ACCOUNT = 'acct-enrichment'

function report(id: string, sourceIp: string, headerFrom = 'example.com'): ReportRow {
  return {
    reportId: id,
    orgName: 'google.com',
    domain: 'example.com',
    dateBegin: '2026-07-01T00:00:00.000Z',
    dateEnd: '2026-07-02T00:00:00.000Z',
    total: 1,
    passing: 1,
    failing: 0,
    passRate: 100,
    policyP: 'none',
    records: [
      {
        sourceIp,
        count: 1,
        disposition: 'none',
        dkimResult: 'pass',
        spfResult: 'pass',
        headerFrom,
        dkimDomain: headerFrom,
        spfDomain: headerFrom,
        dkimRawResult: 'pass',
        spfRawResult: 'pass',
        dkimSelectors: [],
        dkimPassSelectors: [],
        passesDmarc: true,
        reasons: []
      }
    ]
  } as ReportRow
}

function ipInfo(ip: string, overrides: Partial<IpInfo> = {}): IpInfo {
  return {
    ip,
    ptr: null,
    provider: 'Example Mail',
    senderKind: 'esp',
    country: null,
    countryCode: null,
    city: null,
    lat: null,
    lon: null,
    asn: 64500,
    asOrg: null,
    cloudProvider: null,
    dnsblHits: [],
    geoSource: 'none',
    ...overrides
  }
}

function service(overrides: Partial<SendingServiceInput> = {}): SendingServiceInput {
  return {
    provider: 'Example Mail',
    domain: 'example.com',
    cidr: null,
    asn: null,
    status: 'known',
    note: null,
    team: null,
    ...overrides
  }
}

function pending(): string[] {
  return loadCachedReports(ACCOUNT).meta.pendingSourceIps ?? []
}

describe('sending service inventory', () => {
  let dir: string

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-enrichment-'))
    setCacheUserDataForTests(dir)
    saveCache({
      accountKey: ACCOUNT,
      reports: [report('r1', '192.0.2.1'), report('r2', '192.0.2.2', 'other.example')],
      lastUid: 1,
      lastFailingTotal: 0,
      knownSourceIps: ['192.0.2.1', '192.0.2.2']
    })
    upsertIpEnrichment([ipInfo('192.0.2.1'), ipInfo('192.0.2.2')])
  })

  afterEach(() => {
    vi.useRealTimers()
    closeCacheDb()
    setCacheUserDataForTests(null)
    rmSync(dir, { recursive: true, force: true })
  })

  it('creates, lists sorted and updates services while keeping createdAt', () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-12-01T10:00:00Z'))
    const created = upsertSendingService(service({ provider: 'zeta' }))
    upsertSendingService(service({ provider: 'Alpha' }))

    vi.setSystemTime(new Date('2026-12-02T10:00:00Z'))
    const updated = upsertSendingService(service({ id: created.id, provider: 'zeta', note: 'x' }))

    expect(updated).toMatchObject({
      id: created.id,
      note: 'x',
      createdAt: '2026-12-01T10:00:00.000Z',
      updatedAt: '2026-12-02T10:00:00.000Z'
    })
    expect(listSendingServices().map((s) => s.provider)).toEqual(['Alpha', 'zeta'])
    expect(listSendingServices()[1]).toEqual(updated)
  })

  it('assigns a new id when the given one is blank', () => {
    const created = upsertSendingService(service({ id: '  ' }))
    expect(created.id.trim()).not.toBe('')
  })

  it('puts matching historical sources back into review when a known service is deleted', () => {
    const known = upsertSendingService(service())
    expect(pending()).toEqual([])

    expect(deleteSendingService(known.id)).toBe(1)

    expect(pending()).toEqual(['192.0.2.1'])
    expect(listSendingServices()).toEqual([])
  })

  it('does not reopen sources when a service that was not known is deleted', () => {
    const investigate = upsertSendingService(service({ status: 'investigate' }))

    expect(deleteSendingService(investigate.id)).toBe(0)
    expect(pending()).toEqual([])
  })

  it('returns 0 for an unknown id', () => {
    expect(deleteSendingService('missing')).toBe(0)
  })

  it('reopens sources when a known service is downgraded', () => {
    const known = upsertSendingService(service())

    upsertSendingService(service({ id: known.id, status: 'investigate' }))

    expect(pending()).toEqual(['192.0.2.1'])
  })

  it('reopens only the sources a narrowed known service no longer covers', () => {
    const known = upsertSendingService(service({ domain: 'example.com, other.example' }))

    upsertSendingService(service({ id: known.id, domain: 'example.com' }))

    expect(pending()).toEqual(['192.0.2.2'])
  })

  it('reopens nothing when a known service only gets a new note', () => {
    const known = upsertSendingService(service())

    upsertSendingService(service({ id: known.id, note: 'checked' }))

    expect(pending()).toEqual([])
  })
})

describe('IP enrichment cache', () => {
  let dir: string

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'dmarc-enrichment-'))
    setCacheUserDataForTests(dir)
  })

  afterEach(() => {
    vi.useRealTimers()
    closeCacheDb()
    setCacheUserDataForTests(null)
    rmSync(dir, { recursive: true, force: true })
  })

  it('round-trips every field', () => {
    const info = ipInfo('203.0.113.9', {
      ptr: 'mx.example.net',
      senderKind: 'gateway',
      country: 'Germany',
      countryCode: 'DE',
      city: 'Berlin',
      lat: 52.5,
      lon: 13.4,
      asOrg: 'Example AS',
      cloudProvider: 'Amazon AWS',
      dnsblHits: ['zen.spamhaus.org'],
      geoSource: 'maxmind'
    })
    upsertIpEnrichment([info])

    expect(getIpEnrichment(['203.0.113.9', '203.0.113.10'])).toEqual(
      new Map([['203.0.113.9', info]])
    )
  })

  it('overwrites an existing entry', () => {
    upsertIpEnrichment([ipInfo('203.0.113.9', { provider: 'Old' })])
    upsertIpEnrichment([ipInfo('203.0.113.9', { provider: 'New', dnsblHits: ['bl.example'] })])

    expect(getIpEnrichment(['203.0.113.9']).get('203.0.113.9')).toMatchObject({
      provider: 'New',
      dnsblHits: ['bl.example']
    })
  })

  it('hides entries once their TTL has passed', () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-12-01T00:00:00Z'))
    upsertIpEnrichment([ipInfo('203.0.113.9')], 60_000)

    vi.setSystemTime(new Date('2026-12-01T00:00:59Z'))
    expect(getIpEnrichment(['203.0.113.9']).size).toBe(1)
    vi.setSystemTime(new Date('2026-12-01T00:01:01Z'))
    expect(getIpEnrichment(['203.0.113.9']).size).toBe(0)
  })

  it('keeps entries for seven days by default', () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-12-01T00:00:00Z'))
    upsertIpEnrichment([ipInfo('203.0.113.9')])

    vi.setSystemTime(new Date('2026-12-07T23:59:00Z'))
    expect(getIpEnrichment(['203.0.113.9']).size).toBe(1)
    vi.setSystemTime(new Date('2026-12-08T00:01:00Z'))
    expect(getIpEnrichment(['203.0.113.9']).size).toBe(0)
  })

  it('ignores an empty update', () => {
    expect(() => upsertIpEnrichment([])).not.toThrow()
    expect(getIpEnrichment(['203.0.113.9']).size).toBe(0)
  })
})
