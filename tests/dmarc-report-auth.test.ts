import { describe, expect, it } from 'vitest'
import {
  externalReportTargets,
  isReportAuthRecord,
  reportUriHost
} from '../src/shared/dmarc-report-auth'
import { buildDmarcRecord, DEFAULT_BUILDER_INPUT } from '../src/shared/dmarc-builder'

describe('reportUriHost', () => {
  it('reads the host of a mailto URI and drops the size limit', () => {
    expect(reportUriHost('mailto:dmarc@Reports.Example.net')).toBe('reports.example.net')
    expect(reportUriHost(' mailto:dmarc@example.net!10m ')).toBe('example.net')
  })

  it('ignores other schemes and malformed addresses', () => {
    expect(reportUriHost('https://example.net/report')).toBeNull()
    expect(reportUriHost('mailto:no-at-sign')).toBeNull()
    expect(reportUriHost('mailto:a@localhost')).toBeNull()
  })
})

describe('externalReportTargets', () => {
  it('returns nothing when every destination shares the organizational domain', () => {
    expect(
      externalReportTargets('mail.example.com', 'mailto:a@example.com', 'mailto:b@rep.example.com')
    ).toEqual([])
  })

  it('builds the _report._dmarc name from the policy domain and the destination host', () => {
    expect(externalReportTargets('Example.com.', 'mailto:a@rua.vendor.net', null)).toEqual([
      {
        host: 'rua.vendor.net',
        tags: ['rua'],
        queryName: 'example.com._report._dmarc.rua.vendor.net'
      }
    ])
  })

  it('merges rua and ruf for the same host and keeps own-domain addresses out', () => {
    const targets = externalReportTargets(
      'example.co.uk',
      'mailto:a@example.co.uk, mailto:b@vendor.net',
      'mailto:c@vendor.net,mailto:d@other.co.uk'
    )
    expect(targets.map(({ host, tags }) => ({ host, tags }))).toEqual([
      { host: 'vendor.net', tags: ['rua', 'ruf'] },
      { host: 'other.co.uk', tags: ['ruf'] }
    ])
  })
})

describe('isReportAuthRecord', () => {
  it('accepts a DMARC record and rejects other TXT strings', () => {
    expect(isReportAuthRecord('v=DMARC1')).toBe(true)
    expect(isReportAuthRecord('v=DMARC1; rua=mailto:x@vendor.net')).toBe(true)
    expect(isReportAuthRecord('v=spf1 -all')).toBe(false)
    expect(isReportAuthRecord('v=DMARC12')).toBe(false)
  })
})

describe('buildDmarcRecord report authorization', () => {
  it('lists the record an external report destination has to publish', () => {
    const record = buildDmarcRecord({
      ...DEFAULT_BUILDER_INPUT,
      domain: 'example.com',
      rua: 'dmarc@example.com reports@vendor.net'
    })
    expect(record.reportAuthRecords).toEqual([
      { host: 'example.com._report._dmarc.vendor.net', value: 'v=DMARC1' }
    ])
  })

  it('lists nothing for own-domain addresses', () => {
    const record = buildDmarcRecord({
      ...DEFAULT_BUILDER_INPUT,
      domain: 'example.com',
      rua: 'dmarc@example.com'
    })
    expect(record.reportAuthRecords).toEqual([])
  })
})
