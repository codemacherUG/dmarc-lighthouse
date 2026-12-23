import { describe, expect, it } from 'vitest'
import {
  buildSpfRecord,
  DEFAULT_SPF_BUILDER_INPUT,
  parseSpfRecord,
  spfRecordsEquivalent,
  termsToList,
  validateSpfBuilderStep,
  validateSpfRecordSyntax
} from '../src/shared/spf-builder'
import { mergeDomainHealth } from '../src/shared/analyze'

describe('spf-builder', () => {
  it('builds a record from includes, IPs and all', () => {
    const result = buildSpfRecord({
      domain: 'Example.COM.',
      includes: ['_spf.google.com', 'include:spf.protection.outlook.com'],
      ip4: ['203.0.113.5', '198.51.100.0/24'],
      ip6: ['2001:db8::1'],
      useA: true,
      useMx: false,
      all: '-all'
    })
    expect(result.host).toBe('@')
    expect(result.type).toBe('TXT')
    expect(result.value).toBe(
      'v=spf1 include:_spf.google.com include:spf.protection.outlook.com ip4:203.0.113.5 ip4:198.51.100.0/24 ip6:2001:db8::1 a -all'
    )
  })

  it('parses an existing SPF record', () => {
    const parsed = parseSpfRecord('v=spf1 include:_spf.google.com ip4:203.0.113.0/24 mx ~all')
    expect(parsed.includes).toEqual(['_spf.google.com'])
    expect(parsed.ip4).toEqual(['203.0.113.0/24'])
    expect(parsed.useMx).toBe(true)
    expect(parsed.useA).toBe(false)
    expect(parsed.all).toBe('~all')
  })

  it('keeps every term of a record it reads', () => {
    const cases = [
      // Another host is not the domain itself.
      'v=spf1 a:mail.example.net mx:mx.example.net ip4:203.0.113.0/24 -all',
      'v=spf1 a/24 mx/24 include:_spf.google.com ~all',
      // A qualifier turns a match into a fail: dropped, the address would pass.
      'v=spf1 -ip4:203.0.113.7 ip4:203.0.113.0/24 ?include:partner.example -all',
      'v=spf1 exists:%{i}._spf.example.com ptr include:%{d}._spf.example.net -all exp=explain.example.com',
      'v=spf1 include:_spf.google.com a mx ~all'
    ]
    for (const record of cases) {
      const built = buildSpfRecord({
        ...DEFAULT_SPF_BUILDER_INPUT,
        domain: 'example.com',
        ...parseSpfRecord(record),
        template: record
      })
      expect(spfRecordsEquivalent(built.value, record), `${record} → ${built.value}`).toBe(true)
      expect(validateSpfRecordSyntax(built.value)).toEqual([])
    }
  })

  it('keeps the order of a loaded record, which is part of its meaning', () => {
    const record = 'v=spf1 ip4:192.0.2.10 -ip4:192.0.2.0/24 include:_spf.example.net ~all'
    const built = buildSpfRecord({
      ...DEFAULT_SPF_BUILDER_INPUT,
      domain: 'example.com',
      ...parseSpfRecord(record),
      ip4: ['192.0.2.10', '198.51.100.1'],
      template: record
    })
    expect(built.value).toBe(
      'v=spf1 ip4:192.0.2.10 -ip4:192.0.2.0/24 include:_spf.example.net ip4:198.51.100.1 ~all'
    )
    // The other way round no address of the network passes.
    expect(
      spfRecordsEquivalent(
        'v=spf1 ip4:192.0.2.10 -ip4:192.0.2.0/24 -all',
        'v=spf1 -ip4:192.0.2.0/24 ip4:192.0.2.10 -all'
      )
    ).toBe(false)
    // Receivers stop at `all`; what stands behind it must not come alive.
    expect(parseSpfRecord('v=spf1 mx -all ip4:192.0.2.1')).toMatchObject({ useMx: true, ip4: [] })
  })

  it('reads only what the form can hold into its fields', () => {
    const parsed = parseSpfRecord(
      'v=spf1 +a a:mail.example.net -ip4:203.0.113.7 +ip4:198.51.100.1 include:_spf.google.com -all'
    )
    expect(parsed).toMatchObject({
      useA: true,
      useMx: false,
      ip4: ['198.51.100.1'],
      includes: ['_spf.google.com'],
      other: ['a:mail.example.net', '-ip4:203.0.113.7'],
      all: '-all'
    })
  })

  it('puts kept mechanisms first and modifiers last', () => {
    const built = buildSpfRecord({
      ...DEFAULT_SPF_BUILDER_INPUT,
      domain: 'example.com',
      includes: ['_spf.google.com'],
      other: ['exp=explain.example.com', '-ip4:203.0.113.7  a:mail.example.net', 'v=spf1', '-all'],
      all: '~all'
    })
    expect(built.value).toBe(
      'v=spf1 -ip4:203.0.113.7 a:mail.example.net include:_spf.google.com ~all exp=explain.example.com'
    )
  })

  it('keeps a record that hands over to another domain free of all', () => {
    const parsed = parseSpfRecord('v=spf1 redirect=_spf.example.net')
    expect(parsed).toMatchObject({ other: ['redirect=_spf.example.net'], all: 'none' })

    const input = { ...DEFAULT_SPF_BUILDER_INPUT, domain: 'example.com', ...parsed }
    expect(validateSpfBuilderStep('mechanisms', input)).toBeNull()
    // With an all term behind it, the redirect would never be followed.
    expect(buildSpfRecord(input).value).toBe('v=spf1 redirect=_spf.example.net')
    expect(validateSpfBuilderStep('mechanisms', { ...input, all: '-all' })).toBe(
      'spfBuilder.error.redirectWithAll'
    )
    expect(validateSpfBuilderStep('mechanisms', { ...input, other: [] })).toBe(
      'spfBuilder.error.mechanisms'
    )
    expect(
      validateSpfBuilderStep('mechanisms', { ...input, includes: ['a.example'], other: [] })
    ).toBe('spfBuilder.error.noAllWithoutRedirect')
  })

  it('reads a record without all as neutral, which is what it means', () => {
    expect(parseSpfRecord('v=spf1 include:_spf.google.com').all).toBe('?all')
    expect(parseSpfRecord('v=spf1 include:_spf.google.com ALL').all).toBe('+all')
  })

  it('refuses an invalid term among the kept ones', () => {
    const input = {
      ...DEFAULT_SPF_BUILDER_INPUT,
      domain: 'example.com',
      other: ['mail.example.net']
    }
    expect(validateSpfBuilderStep('mechanisms', input)).toBe('spfBuilder.error.other')
    expect(
      termsToList(' a:mail.example.net\n\n -ip4:203.0.113.7 exists:%{i}.example.com ')
    ).toEqual(['a:mail.example.net', '-ip4:203.0.113.7', 'exists:%{i}.example.com'])
  })

  it('treats +qualifiers and mechanism order as equivalent', () => {
    expect(
      spfRecordsEquivalent(
        'v=spf1 include:spf.protection.outlook.com a mx -all',
        'v=spf1 +a +mx include:spf.protection.outlook.com -all'
      )
    ).toBe(true)
    expect(
      spfRecordsEquivalent(
        'v=spf1 include:spf.protection.outlook.com a mx -all',
        'v=spf1 include:spf.protection.outlook.com a mx ~all'
      )
    ).toBe(false)
  })

  it('requires domain and at least one mechanism', () => {
    expect(
      validateSpfBuilderStep('domain', {
        domain: '',
        includes: [],
        ip4: [],
        ip6: [],
        useA: false,
        useMx: false,
        all: '-all'
      })
    ).toBe('spfBuilder.error.domain')

    expect(
      validateSpfBuilderStep('mechanisms', {
        domain: 'example.com',
        includes: [],
        ip4: [],
        ip6: [],
        useA: false,
        useMx: false,
        all: '-all'
      })
    ).toBe('spfBuilder.error.mechanisms')

    expect(
      validateSpfBuilderStep('mechanisms', {
        domain: 'example.com',
        includes: ['_spf.google.com'],
        ip4: [],
        ip6: [],
        useA: false,
        useMx: false,
        all: '-all'
      })
    ).toBeNull()
  })

  it('detects RFC 7208 syntax errors such as bare hostnames and marks domain health bad', () => {
    expect(
      validateSpfRecordSyntax(
        'v=spf1 include:spf.protection.outlook.com a mx mail.xa0.serverdomain.org -all'
      )
    ).toEqual(['mail.xa0.serverdomain.org'])

    expect(
      validateSpfRecordSyntax(
        'v=spf1 a:outbound.ib-lsa.de include:spf.mail.s-web.de ip4:217.110.196.234 ~all'
      )
    ).toEqual([])

    const health = mergeDomainHealth(
      {
        domain: 'impetuum.de',
        total: 100,
        passing: 100,
        failing: 0,
        passRate: 100,
        dkimSelectors: ['selector1']
      },
      {
        domain: 'impetuum.de',
        checkedAt: '2026-11-04T10:00:00.000Z',
        dmarc: {
          found: true,
          records: ['v=DMARC1; p=reject; rua=mailto:dmarc@codemacher.de'],
          policy: 'reject',
          rua: 'mailto:dmarc@codemacher.de',
          ruf: null
        },
        spf: {
          found: true,
          records: ['v=spf1 include:spf.protection.outlook.com a mx mail.xa0.serverdomain.org -all']
        },
        dkim: {
          selectors: [{ selector: 'selector1', found: true, record: 'v=DKIM1; p=abc' }]
        }
      }
    )

    expect(health.spfOk).toBe(false)
    expect(health.status).toBe('bad')
    expect(health.reasons).toContain('health.reason.spfInvalid')
  })
})
