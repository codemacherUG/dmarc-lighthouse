import { describe, expect, it } from 'vitest'
import {
  buildDmarcRecord,
  DEFAULT_BUILDER_INPUT,
  defaultDmarcMailbox,
  isDmarcRecord,
  isValidDomain,
  normalizePct,
  parseDmarcRecord,
  validateBuilderStep
} from '../src/shared/dmarc-builder'

describe('dmarc-builder', () => {
  it('validates domains', () => {
    expect(isValidDomain('example.com')).toBe(true)
    expect(isValidDomain('mail.example.co.uk')).toBe(true)
    expect(isValidDomain('localhost')).toBe(false)
    expect(isValidDomain('')).toBe(false)
  })

  it('suggests dmarc@domain for rua and ruf', () => {
    expect(defaultDmarcMailbox('Example.COM.')).toBe('dmarc@example.com')
  })

  it('builds a complete DMARC record', () => {
    const result = buildDmarcRecord({
      domain: 'Example.COM.',
      policy: 'quarantine',
      subdomainPolicy: 'reject',
      pct: 25,
      rua: 'dmarc@example.com, mailto:backup@example.com',
      ruf: 'ruf@example.com',
      fo: ['1', 'd'],
      adkim: 's',
      aspf: 'r'
    })
    expect(result.host).toBe('_dmarc.example.com')
    expect(result.type).toBe('TXT')
    expect(result.value).toBe(
      'v=DMARC1; p=quarantine; sp=reject; pct=25; rua=mailto:dmarc@example.com,mailto:backup@example.com; ruf=mailto:ruf@example.com; fo=1:d; adkim=s; aspf=r'
    )
  })

  it('omits pct when 100 and sp when same', () => {
    const result = buildDmarcRecord({
      domain: 'example.com',
      policy: 'none',
      subdomainPolicy: 'same',
      pct: 100,
      rua: 'dmarc@example.com',
      ruf: '',
      fo: ['0'],
      adkim: 'r',
      aspf: 'r'
    })
    expect(result.value).toBe('v=DMARC1; p=none; rua=mailto:dmarc@example.com; adkim=r; aspf=r')
  })

  it('parses an existing record into form fields', () => {
    const parsed = parseDmarcRecord(
      'v=DMARC1; p=reject; sp=quarantine; pct=50; rua=mailto:a@example.com; fo=1:s; adkim=s; aspf=s'
    )
    expect(parsed.policy).toBe('reject')
    expect(parsed.subdomainPolicy).toBe('quarantine')
    expect(parsed.pct).toBe(50)
    expect(parsed.rua).toBe('a@example.com')
    expect(parsed.fo).toEqual(['1', 's'])
    expect(parsed.adkim).toBe('s')
    expect(parsed.aspf).toBe('s')
  })

  it('keeps pct=0 of a record it reads instead of starting to enforce', () => {
    const record = 'v=DMARC1; p=quarantine; pct=0; rua=mailto:a@example.com; fo=1'
    const parsed = parseDmarcRecord(record)
    expect(parsed.pct).toBe(0)
    const built = buildDmarcRecord({ ...DEFAULT_BUILDER_INPUT, domain: 'example.com', ...parsed })
    expect(built.value).toContain('pct=0')
    expect(built.value).toContain('fo=1')
    expect(built.warnings).toEqual(['builder.warning.pctDeprecated'])
    expect(
      validateBuilderStep('policy', { ...DEFAULT_BUILDER_INPUT, domain: 'example.com', ...parsed })
    ).toBeNull()
  })

  it('reads an empty or unreadable pct as the default', () => {
    expect(normalizePct('')).toBe(100)
    expect(normalizePct('  ')).toBe(100)
    expect(normalizePct('abc')).toBe(100)
    expect(normalizePct(undefined)).toBe(100)
    expect(normalizePct('0')).toBe(0)
    expect(normalizePct(250)).toBe(100)
    expect(normalizePct(-5)).toBe(0)
    expect(parseDmarcRecord('v=DMARC1; p=reject; pct=').pct).toBe(100)
  })

  it('emits t=y for a testing rollout and warns about legacy pct', () => {
    const tested = buildDmarcRecord({
      domain: 'example.com',
      policy: 'quarantine',
      subdomainPolicy: 'same',
      nonexistentSubdomainPolicy: 'same',
      pct: 100,
      testing: true,
      psd: false,
      rua: 'dmarc@example.com',
      ruf: '',
      fo: ['0'],
      adkim: 'r',
      aspf: 'r'
    })
    expect(tested.value).toContain('t=y')
    expect(tested.warnings).toEqual([])

    const legacy = buildDmarcRecord({
      domain: 'example.com',
      policy: 'quarantine',
      subdomainPolicy: 'same',
      nonexistentSubdomainPolicy: 'same',
      pct: 25,
      testing: false,
      psd: false,
      rua: 'dmarc@example.com',
      ruf: '',
      fo: ['0'],
      adkim: 'r',
      aspf: 'r'
    })
    expect(legacy.value).toContain('pct=25')
    expect(legacy.warnings).toEqual(['builder.warning.pctDeprecated'])
  })

  it('emits np= and psd= when set', () => {
    const result = buildDmarcRecord({
      domain: 'example.com',
      policy: 'reject',
      subdomainPolicy: 'same',
      nonexistentSubdomainPolicy: 'reject',
      pct: 100,
      testing: false,
      psd: true,
      rua: 'dmarc@example.com',
      ruf: '',
      fo: ['0'],
      adkim: 'r',
      aspf: 'r'
    })
    expect(result.value).toBe(
      'v=DMARC1; p=reject; np=reject; rua=mailto:dmarc@example.com; adkim=r; aspf=r; psd=y'
    )
  })

  it('parses t, np and psd back from a record', () => {
    const parsed = parseDmarcRecord('v=DMARC1; p=reject; np=quarantine; t=y; psd=y')
    expect(parsed.nonexistentSubdomainPolicy).toBe('quarantine')
    expect(parsed.testing).toBe(true)
    expect(parsed.psd).toBe(true)
  })

  it('reads keyword values in any case', () => {
    expect(
      parseDmarcRecord('v=DMARC1; p=REJECT; sp=Quarantine; adkim=S; aspf=S; t=Y; fo=D:S')
    ).toMatchObject({
      policy: 'reject',
      subdomainPolicy: 'quarantine',
      adkim: 's',
      aspf: 's',
      testing: true,
      fo: ['d', 's']
    })
  })

  it('tells a DMARC record from other TXT values at the name', () => {
    expect(isDmarcRecord('v=DMARC1; p=none')).toBe(true)
    expect(isDmarcRecord(' V = dmarc1 ;p=none')).toBe(true)
    expect(isDmarcRecord('v=DMARC1')).toBe(true)
    expect(isDmarcRecord('v=spf1 -all')).toBe(false)
    expect(isDmarcRecord('p=reject; v=DMARC1')).toBe(false)
    expect(isDmarcRecord('v=DMARC10; p=none')).toBe(false)
  })

  it('validates wizard steps', () => {
    expect(
      validateBuilderStep('domain', {
        domain: '',
        policy: 'none',
        subdomainPolicy: 'same',
        pct: 100,
        rua: '',
        ruf: '',
        fo: ['0'],
        adkim: 'r',
        aspf: 'r'
      })
    ).toBe('builder.error.domain')

    expect(
      validateBuilderStep('reporting', {
        domain: 'example.com',
        policy: 'none',
        subdomainPolicy: 'same',
        pct: 100,
        rua: '',
        ruf: '',
        fo: ['0'],
        adkim: 'r',
        aspf: 'r'
      })
    ).toBe('builder.error.rua')
  })
})
