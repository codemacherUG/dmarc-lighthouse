import { generateKeyPairSync } from 'crypto'
import { describe, expect, it, vi } from 'vitest'
import {
  ancestorZones,
  checkReportAuthorization,
  discoverDmarcRecords,
  inspectDkimRecord,
  normalizeDkimSelector,
  parseDnssecResponse,
  parseDnssecWireResponse,
  parseDmarcPolicy,
  resolveMxRecords,
  resolveTxtRecords
} from '../src/main/dnscheck'
import { t } from '../src/shared/i18n'
import { selectorsForDnsCheck } from '../src/shared/dkim-selector'
import { resolveMxReliable, resolveNsReliable, resolveTxtReliable } from '../src/main/dns-env'

vi.mock('../src/main/dns-env', async () => {
  const actual = await vi.importActual<typeof import('../src/main/dns-env')>('../src/main/dns-env')
  return {
    ...actual,
    resolveTxtReliable: vi.fn(async (name: string) => {
      const directRecord = txtByHost.get(name)
      if (directRecord) return [[directRecord]]
      const zone = name.replace(/^_dmarc\./, '')
      const record = txtByZone.get(zone)
      if (!record) throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' })
      return [[record]]
    }),
    resolveNsReliable: vi.fn(async () => {
      throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' })
    }),
    resolveMxReliable: vi.fn(async () => [
      { exchange: 'mx2.example.com.', priority: 20 },
      { exchange: 'mx1.example.com.', priority: 10 }
    ])
  }
})

let txtByZone = new Map<string, string>()
let txtByHost = new Map<string, string>()

describe('resolveMxRecords', () => {
  it('queries the recursive resolver when no authoritative resolver is available', async () => {
    await expect(resolveMxRecords('example.com', null)).resolves.toEqual([
      { exchange: 'mx1.example.com', priority: 10 },
      { exchange: 'mx2.example.com', priority: 20 }
    ])
    expect(resolveMxReliable).toHaveBeenCalledWith('example.com')
  })

  it('uses authoritative MX records and orders them by preference', async () => {
    const auth = {
      resolveTxt: vi.fn(async () => []),
      resolveCname: vi.fn(async () => []),
      resolveMx: vi.fn(async () => [
        { exchange: 'backup.example.com.', priority: 20 },
        { exchange: 'Mail.Example.com.', priority: 10 }
      ])
    }

    await expect(resolveMxRecords('example.com', auth)).resolves.toEqual([
      { exchange: 'mail.example.com', priority: 10 },
      { exchange: 'backup.example.com', priority: 20 }
    ])
    expect(auth.resolveMx).toHaveBeenCalledWith('example.com')
  })

  it('falls back to the recursive resolver when the authoritative query fails', async () => {
    vi.mocked(resolveMxReliable).mockClear()
    const auth = {
      resolveTxt: vi.fn(async () => []),
      resolveCname: vi.fn(async () => []),
      resolveMx: vi.fn(async () => {
        throw new Error('authoritative server unavailable')
      })
    }

    await expect(resolveMxRecords('example.com', auth)).resolves.toEqual([
      { exchange: 'mx1.example.com', priority: 10 },
      { exchange: 'mx2.example.com', priority: 20 }
    ])
    expect(resolveMxReliable).toHaveBeenCalledWith('example.com')
  })

  it('treats a domain without MX data as an empty result', async () => {
    const auth = {
      resolveTxt: vi.fn(async () => []),
      resolveCname: vi.fn(async () => []),
      resolveMx: vi.fn(async () => {
        throw Object.assign(new Error('No data'), { code: 'ENODATA' })
      })
    }

    await expect(resolveMxRecords('example.com', auth)).resolves.toEqual([])
  })
})

describe('normalizeDkimSelector', () => {
  it('keeps a bare selector', () => {
    expect(normalizeDkimSelector('default')).toBe('default')
    expect(normalizeDkimSelector(' google ')).toBe('google')
    expect(normalizeDkimSelector('selector1')).toBe('selector1')
  })

  it('strips ._domainkey and a full hostname', () => {
    expect(normalizeDkimSelector('default._domainkey')).toBe('default')
    expect(normalizeDkimSelector('default._domainkey.')).toBe('default')
    expect(normalizeDkimSelector('default._domainkey.auto-ahlhelm.de')).toBe('default')
    expect(normalizeDkimSelector('default._domainkey.auto-ahlhelm.de.')).toBe('default')
  })

  it('rejects empty or invalid input', () => {
    expect(normalizeDkimSelector('')).toBeNull()
    expect(normalizeDkimSelector('._domainkey')).toBeNull()
    expect(normalizeDkimSelector('_domainkey.example.com')).toBeNull()
    expect(normalizeDkimSelector('bad selector')).toBeNull()
  })
})

describe('selectorsForDnsCheck', () => {
  it('uses the enabled verified or manual domain selectors before selectors from reports', () => {
    expect(
      selectorsForDnsCheck(
        [],
        [
          { selector: 'dkim', enabled: true, verified: true },
          { selector: 'byhand', enabled: true, manual: true },
          { selector: 'forged', enabled: true },
          { selector: 'mail4', enabled: false, verified: true }
        ],
        ['dkim', 'mail4', 'mail8']
      )
    ).toEqual(['dkim', 'byhand'])
  })

  it('uses report selectors when no domain settings exist', () => {
    expect(selectorsForDnsCheck([], [], ['dkim', 'mail4'])).toEqual(['dkim', 'mail4'])
  })

  it('lets explicitly entered selectors override domain settings', () => {
    expect(
      selectorsForDnsCheck(['manual'], [{ selector: 'mail4', enabled: false }], ['dkim'])
    ).toEqual(['manual'])
  })
})

describe('resolveTxtRecords', () => {
  it('follows an authoritative CNAME to a TXT record in another zone', async () => {
    const target = 'selector1-example-com._domainkey.example.onmicrosoft.com'
    txtByHost = new Map([[target, 'v=DKIM1; k=rsa; p=test']])
    const auth = {
      resolveTxt: vi.fn(async () => []),
      resolveCname: vi.fn(async () => [target])
    }

    await expect(resolveTxtRecords('selector1._domainkey.example.com', auth)).resolves.toEqual([
      ['v=DKIM1; k=rsa; p=test']
    ])
  })

  it('asks the recursive resolver for a service name delegated to other servers', async () => {
    txtByHost = new Map([['_dmarc.example.com', 'v=DMARC1; p=reject']])
    const auth = { resolveTxt: vi.fn(async () => []), resolveCname: vi.fn(async () => []) }

    // Without a delegation the answer of the domain's own server is final.
    await expect(resolveTxtRecords('_dmarc.example.com', auth)).resolves.toEqual([])

    vi.mocked(resolveNsReliable).mockResolvedValueOnce(['ns1.dmarc-service.example'])
    await expect(resolveTxtRecords('_dmarc.example.com', auth)).resolves.toEqual([
      ['v=DMARC1; p=reject']
    ])
    txtByHost.clear()
  })
})

describe('ancestorZones', () => {
  it('lists the domain then parents, stopping before the TLD', () => {
    expect(ancestorZones('auto-ahlhelm.de')).toEqual(['auto-ahlhelm.de'])
    expect(ancestorZones('mail.foo.example.com')).toEqual([
      'mail.foo.example.com',
      'foo.example.com',
      'example.com'
    ])
    expect(ancestorZones('EXAMPLE.COM.')).toEqual(['example.com'])
  })
})

describe('parseDmarcPolicy', () => {
  it('extracts the legacy p/rua/ruf tags', () => {
    const parsed = parseDmarcPolicy(['v=DMARC1; p=reject; rua=mailto:a@example.com'])
    expect(parsed).toMatchObject({ policy: 'reject', rua: 'mailto:a@example.com', testing: false })
  })

  it('extracts t=, np= and psd= (RFC 9989)', () => {
    const parsed = parseDmarcPolicy(['v=DMARC1; p=quarantine; np=reject; t=y; psd=y'])
    expect(parsed).toMatchObject({ policy: 'quarantine', np: 'reject', testing: true, psd: true })
  })

  it('defaults testing/psd to false and np to null when absent', () => {
    const parsed = parseDmarcPolicy(['v=DMARC1; p=none'])
    expect(parsed).toMatchObject({ testing: false, np: null, psd: false })
  })

  it('reads the policy in lower case, along with sp=', () => {
    const parsed = parseDmarcPolicy(['v=DMARC1; p=Reject; sp=NONE'])
    expect(parsed).toMatchObject({ policy: 'reject', subdomainPolicy: 'none' })
    expect(parseDmarcPolicy(['v=DMARC1; p=none']).subdomainPolicy).toBeNull()
  })

  it('reads nothing from a TXT value that is no DMARC record', () => {
    // The tag appears somewhere in the text; a receiver discards the record all the same.
    const parsed = parseDmarcPolicy(['note: p=reject once v=DMARC1 is set up'])
    expect(parsed).toMatchObject({ policy: null, rua: null })
  })
})

describe('parseDnssecResponse', () => {
  it('reports a DNSSEC-validated answer from the AD bit', () => {
    expect(parseDnssecResponse({ Status: 0, AD: true }, 'dns.quad9.net')).toEqual({
      status: 'validated',
      resolver: 'dns.quad9.net'
    })
  })

  it('reports successful but unsigned answers', () => {
    expect(parseDnssecResponse({ Status: 0, AD: false }, 'dns.quad9.net')).toEqual({
      status: 'unsigned',
      resolver: 'dns.quad9.net'
    })
  })

  it('keeps resolver errors distinguishable from unsigned domains', () => {
    expect(parseDnssecResponse({ Status: 2, Comment: 'Failure' }, 'dns.quad9.net')).toEqual({
      status: 'error',
      resolver: 'dns.quad9.net',
      error: 'Failure'
    })
  })
})

describe('parseDnssecWireResponse', () => {
  it('reads the AD bit from an RFC-DoH DNS response', () => {
    const response = Buffer.alloc(12)
    response.writeUInt16BE(0x8020, 2)
    expect(parseDnssecWireResponse(response, 'dns.quad9.net')).toEqual({
      status: 'validated',
      resolver: 'dns.quad9.net'
    })
  })

  it('keeps DNS errors distinct from unsigned zones', () => {
    const response = Buffer.alloc(12)
    response.writeUInt16BE(0x8002, 2)
    expect(parseDnssecWireResponse(response, 'dns.quad9.net')).toEqual({
      status: 'error',
      resolver: 'dns.quad9.net',
      error: t('dns.dnssecStatus', { status: '2' })
    })
  })
})

describe('discoverDmarcRecords', () => {
  it('uses the exact domain record when present', async () => {
    txtByZone = new Map([['mail.example.com', 'v=DMARC1; p=reject']])
    const result = await discoverDmarcRecords('mail.example.com', null)
    expect(result).toMatchObject({ zone: 'mail.example.com', treeWalked: false })
    expect(result.records).toEqual(['v=DMARC1; p=reject'])
  })

  it('walks up to the organizational domain when the subdomain has no record', async () => {
    txtByZone = new Map([['example.com', 'v=DMARC1; p=quarantine']])
    const result = await discoverDmarcRecords('mail.example.com', null)
    expect(result).toMatchObject({ zone: 'example.com', treeWalked: true })
    expect(result.records).toEqual(['v=DMARC1; p=quarantine'])
  })

  it('reports no record found after walking the whole chain', async () => {
    txtByZone = new Map()
    const result = await discoverDmarcRecords('mail.foo.example.com', null)
    expect(result.records).toEqual([])
    expect(result.zone).toBe('mail.foo.example.com')
    expect(result.error).toBeUndefined()
  })

  it('keeps only the DMARC records of the name', async () => {
    vi.mocked(resolveTxtReliable).mockResolvedValueOnce([
      ['v=spf1 include:_spf.example.net -all'],
      ['google-site-verification=abc'],
      ['v=DMARC1; ', 'p=reject']
    ])
    const result = await discoverDmarcRecords('example.com', null)
    expect(result.records).toEqual(['v=DMARC1; p=reject'])
  })

  it('walks on when the name holds TXT values but no DMARC record', async () => {
    txtByZone = new Map([
      ['mail.example.com', 'v=spf1 -all'],
      ['example.com', 'v=DMARC1; p=quarantine']
    ])
    const result = await discoverDmarcRecords('mail.example.com', null)
    expect(result).toMatchObject({ zone: 'example.com', treeWalked: true })
  })

  it('does not take the record of a parent when the name itself could not be read', async () => {
    txtByZone = new Map([['example.com', 'v=DMARC1; p=none']])
    vi.mocked(resolveTxtReliable).mockRejectedValueOnce(
      Object.assign(new Error('queryTxt ETIMEOUT _dmarc.mail.example.com'), { code: 'ETIMEOUT' })
    )
    const result = await discoverDmarcRecords('mail.example.com', null)
    // The subdomain may publish p=reject of its own; the parent's p=none proves nothing.
    expect(result.records).toEqual([])
    expect(result.treeWalked).toBe(false)
    expect(result.error).toContain('ETIMEOUT')
  })
})

describe('checkReportAuthorization', () => {
  it('checks only destinations outside the organizational domain', async () => {
    txtByZone = new Map()
    txtByHost = new Map([['example.com._report._dmarc.vendor.net', 'v=DMARC1']])
    const checks = await checkReportAuthorization(
      'example.com',
      'mailto:a@example.com,mailto:b@vendor.net',
      'mailto:c@missing.org'
    )
    expect(checks).toEqual([
      {
        host: 'vendor.net',
        tags: ['rua'],
        queryName: 'example.com._report._dmarc.vendor.net',
        authorized: true,
        record: 'v=DMARC1'
      },
      {
        host: 'missing.org',
        tags: ['ruf'],
        queryName: 'example.com._report._dmarc.missing.org',
        authorized: false
      }
    ])
  })

  it('does not accept an unrelated TXT record as authorization', async () => {
    txtByHost = new Map([['example.com._report._dmarc.vendor.net', 'v=spf1 -all']])
    const [check] = await checkReportAuthorization('example.com', 'mailto:b@vendor.net', null)
    expect(check.authorized).toBe(false)
  })

  it('leaves the result open when the lookup itself fails', async () => {
    txtByHost = new Map()
    vi.mocked(resolveTxtReliable).mockRejectedValueOnce(
      Object.assign(new Error('queryTxt ESERVFAIL'), { code: 'ESERVFAIL' })
    )
    const [check] = await checkReportAuthorization('example.com', 'mailto:b@vendor.net', null)
    expect(check.authorized).toBeNull()
    expect(check.error).toContain('ESERVFAIL')
  })
})

describe('inspectDkimRecord', () => {
  it('treats an empty p= tag as a revoked key (found: false, revoked: true)', () => {
    const info = inspectDkimRecord('v=DKIM1; k=rsa; p=')
    expect(info).toMatchObject({
      found: false,
      revoked: true,
      keyType: 'rsa',
      keyBits: null,
      weakKey: false,
      testing: false
    })
  })

  it('extracts RSA modulus bit length, weak-key flag and t=y testing mode', () => {
    const { publicKey: pub1024 } = generateKeyPairSync('rsa', { modulusLength: 1024 })
    const b64_1024 = (pub1024.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64')
    expect(inspectDkimRecord(`v=DKIM1; k=rsa; t=y:s; p=${b64_1024}`)).toEqual({
      found: true,
      revoked: false,
      keyType: 'rsa',
      keyBits: 1024,
      weakKey: true,
      testing: true
    })

    const { publicKey: pub2048 } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const b64_2048 = (pub2048.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64')
    expect(inspectDkimRecord(`v=DKIM1; p=${b64_2048}`)).toEqual({
      found: true,
      revoked: false,
      keyType: 'rsa',
      keyBits: 2048,
      weakKey: false,
      testing: false
    })
  })

  it('does not count a cut-off or unreadable key as found', () => {
    const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const full = (publicKey.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64')
    for (const p of [full.slice(0, 236), 'abc', Buffer.alloc(31, 7).toString('base64')]) {
      expect(inspectDkimRecord(`v=DKIM1; p=${p}`)).toMatchObject({
        found: false,
        revoked: false,
        invalidKey: true
      })
    }
    expect(
      inspectDkimRecord(`v=DKIM1; k=ed25519; p=${Buffer.alloc(31, 7).toString('base64')}`)
    ).toMatchObject({ found: false, invalidKey: true })
  })

  it('reads an RSA key published in the PKCS#1 form', () => {
    const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const p = (publicKey.export({ type: 'pkcs1', format: 'der' }) as Buffer).toString('base64')
    expect(inspectDkimRecord(`v=DKIM1; p=${p}`)).toMatchObject({ found: true, keyBits: 2048 })
  })

  it('recognizes ed25519 256-bit keys', () => {
    const raw32 = Buffer.alloc(32, 7).toString('base64')
    expect(inspectDkimRecord(`v=DKIM1; k=ed25519; p=${raw32}`)).toEqual({
      found: true,
      revoked: false,
      keyType: 'ed25519',
      keyBits: 256,
      weakKey: false,
      testing: false
    })
  })
})
