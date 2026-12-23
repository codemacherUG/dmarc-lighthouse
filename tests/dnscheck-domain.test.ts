import { beforeEach, describe, expect, it, vi } from 'vitest'

/** TXT answers of the fake resolver by name; a missing name answers "no such record". */
const txt = new Map<string, string[] | Error>()
/** Set to make every lookup fail the way it does without a network. */
const network = { down: false }

function dnsError(code: string, name: string): Error {
  return Object.assign(new Error(`queryTxt ${code} ${name}`), { code })
}

vi.mock('../src/main/dns-env', async () => {
  const actual = await vi.importActual<typeof import('../src/main/dns-env')>('../src/main/dns-env')
  const offline = (name: string): never => {
    throw dnsError('ECONNREFUSED', name)
  }
  return {
    ...actual,
    configureDnsEnvironment: vi.fn(),
    // No authoritative servers: every lookup goes through the recursive resolver below.
    resolveNsReliable: vi.fn(async (name: string) => {
      throw dnsError(network.down ? 'ECONNREFUSED' : 'ENOTFOUND', name)
    }),
    resolveTxtReliable: vi.fn(async (name: string) => {
      if (network.down) offline(name)
      const answer = txt.get(name)
      if (answer instanceof Error) throw answer
      if (!answer) throw dnsError('ENOTFOUND', name)
      return answer.map((value) => [value])
    }),
    resolveMxReliable: vi.fn(async (name: string) => {
      if (network.down) offline(name)
      return [{ exchange: 'mx.example.com', priority: 10 }]
    })
  }
})
vi.mock('../src/main/settings', () => ({
  loadSettings: () => ({ global: { dnssecEnabled: false, dnsblEnabled: false } })
}))

import { checkDomainDns } from '../src/main/dnscheck'

const DKIM = 'v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo='

describe('checkDomainDns', () => {
  beforeEach(() => {
    network.down = false
    txt.clear()
    txt.set('_dmarc.example.com', ['v=DMARC1; p=quarantine; sp=none; rua=mailto:d@example.com'])
    txt.set('example.com', ['v=spf1 -all', 'unrelated=1'])
    txt.set('s1._domainkey.example.com', [DKIM])
  })

  it('reads the records of a domain', async () => {
    const result = await checkDomainDns('example.com', ['s1', 'gone'])

    expect(result.dmarc).toMatchObject({ found: true, policy: 'quarantine', treeWalked: false })
    expect(result.dmarc.multipleRecords).toBeUndefined()
    expect(result.spf).toMatchObject({ found: true, records: ['v=spf1 -all'] })
    expect(result.dkim.selectors).toEqual([
      expect.objectContaining({ selector: 's1', found: true }),
      // No such name is an answer, not an error.
      { selector: 'gone', found: false, record: null }
    ])
    expect(result.lookupFailed).toBeUndefined()
  })

  it('flags a check that got no answers instead of reporting every record as missing', async () => {
    network.down = true

    const result = await checkDomainDns('example.com', ['s1'])

    expect(result.dmarc.found).toBe(false)
    expect(result.spf.found).toBe(false)
    expect(result.lookupFailed).toBe(true)
    expect(result.dmarc.error).toContain('ECONNREFUSED')
  })

  it('does not flag a domain that simply publishes nothing', async () => {
    txt.clear()

    const result = await checkDomainDns('example.com', ['s1'])

    expect(result.dmarc.found).toBe(false)
    expect(result.spf.found).toBe(false)
    expect(result.lookupFailed).toBeUndefined()
  })

  it('keeps one unreachable selector from spoiling the whole check', async () => {
    txt.set('s2._domainkey.example.com', dnsError('ESERVFAIL', 's2._domainkey.example.com'))

    const result = await checkDomainDns('example.com', ['s1', 's2'])

    expect(result.dkim.selectors[1]).toMatchObject({ selector: 's2', found: false })
    expect(result.dkim.selectors[1].error).toContain('ESERVFAIL')
    expect(result.lookupFailed).toBeUndefined()
  })

  it('reports several DMARC records and ignores other TXT values at the name', async () => {
    txt.set('_dmarc.example.com', [
      'v=spf1 include:_spf.example.net -all',
      'v=DMARC1; p=none',
      'v=DMARC1; p=reject'
    ])

    const result = await checkDomainDns('example.com')

    expect(result.dmarc.records).toEqual(['v=DMARC1; p=none', 'v=DMARC1; p=reject'])
    expect(result.dmarc.multipleRecords).toBe(true)
  })

  it('applies sp= of the parent record to a subdomain without a record of its own', async () => {
    const result = await checkDomainDns('news.example.com')

    expect(result.dmarc).toMatchObject({
      found: true,
      host: '_dmarc.example.com',
      treeWalked: true,
      policy: 'none'
    })
  })
})
