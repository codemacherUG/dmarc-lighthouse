import { describe, expect, it } from 'vitest'
import { expandSpf, parseSpfTerms, spfIpMechanismToCidr } from '../src/main/spf-expand'
import { isCidrSubnetOf } from '../src/shared/ipcidr'

describe('spf-expand helpers', () => {
  it('parses SPF terms', () => {
    expect(parseSpfTerms('v=spf1 ip4:203.0.113.0/24 include:_spf.example.com -all')).toEqual([
      'ip4:203.0.113.0/24',
      'include:_spf.example.com',
      '-all'
    ])
  })

  it('normalizes ip4/ip6 mechanisms to CIDRs', () => {
    expect(spfIpMechanismToCidr('ip4', '203.0.113.5')).toBe('203.0.113.5/32')
    expect(spfIpMechanismToCidr('ip4', '203.0.113.0/24')).toBe('203.0.113.0/24')
    expect(spfIpMechanismToCidr('ip6', '2001:db8::1')).toBe('2001:db8::1/128')
    expect(spfIpMechanismToCidr('ip6', '2001:db8::/32')).toBe('2001:db8::/32')
    expect(spfIpMechanismToCidr('ip4', 'not-an-ip')).toBeNull()
  })

  it('checks whether one CIDR is a subnet of another', () => {
    expect(isCidrSubnetOf('203.0.113.5/32', '203.0.113.0/24')).toBe(true)
    expect(isCidrSubnetOf('203.0.113.0/24', '203.0.113.5/32')).toBe(false)
    expect(isCidrSubnetOf('2001:db8:0:1::1/128', '2001:db8::/32')).toBe(true)
    expect(isCidrSubnetOf('2001:db9::1/128', '2001:db8::/32')).toBe(false)
  })

  it('builds a lookup tree with RFC 7208 lookup counts and optimizer hints', async () => {
    const txtMap: Record<string, string[]> = {
      '_spf.provider.example': [
        'v=spf1 include:_netblocks.provider.example ip4:198.51.100.0/24 -all'
      ],
      '_netblocks.provider.example': ['v=spf1 ip4:203.0.113.0/24 -all']
    }

    const result = await expandSpf('example.com', {
      record:
        'v=spf1 include:_spf.provider.example include:_netblocks.provider.example ip4:198.51.100.10 ip4:192.0.2.0/24 ip4:192.0.2.5 a mx ~all',
      resolvers: {
        resolveTxt: async (host) => (txtMap[host] ? txtMap[host].map((r) => [r]) : []),
        resolve4: async () => [],
        resolve6: async () => [],
        resolveMx: async () => [{ exchange: 'mx1.example.com', priority: 10 }]
      }
    })

    // Root evaluation = 0 lookups;
    // include:_spf.provider.example = 1 + nested include:_netblocks.provider.example = 1 (total 2);
    // second include:_netblocks.provider.example = 1 (duplicate);
    // a = 1; mx = 1 => total 5 DNS lookups
    expect(result.lookups).toBe(5)
    expect(result.tree?.ownLookups).toBe(0)
    expect(result.tree?.totalLookups).toBe(5)

    const firstInclude = result.tree?.children.find(
      (c) => c.term === 'include:_spf.provider.example'
    )
    expect(firstInclude?.ownLookups).toBe(1)
    expect(firstInclude?.totalLookups).toBe(2)

    const duplicateInclude = result.tree?.children.find(
      (c) => c.term === 'include:_netblocks.provider.example'
    )
    expect(duplicateInclude?.duplicate).toBe(true)
    expect(duplicateInclude?.ownLookups).toBe(1)

    const hintCodes = (result.hints ?? []).map((h) => h.code)
    expect(hintCodes).toContain('duplicate-include')
    expect(hintCodes).toContain('redundant-cidr')
    expect(hintCodes).toContain('covered-by-include')
    expect(hintCodes).toContain('empty-mechanism')
    expect(hintCodes).toContain('all-softfail')
  })

  /** Resolver over fixed data; unknown names answer like a name without records. */
  function fakeDns(
    txt: Record<string, string[]>,
    a: Record<string, string[]> = {},
    mx: Record<string, string[]> = {}
  ): NonNullable<Parameters<typeof expandSpf>[1]>['resolvers'] {
    return {
      resolveTxt: async (host) => (txt[host] ?? []).map((r) => [r]),
      resolve4: async (host) => a[host] ?? [],
      resolve6: async () => [],
      resolveMx: async (host) => (mx[host] ?? []).map((exchange) => ({ exchange, priority: 10 }))
    }
  }

  it('does not count reading the record of the domain itself', async () => {
    const result = await expandSpf('example.com', {
      resolvers: fakeDns({
        'example.com': ['v=spf1 include:_spf.example.net -all'],
        '_spf.example.net': ['v=spf1 ip4:203.0.113.0/24 -all']
      })
    })
    expect(result.lookups).toBe(1)
    expect(result.tree?.ownLookups).toBe(0)
    expect(result.cidrs).toEqual(['203.0.113.0/24'])
  })

  it('shows by how much a record is over the limit and stops resolving there', async () => {
    const txt: Record<string, string[]> = {}
    const includes: string[] = []
    for (let i = 1; i <= 13; i++) {
      txt[`s${i}.example.net`] = [`v=spf1 ip4:198.51.100.${i} -all`]
      includes.push(`include:s${i}.example.net`)
    }
    const result = await expandSpf('example.com', {
      record: `v=spf1 ${includes.join(' ')} -all`,
      resolvers: fakeDns(txt)
    })
    expect(result.lookups).toBe(13)
    expect(result.hints).toContainEqual(
      expect.objectContaining({ code: 'lookup-limit-exceeded', severity: 'error', lookups: 13 })
    )
    // A receiver gives up at the eleventh lookup: what comes after authorises nobody.
    expect(result.cidrs).toHaveLength(10)
    expect(result.cidrs).not.toContain('198.51.100.11/32')
    expect(result.errors.filter((e) => e.includes('lookup limit'))).toHaveLength(1)
  })

  it('leaves out what a record names in order to refuse it', async () => {
    const result = await expandSpf('example.com', {
      record:
        'v=spf1 -ip4:203.0.113.7 ip4:198.51.100.0/24 ~include:soft.example.net -a:old.example.com include:ok.example.net -all',
      resolvers: fakeDns(
        {
          'soft.example.net': ['v=spf1 ip4:192.0.2.0/24 -all'],
          'ok.example.net': ['v=spf1 ip4:192.0.2.128/25 ?ip4:192.0.2.1 -all']
        },
        { 'old.example.com': ['203.0.113.99'] }
      )
    })
    expect(result.cidrs).toEqual(['192.0.2.128/25', '198.51.100.0/24'])
    // The lookups are spent whatever the qualifier.
    expect(result.lookups).toBe(3)
  })

  it('counts an include again but still takes its addresses when the first one refused them', async () => {
    const result = await expandSpf('example.com', {
      record: 'v=spf1 ?include:shared.example.net include:shared.example.net -all',
      resolvers: fakeDns({ 'shared.example.net': ['v=spf1 ip4:192.0.2.0/24 -all'] })
    })
    expect(result.lookups).toBe(2)
    expect(result.cidrs).toEqual(['192.0.2.0/24'])
  })

  it('counts everything below an include again each time it is named', async () => {
    const result = await expandSpf('example.com', {
      record: 'v=spf1 include:p.example.net include:p.example.net -all',
      resolvers: fakeDns({
        'p.example.net': ['v=spf1 include:a.example.net include:b.example.net -all'],
        'a.example.net': ['v=spf1 ip4:192.0.2.1 -all'],
        'b.example.net': ['v=spf1 ip4:192.0.2.2 -all']
      })
    })
    expect(result.lookups).toBe(6)
    expect(result.tree?.totalLookups).toBe(6)
    expect(result.hints).toContainEqual(
      expect.objectContaining({ code: 'duplicate-include', lookups: 3 })
    )
  })

  it('stops at the all term, as receivers do', async () => {
    const result = await expandSpf('example.com', {
      record: 'v=spf1 ip4:192.0.2.1 ~all include:esp.example.net',
      resolvers: fakeDns({ 'esp.example.net': ['v=spf1 ip4:203.0.113.0/24 -all'] })
    })
    expect(result.cidrs).toEqual(['192.0.2.1/32'])
    expect(result.lookups).toBe(0)
    expect(result.errors.join()).toContain('include:esp.example.net is ignored')
  })

  it('does not call an address covered by an include that lets nobody pass', async () => {
    const result = await expandSpf('example.com', {
      record: 'v=spf1 ip4:203.0.113.5 ?include:esp.example.net -all',
      resolvers: fakeDns({ 'esp.example.net': ['v=spf1 ip4:203.0.113.0/24 -all'] })
    })
    expect((result.hints ?? []).map((h) => h.code)).not.toContain('covered-by-include')
  })

  it('widens a and mx to the prefix length they carry', async () => {
    const result = await expandSpf('example.com', {
      record: 'v=spf1 a/24 mx:mail.example.net/28 a:single.example.net -all',
      resolvers: fakeDns(
        {},
        {
          'example.com': ['203.0.113.10'],
          'mx1.example.net': ['198.51.100.20'],
          'single.example.net': ['192.0.2.5']
        },
        { 'mail.example.net': ['mx1.example.net'] }
      )
    })
    expect(result.cidrs).toEqual(['192.0.2.5/32', '198.51.100.20/28', '203.0.113.10/24'])
    expect(result.lookups).toBe(3)
  })

  it('counts terms with a macro without trying to resolve them', async () => {
    const asked: string[] = []
    const resolvers = fakeDns({})!
    const result = await expandSpf('example.com', {
      record:
        'v=spf1 include:%{d}._spf.example.net a:%{l}.example.net exists:%{i}.bl.example.net -all',
      resolvers: {
        ...resolvers,
        resolveTxt: async (host) => {
          asked.push(host)
          return []
        },
        resolve4: async (host) => {
          asked.push(host)
          return []
        }
      }
    })
    expect(result.lookups).toBe(3)
    expect(asked).toEqual([])
    expect(result.errors).toEqual([])
    expect((result.hints ?? []).map((h) => h.code)).not.toContain('empty-mechanism')
  })

  it('does not follow a redirect next to an all term', async () => {
    const dns = fakeDns({
      'with-all.example.net': ['v=spf1 ip4:192.0.2.1 -all redirect=other.example.net'],
      'other.example.net': ['v=spf1 ip4:203.0.113.1 -all']
    })
    const ignored = await expandSpf('example.com', {
      record: 'v=spf1 include:with-all.example.net -all',
      resolvers: dns
    })
    expect(ignored.lookups).toBe(1)
    expect(ignored.cidrs).toEqual(['192.0.2.1/32'])
    expect(ignored.errors.some((e) => e.includes('redirect=other.example.net'))).toBe(true)

    const followed = await expandSpf('example.com', {
      record: 'v=spf1 ip4:198.51.100.1 redirect=other.example.net',
      resolvers: dns
    })
    expect(followed.lookups).toBe(1)
    expect(followed.cidrs).toEqual(['198.51.100.1/32', '203.0.113.1/32'])
  })

  it('takes only a real SPF record and refuses a name that has two', async () => {
    const result = await expandSpf('example.com', {
      record: 'v=spf1 include:noise.example.net include:twice.example.net -all',
      resolvers: fakeDns({
        'noise.example.net': [
          'migration note: v=spf1 moved to the new provider',
          'v=spf10 ip4:203.0.113.1 -all',
          'V=SPF1 ip4:192.0.2.1 -all'
        ],
        'twice.example.net': ['v=spf1 ip4:198.51.100.1 -all', 'v=spf1 ip4:198.51.100.2 -all']
      })
    })
    expect(result.cidrs).toEqual(['192.0.2.1/32'])
    expect(result.errors.some((e) => e.includes('twice.example.net: 2 SPF records'))).toBe(true)
  })

  it('flags bare hostnames in SPF records as RFC 7208 syntax errors in the tree and optimizer', async () => {
    const result = await expandSpf('impetuum.de', {
      record: 'v=spf1 include:spf.protection.outlook.com a mx mail.xa0.serverdomain.org -all',
      resolvers: {
        resolveTxt: async () => [['v=spf1 ip4:52.100.0.0/15 -all']],
        resolve4: async () => ['89.107.184.138'],
        resolve6: async () => [],
        resolveMx: async () => [
          { exchange: 'impetuum-de.mail.protection.outlook.com', priority: 10 }
        ]
      }
    })

    const invalidNode = result.tree?.children.find((c) => c.kind === 'invalid')
    expect(invalidNode?.term).toBe('mail.xa0.serverdomain.org')
    expect(result.errors.some((e) => e.includes('mail.xa0.serverdomain.org'))).toBe(true)
    expect(result.hints).toContainEqual(
      expect.objectContaining({
        code: 'syntax-error',
        severity: 'error',
        subject: 'mail.xa0.serverdomain.org'
      })
    )
  })
})
