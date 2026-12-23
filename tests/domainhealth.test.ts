import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { DnsCheckResult, DomainDkimSelector, DomainStats } from '../src/shared/types'

const cache = vi.hoisted(() => ({
  addDiscoveredDomainDkimSelectors: vi.fn(),
  getDnsHealthCache: vi.fn(),
  getDomainDkimSelectors: vi.fn(),
  recordDnsHistory: vi.fn(),
  setVerifiedDomainDkimSelectors: vi.fn(),
  upsertDnsHealthCache: vi.fn()
}))
const checkDomainDns = vi.hoisted(() => vi.fn())

vi.mock('../src/main/cache', () => cache)
vi.mock('../src/main/dnscheck', async () => {
  const { normalizeDkimSelector } = await import('../src/shared/dkim-selector')
  return { checkDomainDns, normalizeDkimSelector }
})

import { buildDomainHealth } from '../src/main/domainhealth'

function stats(domain: string, overrides: Partial<DomainStats> = {}): DomainStats {
  return {
    domain,
    total: 100,
    passing: 100,
    failing: 0,
    passRate: 100,
    dkimSelectors: [],
    dkimVerifiedSelectors: [],
    ...overrides
  }
}

function dns(domain: string, overrides: Partial<DnsCheckResult> = {}): DnsCheckResult {
  return {
    domain,
    dmarc: {
      found: true,
      records: ['v=DMARC1; p=reject'],
      policy: 'reject',
      rua: null,
      ruf: null
    },
    spf: { found: true, records: ['v=spf1 -all'] },
    dkim: { selectors: [] },
    checkedAt: new Date().toISOString(),
    ...overrides
  }
}

function selector(name: string, overrides: Partial<DomainDkimSelector> = {}): DomainDkimSelector {
  return { selector: name, enabled: true, verified: true, ...overrides }
}

describe('buildDomainHealth', () => {
  beforeEach(() => {
    for (const mock of Object.values(cache)) mock.mockReset()
    checkDomainDns.mockReset()
    cache.getDnsHealthCache.mockReturnValue(null)
    cache.getDomainDkimSelectors.mockReturnValue([])
    checkDomainDns.mockImplementation(async (domain: string, selectors: string[]) =>
      dns(domain, {
        dkim: { selectors: selectors.map((s) => ({ selector: s, found: true, record: 'v=DKIM1' })) }
      })
    )
  })

  it('returns an empty list for no input', async () => {
    expect(await buildDomainHealth([])).toEqual([])
    expect(checkDomainDns).not.toHaveBeenCalled()
  })

  it('checks DNS on a cache miss and stores the result', async () => {
    const [health] = await buildDomainHealth([stats('example.com')])

    expect(health?.status).toBe('ok')
    expect(health?.dmarcPolicy).toBe('reject')
    expect(checkDomainDns).toHaveBeenCalledWith('example.com', [])
    expect(cache.recordDnsHistory).toHaveBeenCalledTimes(1)
    expect(cache.upsertDnsHealthCache).toHaveBeenCalledWith(
      'example.com',
      expect.objectContaining({ domain: 'example.com' }),
      undefined,
      { replaceDkim: true }
    )
  })

  it('reuses a cached result when the checked selectors are unchanged', async () => {
    cache.getDomainDkimSelectors.mockReturnValue([selector('s1')])
    cache.getDnsHealthCache.mockReturnValue(
      dns('example.com', {
        dkim: { selectors: [{ selector: 's1', found: true, record: 'v=DKIM1' }] }
      })
    )

    const [health] = await buildDomainHealth([stats('example.com')])

    expect(health?.status).toBe('ok')
    expect(checkDomainDns).not.toHaveBeenCalled()
    expect(cache.recordDnsHistory).not.toHaveBeenCalled()
    expect(cache.upsertDnsHealthCache).not.toHaveBeenCalled()
  })

  it('checks again when the cached selectors differ from the active ones', async () => {
    cache.getDomainDkimSelectors.mockReturnValue([selector('s1'), selector('s2')])
    cache.getDnsHealthCache.mockReturnValue(
      dns('example.com', {
        dkim: { selectors: [{ selector: 's1', found: true, record: 'v=DKIM1' }] }
      })
    )

    await buildDomainHealth([stats('example.com')])

    expect(checkDomainDns).toHaveBeenCalledWith('example.com', ['s1', 's2'])
  })

  it('checks again when the cached result had a missing DKIM record', async () => {
    cache.getDomainDkimSelectors.mockReturnValue([selector('s1')])
    cache.getDnsHealthCache.mockReturnValue(
      dns('example.com', { dkim: { selectors: [{ selector: 's1', found: false }] } })
    )

    await buildDomainHealth([stats('example.com')])

    expect(checkDomainDns).toHaveBeenCalledWith('example.com', ['s1'])
  })

  it('only sends enabled manual or verified selectors to the DNS check', async () => {
    cache.getDomainDkimSelectors.mockReturnValue([
      selector('verified'),
      selector('manual', { verified: false, manual: true }),
      selector('disabled', { enabled: false }),
      selector('unproven', { verified: false })
    ])

    await buildDomainHealth([stats('example.com')])

    expect(checkDomainDns).toHaveBeenCalledWith('example.com', ['verified', 'manual'])
  })

  it('stores normalized discovered and verified selectors and drops invalid ones', async () => {
    await buildDomainHealth([
      stats('example.com', {
        dkimSelectors: ['S1._domainkey.example.com', ' forged ', '!!'],
        dkimVerifiedSelectors: ['S1', '']
      })
    ])

    expect(cache.addDiscoveredDomainDkimSelectors).toHaveBeenCalledWith('example.com', [
      's1',
      'forged'
    ])
    expect(cache.setVerifiedDomainDkimSelectors).toHaveBeenCalledWith('example.com', ['s1'])
  })

  it('reports an unknown status when the DNS check fails', async () => {
    checkDomainDns.mockRejectedValue(new Error('SERVFAIL'))

    const [health] = await buildDomainHealth([stats('example.com')])

    expect(health?.status).toBe('unknown')
    expect(health?.reasons).toEqual(['health.reason.dnsPending'])
    expect(cache.upsertDnsHealthCache).not.toHaveBeenCalled()
  })

  it('rates a check without resolver answers as unknown and stores nothing', async () => {
    // Offline: every record looks missing, which is no finding about the domain.
    checkDomainDns.mockResolvedValue(
      dns('example.com', {
        dmarc: { found: false, records: [], policy: null, rua: null, ruf: null },
        spf: { found: false, records: [] },
        lookupFailed: true
      })
    )

    const [health] = await buildDomainHealth([stats('example.com')])

    expect(health?.status).toBe('unknown')
    expect(health?.reasons).toEqual(['health.reason.dnsFailed'])
    expect(cache.recordDnsHistory).not.toHaveBeenCalled()
    expect(cache.upsertDnsHealthCache).not.toHaveBeenCalled()
  })

  it('does not call a selector missing when its lookup failed', async () => {
    cache.getDomainDkimSelectors.mockReturnValue([selector('s1'), selector('s2')])
    checkDomainDns.mockResolvedValue(
      dns('example.com', {
        dkim: {
          selectors: [
            { selector: 's1', found: true, record: 'v=DKIM1' },
            { selector: 's2', found: false, record: null, error: 'queryTxt ETIMEOUT' }
          ]
        }
      })
    )

    const [health] = await buildDomainHealth([stats('example.com')])

    // Not missing, but not confirmed either.
    expect(health).toMatchObject({
      status: 'warn',
      dkimOk: null,
      dkimMissingSelectors: [],
      reasons: ['health.reason.dkimLookupFailed']
    })
  })

  it('is critical when several DMARC records are published', async () => {
    checkDomainDns.mockResolvedValue(
      dns('example.com', {
        dmarc: {
          found: true,
          records: ['v=DMARC1; p=reject', 'v=DMARC1; p=none'],
          policy: 'reject',
          rua: null,
          ruf: null,
          multipleRecords: true
        }
      })
    )

    const [health] = await buildDomainHealth([stats('example.com')])

    expect(health?.status).toBe('bad')
    expect(health?.reasons).toContain('health.reason.dmarcMultiple')
  })

  it('keeps the other domains when one of them fails', async () => {
    checkDomainDns.mockImplementation(async (domain: string) => {
      if (domain === 'broken.example') throw new Error('timeout')
      return dns(domain)
    })

    const health = await buildDomainHealth([stats('broken.example'), stats('fine.example')])

    expect(health.map((h) => [h.domain, h.status])).toEqual([
      ['broken.example', 'unknown'],
      ['fine.example', 'ok']
    ])
  })

  it('sorts by severity first and by volume within the same status', async () => {
    checkDomainDns.mockImplementation(async (domain: string) => {
      if (domain === 'unknown.example') throw new Error('timeout')
      if (domain === 'bad.example') {
        return dns(domain, {
          dmarc: { found: false, records: [], policy: null, rua: null, ruf: null }
        })
      }
      if (domain === 'warn.example') {
        return dns(domain, {
          dmarc: {
            found: true,
            records: ['v=DMARC1; p=none'],
            policy: 'none',
            rua: null,
            ruf: null
          }
        })
      }
      return dns(domain)
    })

    const health = await buildDomainHealth([
      stats('ok-small.example', { total: 10, passing: 10 }),
      stats('unknown.example'),
      stats('ok-big.example', { total: 500, passing: 500 }),
      stats('warn.example'),
      stats('bad.example')
    ])

    expect(health.map((h) => h.domain)).toEqual([
      'bad.example',
      'warn.example',
      'unknown.example',
      'ok-big.example',
      'ok-small.example'
    ])
  })

  it('never runs more than four DNS checks at the same time', async () => {
    let running = 0
    let peak = 0
    checkDomainDns.mockImplementation(async (domain: string) => {
      running++
      peak = Math.max(peak, running)
      await new Promise((resolve) => setTimeout(resolve, 5))
      running--
      return dns(domain)
    })

    const health = await buildDomainHealth(
      Array.from({ length: 10 }, (_, i) => stats(`d${i}.example`))
    )

    expect(health).toHaveLength(10)
    expect(checkDomainDns).toHaveBeenCalledTimes(10)
    expect(peak).toBe(4)
  })
})
