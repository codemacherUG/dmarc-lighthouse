import { describe, expect, it, vi } from 'vitest'
import {
  appendScannerNoiseEntries,
  appendScannerNoiseEntry,
  DEFAULT_SCANNER_NOISE_HOSTS,
  collectScannerNoiseIps,
  hostHasDomainSuffix,
  hostMatchesScannerNoise,
  ipMatchesScannerNoise,
  matchesScannerNoise,
  parseScannerNoiseHosts,
  suggestScannerNoiseEntry
} from '../src/shared/scanner-noise'

describe('hostHasDomainSuffix', () => {
  it('matches the domain and its subdomains at label boundaries', () => {
    expect(hostHasDomainSuffix('cloud-sec-av.com', 'cloud-sec-av.com')).toBe(true)
    expect(hostHasDomainSuffix('mail.eu.cloud-sec-av.com', 'cloud-sec-av.com')).toBe(true)
    expect(hostHasDomainSuffix('CLOUD-SEC-AV.COM.', 'cloud-sec-av.com')).toBe(true)
  })

  it('does not match a shorter label inside a longer name', () => {
    expect(hostHasDomainSuffix('cloud-sec-av.com', 'av.com')).toBe(false)
    expect(hostHasDomainSuffix('notcloud-sec-av.com', 'cloud-sec-av.com')).toBe(false)
    expect(hostHasDomainSuffix('ec2.amazonaws.com', 'cloud-sec-av.com')).toBe(false)
  })
})

describe('parseScannerNoiseHosts', () => {
  it('parses the shipped default as a suffix', () => {
    expect(parseScannerNoiseHosts(DEFAULT_SCANNER_NOISE_HOSTS)).toEqual([
      { kind: 'suffix', value: 'cloud-sec-av.com' },
      { kind: 'suffix', value: 'inkyphishfence.com' },
      { kind: 'suffix', value: 'pphosted.com' },
      { kind: 'suffix', value: 'cloudflare-email.net' },
      { kind: 'suffix', value: 'perception-point.io' }
    ])
  })

  it('skips comments, blanks, single labels, and accepts comma-separated suffixes', () => {
    const matchers = parseScannerNoiseHosts(`
# Check Point Harmony
cloud-sec-av.com, avanan.com
com
*.example.net.
`)
    expect(matchers).toEqual([
      { kind: 'suffix', value: 'cloud-sec-av.com' },
      { kind: 'suffix', value: 'avanan.com' },
      { kind: 'suffix', value: 'example.net' }
    ])
  })

  it('accepts /regex/i and ignores invalid regex', () => {
    const matchers = parseScannerNoiseHosts(
      '/cloud-sec-av\\.com$/i\n/(unclosed\n/valid-host\\.example$/'
    )
    expect(matchers).toHaveLength(2)
    expect(matchers[0]?.kind).toBe('regex')
    expect(matchers[1]?.kind).toBe('regex')
  })

  it('parses IPv4 and IPv6 as ip matchers, not suffixes', () => {
    const matchers = parseScannerNoiseHosts('203.0.113.5\n2001:db8::1\ncloud-sec-av.com')
    expect(matchers).toEqual([
      { kind: 'ip', value: '203.0.113.5' },
      { kind: 'ip', value: '2001:db8::1' },
      { kind: 'suffix', value: 'cloud-sec-av.com' }
    ])
  })
})

describe('hostMatchesScannerNoise', () => {
  const defaults = parseScannerNoiseHosts(DEFAULT_SCANNER_NOISE_HOSTS)

  it('matches shipped recipient-security PTRs via their default suffixes', () => {
    expect(hostMatchesScannerNoise('mail-1.eu.cloud-sec-av.com', defaults)).toBe(true)
    expect(hostMatchesScannerNoise('ipw-outbound.inkyphishfence.com', defaults)).toBe(true)
    expect(hostMatchesScannerNoise('mx1.pphosted.com', defaults)).toBe(true)
    expect(hostMatchesScannerNoise('ba-cbj.cloudflare-email.net', defaults)).toBe(true)
    expect(hostMatchesScannerNoise('nat.perception-point.io', defaults)).toBe(true)
    expect(hostMatchesScannerNoise('ec2.amazonaws.com', defaults)).toBe(false)
    expect(hostMatchesScannerNoise(null, defaults)).toBe(false)
  })

  it('matches a custom regex from the list', () => {
    const matchers = parseScannerNoiseHosts('/pphosted\\.com$/')
    expect(hostMatchesScannerNoise('mx1.pphosted.com', matchers)).toBe(true)
    expect(hostMatchesScannerNoise('mail.example.com', matchers)).toBe(false)
  })
})

describe('ipMatchesScannerNoise', () => {
  it('matches a listed IP case-insensitively and ignores host suffixes', () => {
    const matchers = parseScannerNoiseHosts('203.0.113.5\n2001:DB8::1\ncloud-sec-av.com')
    expect(ipMatchesScannerNoise('203.0.113.5', matchers)).toBe(true)
    expect(ipMatchesScannerNoise('2001:db8::1', matchers)).toBe(true)
    expect(ipMatchesScannerNoise('198.51.100.9', matchers)).toBe(false)
    expect(matchesScannerNoise('198.51.100.9', 'mail.eu.cloud-sec-av.com', matchers)).toBe(true)
  })
})

describe('suggestScannerNoiseEntry', () => {
  it('uses the organizational domain for known gateways', () => {
    expect(suggestScannerNoiseEntry('mail-1.eu.cloud-sec-av.com', '203.0.113.5', 'gateway')).toBe(
      'cloud-sec-av.com'
    )
  })

  it('keeps the full PTR for non-gateway senders', () => {
    expect(
      suggestScannerNoiseEntry('ec2-3-5-140-1.compute-1.amazonaws.com', '3.5.140.1', 'infra')
    ).toBe('ec2-3-5-140-1.compute-1.amazonaws.com')
  })

  it('falls back to the IP when no PTR is available', () => {
    expect(suggestScannerNoiseEntry(null, '203.0.113.5')).toBe('203.0.113.5')
  })
})

describe('appendScannerNoiseEntry', () => {
  it('appends a new line and skips entries already covered by a suffix', () => {
    expect(appendScannerNoiseEntry('cloud-sec-av.com', 'pphosted.com')).toBe(
      'cloud-sec-av.com\npphosted.com'
    )
    expect(appendScannerNoiseEntry('cloud-sec-av.com', 'mail.eu.cloud-sec-av.com')).toBe(
      'cloud-sec-av.com'
    )
    expect(appendScannerNoiseEntry('203.0.113.5', '203.0.113.5')).toBe('203.0.113.5')
  })

  it('appends a group without duplicating entries covered by the same gateway suffix', () => {
    expect(
      appendScannerNoiseEntries('cloud-sec-av.com', [
        'mail.eu.cloud-sec-av.com',
        'ppe-hosted.com',
        'ppe-hosted.com',
        '203.0.113.5'
      ])
    ).toBe('cloud-sec-av.com\nppe-hosted.com\n203.0.113.5')
  })
})

describe('collectScannerNoiseIps', () => {
  const matchers = parseScannerNoiseHosts('cloud-sec-av.com\n203.0.113.5')
  const ptrs = new Map([
    ['198.51.100.1', 'mail.eu.cloud-sec-av.com'],
    ['198.51.100.2', 'ec2.amazonaws.com']
  ])

  it('collects IPs listed directly or by PTR suffix', () => {
    const noise = collectScannerNoiseIps(
      ['198.51.100.1', '198.51.100.2', '203.0.113.5', '192.0.2.9', ''],
      (ip) => ptrs.get(ip),
      matchers
    )
    expect([...noise].sort()).toEqual(['198.51.100.1', '203.0.113.5'])
  })

  it('evaluates each distinct IP once, however often records repeat it', () => {
    // Regression: the dashboard passes every record of every report on each render;
    // re-matching non-noise IPs per record froze the UI with long noise lists.
    const ptrOf = vi.fn((ip: string) => ptrs.get(ip))
    const ips = Array.from({ length: 5000 }, (_, i) => `198.51.100.${(i % 2) + 1}`)
    const noise = collectScannerNoiseIps(ips, ptrOf, matchers)
    expect([...noise]).toEqual(['198.51.100.1'])
    expect(ptrOf).toHaveBeenCalledTimes(2)
  })

  it('returns nothing without matchers', () => {
    expect(collectScannerNoiseIps(['198.51.100.1'], (ip) => ptrs.get(ip), []).size).toBe(0)
  })
})
