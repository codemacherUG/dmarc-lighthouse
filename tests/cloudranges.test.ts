import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { parseCidr } from '../src/shared/ipcidr'

const state = vi.hoisted(() => ({ userData: '' }))
const appFetch = vi.hoisted(() => vi.fn())

vi.mock('electron', () => ({ app: { getPath: () => state.userData } }))
vi.mock('../src/main/http', () => ({ appFetch }))

type CloudRanges = typeof import('../src/main/cloudranges')

const AWS_URL = 'https://ip-ranges.amazonaws.com/ip-ranges.json'
const GOOG_URL = 'https://www.gstatic.com/ipranges/goog.json'
const GCLOUD_URL = 'https://www.gstatic.com/ipranges/cloud.json'
const CF_V4_URL = 'https://www.cloudflare.com/ips-v4'
const CF_V6_URL = 'https://www.cloudflare.com/ips-v6'

function respond(body: unknown, status = 200): Response {
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  return new Response(text, { status })
}

/** Route appFetch by URL; unknown URLs answer 404. */
function serve(routes: Record<string, () => Response>): void {
  appFetch.mockImplementation(async (url: string | URL) => {
    const handler = routes[String(url)]
    return handler ? handler() : respond('not found', 404)
  })
}

const allProviders: Record<string, () => Response> = {
  [AWS_URL]: () =>
    respond({
      prefixes: [
        { ip_prefix: '3.5.140.0/22', service: 'AMAZON' },
        { ip_prefix: '54.240.0.0/18', service: 'SES' },
        { service: 'AMAZON' }
      ],
      ipv6_prefixes: [{ ipv6_prefix: '2600:1f00::/24', service: 'AMAZON' }]
    }),
  [GOOG_URL]: () =>
    respond({ prefixes: [{ ipv4Prefix: '8.8.8.0/24' }, { ipv6Prefix: '2001:4860::/32' }] }),
  [GCLOUD_URL]: () => respond({ prefixes: [{ ipv4Prefix: '34.64.0.0/10' }] }),
  [CF_V4_URL]: () => respond('173.245.48.0/20\r\n\n103.21.244.0/22\n'),
  [CF_V6_URL]: () => respond('2400:cb00::/32\n')
}

function storedPath(): string {
  return join(state.userData, 'enrichment', 'cloud-ranges.json')
}

function writeStored(updatedAt: string, cidr: string, provider: string): void {
  mkdirSync(join(state.userData, 'enrichment'), { recursive: true })
  writeFileSync(
    storedPath(),
    JSON.stringify({
      updatedAt,
      prefixes: [parseCidr(provider, cidr)]
    }),
    'utf8'
  )
}

async function load(): Promise<CloudRanges> {
  vi.resetModules()
  return import('../src/main/cloudranges')
}

describe('lookupCloudProvider', () => {
  beforeEach(() => {
    state.userData = mkdtempSync(join(tmpdir(), 'dmarc-cloudranges-'))
    appFetch.mockReset()
  })

  afterEach(() => {
    rmSync(state.userData, { recursive: true, force: true })
  })

  it('downloads all provider lists and matches IPv4 and IPv6 addresses', async () => {
    serve(allProviders)
    const { lookupCloudProvider } = await load()

    expect(await lookupCloudProvider('3.5.140.1')).toBe('Amazon AWS')
    expect(await lookupCloudProvider('54.240.1.1')).toBe('Amazon SES')
    expect(await lookupCloudProvider('2600:1f00::1')).toBe('Amazon AWS')
    expect(await lookupCloudProvider('8.8.8.8')).toBe('Google')
    expect(await lookupCloudProvider('34.64.0.1')).toBe('Google')
    expect(await lookupCloudProvider('2001:4860::8888')).toBe('Google')
    expect(await lookupCloudProvider('173.245.48.1')).toBe('Cloudflare')
    expect(await lookupCloudProvider('103.21.244.9')).toBe('Cloudflare')
    expect(await lookupCloudProvider('2400:cb00::1')).toBe('Cloudflare')
    expect(await lookupCloudProvider('192.0.2.1')).toBeNull()
  })

  it('fetches once and reuses the in-memory lists for later lookups', async () => {
    serve(allProviders)
    const { lookupCloudProvider } = await load()

    await lookupCloudProvider('8.8.8.8')
    const callsAfterFirst = appFetch.mock.calls.length
    await lookupCloudProvider('3.5.140.1')

    expect(callsAfterFirst).toBe(5)
    expect(appFetch.mock.calls.length).toBe(callsAfterFirst)
  })

  it('shares one download between concurrent lookups', async () => {
    serve(allProviders)
    const { lookupCloudProvider } = await load()

    const results = await Promise.all([
      lookupCloudProvider('8.8.8.8'),
      lookupCloudProvider('173.245.48.1')
    ])

    expect(results).toEqual(['Google', 'Cloudflare'])
    expect(appFetch.mock.calls.length).toBe(5)
  })

  it('persists the downloaded lists to the enrichment folder', async () => {
    serve(allProviders)
    const { lookupCloudProvider } = await load()
    await lookupCloudProvider('8.8.8.8')

    expect(existsSync(storedPath())).toBe(true)
    const stored = JSON.parse(readFileSync(storedPath(), 'utf8'))
    expect(Number.isNaN(Date.parse(stored.updatedAt))).toBe(false)
    expect(stored.prefixes.length).toBeGreaterThan(0)
  })

  it('uses a fresh stored file without touching the network', async () => {
    writeStored(new Date().toISOString(), '198.51.100.0/24', 'Stored')
    serve(allProviders)
    const { lookupCloudProvider } = await load()

    expect(await lookupCloudProvider('198.51.100.7')).toBe('Stored')
    expect(appFetch).not.toHaveBeenCalled()
  })

  it('refreshes a stored file older than one day', async () => {
    writeStored(new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString(), '198.51.100.0/24', 'Old')
    serve(allProviders)
    const { lookupCloudProvider } = await load()

    expect(await lookupCloudProvider('8.8.8.8')).toBe('Google')
    expect(await lookupCloudProvider('198.51.100.7')).toBeNull()
  })

  it('keeps the outdated stored lists when the refresh fails', async () => {
    writeStored(new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString(), '198.51.100.0/24', 'Old')
    appFetch.mockRejectedValue(new Error('offline'))
    const { lookupCloudProvider } = await load()

    expect(await lookupCloudProvider('198.51.100.7')).toBe('Old')
  })

  it('returns null when nothing is stored and every download fails', async () => {
    appFetch.mockRejectedValue(new Error('offline'))
    const { lookupCloudProvider } = await load()

    expect(await lookupCloudProvider('8.8.8.8')).toBeNull()
    expect(existsSync(storedPath())).toBe(false)
  })

  it('keeps the providers that answered when another one fails', async () => {
    serve({ [CF_V4_URL]: allProviders[CF_V4_URL] })
    const { lookupCloudProvider } = await load()

    expect(await lookupCloudProvider('173.245.48.1')).toBe('Cloudflare')
    expect(await lookupCloudProvider('8.8.8.8')).toBeNull()
  })

  it('skips a provider list that is larger than 32 MB', async () => {
    serve({
      ...allProviders,
      [AWS_URL]: () =>
        new Response('{}', { headers: { 'content-length': String(64 * 1024 * 1024) } })
    })
    const { lookupCloudProvider } = await load()

    expect(await lookupCloudProvider('3.5.140.1')).toBeNull()
    expect(await lookupCloudProvider('8.8.8.8')).toBe('Google')
  })

  it('ignores an unreadable stored file and downloads again', async () => {
    mkdirSync(join(state.userData, 'enrichment'), { recursive: true })
    writeFileSync(storedPath(), '{not json', 'utf8')
    serve(allProviders)
    const { lookupCloudProvider } = await load()

    expect(await lookupCloudProvider('8.8.8.8')).toBe('Google')
  })
})

describe('setCloudRangesForTests', () => {
  beforeEach(() => {
    state.userData = mkdtempSync(join(tmpdir(), 'dmarc-cloudranges-'))
    appFetch.mockReset()
  })

  afterEach(() => {
    rmSync(state.userData, { recursive: true, force: true })
  })

  it('seeds the lookup without network access', async () => {
    const { lookupCloudProvider, parseCidr, setCloudRangesForTests } = await load()
    const prefix = parseCidr('Seeded', '203.0.113.0/24')
    expect(prefix).not.toBeNull()
    setCloudRangesForTests(prefix ? [prefix] : [])

    expect(await lookupCloudProvider('203.0.113.200')).toBe('Seeded')
    expect(await lookupCloudProvider('203.0.114.1')).toBeNull()
    expect(appFetch).not.toHaveBeenCalled()
  })
})
