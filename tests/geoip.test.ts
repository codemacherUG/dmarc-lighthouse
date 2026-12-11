import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync
} from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { c as tarCreate } from 'tar'

const state = vi.hoisted(() => ({ userData: '' }))
const appFetch = vi.hoisted(() => vi.fn())
/** Fake mmdb contents by file name: IP → record. */
const dbs = vi.hoisted(() => ({
  city: {} as Record<string, unknown>,
  asn: {} as Record<string, unknown>,
  openFails: false
}))

vi.mock('electron', () => ({ app: { getPath: () => state.userData } }))
vi.mock('../src/main/http', () => ({
  appFetch,
  formatNetworkError: (err: unknown) => (err instanceof Error ? err.message : String(err))
}))
vi.mock('maxmind', () => ({
  default: {
    open: vi.fn(async (path: string) => {
      if (dbs.openFails) throw new Error('corrupt database')
      const table = path.endsWith('GeoLite2-City.mmdb') ? dbs.city : dbs.asn
      return {
        get: (ip: string) => {
          if (ip === 'not-an-ip') throw new Error('invalid ip')
          return table[ip] ?? null
        }
      }
    })
  }
}))

type GeoIp = typeof import('../src/main/geoip')

let tempRoot: string
let previousTmp: string | undefined

async function load(): Promise<GeoIp> {
  vi.resetModules()
  return import('../src/main/geoip')
}

function enrichment(): string {
  return join(state.userData, 'enrichment')
}

function installDbs(which: Array<'city' | 'asn'>): void {
  mkdirSync(enrichment(), { recursive: true })
  if (which.includes('city')) writeFileSync(join(enrichment(), 'GeoLite2-City.mmdb'), 'city')
  if (which.includes('asn')) writeFileSync(join(enrichment(), 'GeoLite2-ASN.mmdb'), 'asn')
}

async function editionArchive(edition: string, files: Record<string, string>): Promise<Buffer> {
  const src = mkdtempSync(join(tempRoot, 'archive-src-'))
  const top = `${edition}_20261208`
  for (const [name, body] of Object.entries(files)) {
    mkdirSync(join(src, top), { recursive: true })
    writeFileSync(join(src, top, name), body)
  }
  const out = join(src, 'out.tar.gz')
  await tarCreate({ gzip: true, file: out, cwd: src }, [top])
  const buf = readFileSync(out)
  rmSync(src, { recursive: true, force: true })
  return buf
}

beforeEach(() => {
  tempRoot = mkdtempSync(join(tmpdir(), 'dmarc-geoip-test-'))
  state.userData = join(tempRoot, 'userData')
  mkdirSync(state.userData)
  // downloadGeoLite works in os.tmpdir(): point it at an empty folder we can inspect.
  previousTmp = process.env.TMPDIR
  process.env.TMPDIR = join(tempRoot, 'tmp')
  mkdirSync(process.env.TMPDIR)
  dbs.city = {}
  dbs.asn = {}
  dbs.openFails = false
  appFetch.mockReset()
})

afterEach(() => {
  if (previousTmp === undefined) delete process.env.TMPDIR
  else process.env.TMPDIR = previousTmp
  rmSync(tempRoot, { recursive: true, force: true })
})

describe('getGeoLiteStatus', () => {
  it('reports which databases are installed', async () => {
    const { getGeoLiteStatus } = await load()
    expect(getGeoLiteStatus()).toEqual({ cityDb: false, asnDb: false, dir: enrichment() })

    installDbs(['asn'])
    expect(getGeoLiteStatus()).toMatchObject({ cityDb: false, asnDb: true })
  })
})

describe('lookupGeo', () => {
  it('combines city and ASN data from the local databases', async () => {
    installDbs(['city', 'asn'])
    dbs.city['203.0.113.5'] = {
      country: { names: { en: 'Germany' }, iso_code: 'DE' },
      city: { names: { en: 'Berlin' } },
      location: { latitude: 52.52, longitude: 13.4 }
    }
    dbs.asn['203.0.113.5'] = {
      autonomous_system_number: 64500,
      autonomous_system_organization: 'Example AS'
    }
    const { lookupGeo } = await load()

    expect(await lookupGeo('203.0.113.5', { onlineFallback: true })).toEqual({
      country: 'Germany',
      countryCode: 'DE',
      city: 'Berlin',
      lat: 52.52,
      lon: 13.4,
      asn: 64500,
      asOrg: 'Example AS',
      geoSource: 'maxmind'
    })
    expect(appFetch).not.toHaveBeenCalled()
  })

  it('falls back to the registered country and drops non-finite coordinates', async () => {
    installDbs(['city'])
    dbs.city['198.51.100.1'] = {
      registered_country: { names: { en: 'Netherlands' }, iso_code: 'NL' },
      location: { latitude: Number.NaN, longitude: 4.9 }
    }
    const { lookupGeo } = await load()

    expect(await lookupGeo('198.51.100.1', { onlineFallback: false })).toMatchObject({
      country: 'Netherlands',
      countryCode: 'NL',
      lat: null,
      lon: 4.9,
      asn: null,
      geoSource: 'maxmind'
    })
  })

  it('uses the online service when the local databases know nothing', async () => {
    installDbs(['city', 'asn'])
    appFetch.mockResolvedValue(
      Response.json({
        success: true,
        country: 'France',
        country_code: 'FR',
        city: 'Paris',
        latitude: 48.85,
        longitude: 2.35,
        connection: { asn: 64501, org: 'Online AS' }
      })
    )
    const { lookupGeo } = await load()

    expect(await lookupGeo('192.0.2.7', { onlineFallback: true })).toEqual({
      country: 'France',
      countryCode: 'FR',
      city: 'Paris',
      lat: 48.85,
      lon: 2.35,
      asn: 64501,
      asOrg: 'Online AS',
      geoSource: 'online'
    })
    expect(String(appFetch.mock.calls[0]?.[0])).toBe('https://ipwho.is/192.0.2.7')
  })

  it('stays offline when the fallback is disabled', async () => {
    const { lookupGeo } = await load()

    expect(await lookupGeo('192.0.2.7', { onlineFallback: false })).toMatchObject({
      country: null,
      geoSource: 'none'
    })
    expect(appFetch).not.toHaveBeenCalled()
  })

  it.each([
    ['an HTTP error', () => Promise.resolve(new Response('busy', { status: 429 }))],
    ['success: false', () => Promise.resolve(Response.json({ success: false }))],
    ['a network error', () => Promise.reject(new Error('offline'))],
    ['invalid JSON', () => Promise.resolve(new Response('<html>'))],
    [
      'a body over 64 KB',
      () =>
        Promise.resolve(
          Response.json({ success: true, country: 'France', padding: 'x'.repeat(70 * 1024) })
        )
    ]
  ])('returns an empty result when the online service answers with %s', async (_, answer) => {
    appFetch.mockImplementation(answer)
    const { lookupGeo } = await load()

    expect(await lookupGeo('192.0.2.7', { onlineFallback: true })).toMatchObject({
      geoSource: 'none'
    })
  })

  it('ignores ASN values that are not numbers', async () => {
    appFetch.mockResolvedValue(Response.json({ country: 'X', connection: { asn: '64500' } }))
    const { lookupGeo } = await load()

    expect(await lookupGeo('192.0.2.7', { onlineFallback: true })).toMatchObject({
      country: 'X',
      asn: null
    })
  })

  it('treats a lookup error in the local database like an unknown address', async () => {
    installDbs(['city', 'asn'])
    const { lookupGeo } = await load()

    expect(await lookupGeo('not-an-ip', { onlineFallback: false })).toMatchObject({
      geoSource: 'none'
    })
  })

  it('treats unreadable databases as missing', async () => {
    installDbs(['city', 'asn'])
    dbs.openFails = true
    dbs.city['203.0.113.5'] = { country: { names: { en: 'Germany' } } }
    const { lookupGeo } = await load()

    expect(await lookupGeo('203.0.113.5', { onlineFallback: false })).toMatchObject({
      geoSource: 'none'
    })
  })
})

describe('downloadGeoLite', () => {
  it('refuses an empty license key without network access', async () => {
    const { downloadGeoLite } = await load()

    const result = await downloadGeoLite('   ')

    expect(result.ok).toBe(false)
    expect(appFetch).not.toHaveBeenCalled()
  })

  it('installs both databases, reloads them and leaves no temp files behind', async () => {
    const city = await editionArchive('GeoLite2-City', {
      'GeoLite2-City.mmdb': 'CITY-DB',
      'LICENSE.txt': 'license'
    })
    const asn = await editionArchive('GeoLite2-ASN', { 'GeoLite2-ASN.mmdb': 'ASN-DB' })
    appFetch.mockImplementation(
      async (url: string) => new Response(url.includes('edition_id=GeoLite2-City') ? city : asn)
    )
    dbs.city['203.0.113.5'] = { country: { names: { en: 'Germany' }, iso_code: 'DE' } }
    const { downloadGeoLite, getGeoLiteStatus, lookupGeo } = await load()

    const result = await downloadGeoLite(' secret key ')

    expect(result.ok).toBe(true)
    expect(String(appFetch.mock.calls[0]?.[0])).toContain('license_key=secret%20key')
    expect(readFileSync(join(enrichment(), 'GeoLite2-City.mmdb'), 'utf8')).toBe('CITY-DB')
    expect(readFileSync(join(enrichment(), 'GeoLite2-ASN.mmdb'), 'utf8')).toBe('ASN-DB')
    expect(getGeoLiteStatus()).toMatchObject({ cityDb: true, asnDb: true })
    expect(await lookupGeo('203.0.113.5', { onlineFallback: false })).toMatchObject({
      countryCode: 'DE'
    })
    expect(readdirSync(process.env.TMPDIR!)).toEqual([])
  })

  it('reports an HTTP error from MaxMind', async () => {
    appFetch.mockResolvedValue(new Response('invalid license key', { status: 401 }))
    const { downloadGeoLite } = await load()

    const result = await downloadGeoLite('wrong')

    expect(result).toEqual({
      ok: false,
      message: 'MaxMind download failed (401) for GeoLite2-City'
    })
  })

  it('fails cleanly when the archive contains no database', async () => {
    const empty = await editionArchive('GeoLite2-City', { 'README.txt': 'nothing here' })
    appFetch.mockImplementation(async () => new Response(empty))
    const { downloadGeoLite } = await load()

    const result = await downloadGeoLite('key')

    expect(result).toEqual({ ok: false, message: 'No .mmdb found in GeoLite2-City archive' })
    expect(existsSync(join(enrichment(), 'GeoLite2-City.mmdb'))).toBe(false)
    expect(readdirSync(process.env.TMPDIR!)).toEqual([])
  })
})
