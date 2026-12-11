import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { checkDnssec } from '../src/main/dnscheck'
import type { GlobalSettings } from '../src/main/settings'

const cloudflare = { dnssecResolver: 'cloudflare' } as GlobalSettings
const custom = {
  dnssecResolver: 'custom',
  dnssecResolverUrl: 'https://resolver.example/dns-query'
} as GlobalSettings

function wireAnswer(flags: number): Response {
  const msg = Buffer.alloc(12)
  msg.writeUInt16BE(flags, 2)
  return new Response(msg)
}

describe('checkDnssec over DNS-over-HTTPS', () => {
  const fetchMock = vi.fn()
  beforeEach(() => {
    fetchMock.mockReset()
    vi.stubGlobal('fetch', fetchMock)
  })
  afterEach(() => vi.unstubAllGlobals())

  it('reads the AD flag from the Cloudflare JSON answer', async () => {
    fetchMock.mockResolvedValue(Response.json({ Status: 0, AD: true }))
    expect(await checkDnssec('example.com', cloudflare)).toEqual({
      status: 'validated',
      resolver: 'cloudflare-dns.com'
    })
    const url = new URL(String(fetchMock.mock.calls[0]?.[0]))
    expect(url.searchParams.get('name')).toBe('example.com')
  })

  it('reads the AD flag from a wire-format answer of a custom resolver', async () => {
    fetchMock.mockResolvedValue(wireAnswer(0x8020))
    expect(await checkDnssec('example.com', custom)).toEqual({
      status: 'validated',
      resolver: 'resolver.example'
    })
    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({ method: 'POST' })
  })

  it('rejects answers over 64 KB', async () => {
    fetchMock.mockResolvedValue(
      Response.json({ Status: 0, AD: true, Comment: 'x'.repeat(70 * 1024) })
    )
    expect(await checkDnssec('example.com', cloudflare)).toMatchObject({ status: 'error' })

    fetchMock.mockResolvedValue(new Response(Buffer.alloc(70 * 1024, 0x20)))
    expect(await checkDnssec('example.com', custom)).toMatchObject({ status: 'error' })
  })
})
