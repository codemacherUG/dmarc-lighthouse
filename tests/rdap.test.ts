import { beforeEach, describe, expect, it, vi } from 'vitest'

const appFetch = vi.hoisted(() => vi.fn())
vi.mock('../src/main/http', () => ({
  appFetch,
  formatNetworkError: (err: unknown) => (err instanceof Error ? err.message : String(err))
}))

import { setLocale } from '../src/shared/i18n'
import { lookupRdap } from '../src/main/rdap'

describe('lookupRdap', () => {
  beforeEach(() => {
    appFetch.mockReset()
    setLocale('en')
  })

  it('summarizes organization, country, network and abuse contact', async () => {
    appFetch.mockResolvedValue(
      Response.json({
        name: 'EXAMPLE-NET',
        country: 'DE',
        startAddress: '192.0.2.0',
        endAddress: '192.0.2.255',
        cidr0_cidrs: [{ v4prefix: '192.0.2.0', length: 24 }],
        entities: [
          {
            roles: ['abuse'],
            vcardArray: ['vcard', [['email', {}, 'text', 'abuse@example.net']]]
          },
          {
            roles: ['registrant'],
            vcardArray: ['vcard', [['fn', {}, 'text', 'Example Networks GmbH']]]
          }
        ]
      })
    )

    const info = await lookupRdap('192.0.2.7')

    expect(String(appFetch.mock.calls[0]?.[0])).toBe('https://rdap.org/ip/192.0.2.7')
    expect(info).toMatchObject({ ip: '192.0.2.7', country: 'DE', abuseEmail: 'abuse@example.net' })
    expect(info.error).toBeUndefined()
  })

  it('refuses an oversized answer without reading it', async () => {
    appFetch.mockResolvedValue(
      new Response('{}', { headers: { 'content-length': String(50 * 1024 * 1024) } })
    )

    expect(await lookupRdap('192.0.2.7')).toMatchObject({
      org: null,
      error: 'RDAP answer too large.'
    })
  })

  it('reports HTTP errors and invalid addresses without throwing', async () => {
    appFetch.mockResolvedValue(new Response('busy', { status: 429 }))
    expect((await lookupRdap('192.0.2.7')).error).toContain('429')

    expect((await lookupRdap('not-an-ip')).error).toBeTruthy()
    expect(appFetch).toHaveBeenCalledTimes(1)
  })
})
