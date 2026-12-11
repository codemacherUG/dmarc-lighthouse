import { beforeEach, describe, expect, it, vi } from 'vitest'

const appFetch = vi.hoisted(() => vi.fn())
vi.mock('../src/main/http', () => ({ appFetch }))

import { t } from '../src/shared/i18n'
import { validateBimiAuthorityUrl, validateBimiSvgUrl } from '../src/main/dnscheck'

const SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 10 10"><title>Example</title><rect width="10" height="10"/></svg>'

describe('BIMI downloads', () => {
  beforeEach(() => appFetch.mockReset())

  it('validates a small SVG logo', async () => {
    appFetch.mockResolvedValue(new Response(SVG))
    const result = await validateBimiSvgUrl('https://example.com/logo.svg')
    expect(String(appFetch.mock.calls[0]?.[0])).toBe('https://example.com/logo.svg')
    expect(result).toMatchObject({ ok: true, tinyPs: true, hasTitle: true })
  })

  it('reports the real size of a logo over the BIMI limit', async () => {
    appFetch.mockResolvedValue(new Response(SVG + ' '.repeat(40 * 1024)))
    const result = await validateBimiSvgUrl('https://example.com/logo.svg')
    expect(result?.ok).toBe(false)
    expect(result?.bytes).toBe(SVG.length + 40 * 1024)
  })

  it('stops reading a huge logo and the oversized certificate file', async () => {
    const huge = { 'content-length': String(500 * 1024 * 1024) }
    appFetch.mockResolvedValue(new Response('x', { headers: huge }))
    expect((await validateBimiSvgUrl('https://example.com/logo.svg'))?.ok).toBe(false)

    appFetch.mockResolvedValue(new Response('x', { headers: huge }))
    expect(await validateBimiAuthorityUrl('https://example.com/vmc.pem')).toEqual({
      ok: false,
      error: t('bimi.error.certTooLarge')
    })
  })

  it('does not fetch plain HTTP or "self"', async () => {
    expect(await validateBimiSvgUrl('http://example.com/logo.svg')).toMatchObject({ ok: false })
    expect(await validateBimiAuthorityUrl('self')).toBeNull()
    expect(appFetch).not.toHaveBeenCalled()
  })
})
