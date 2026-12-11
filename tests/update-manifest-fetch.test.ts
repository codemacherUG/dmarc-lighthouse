import { beforeEach, describe, expect, it, vi } from 'vitest'

const appFetch = vi.hoisted(() => vi.fn())
vi.mock('../src/main/http', () => ({ appFetch }))

import { setLocale } from '../src/shared/i18n'
import { verifyDownloadedUpdate } from '../src/main/update-manifest'

const download = {
  version: '9.9.9',
  downloadedFile: '/tmp/dmarc-lighthouse-9.9.9-linux.AppImage',
  files: [{ url: 'dmarc-lighthouse-9.9.9-linux.AppImage', sha512: 'x==' }],
  sha512: 'x==',
  path: 'dmarc-lighthouse-9.9.9-linux.AppImage',
  releaseDate: '2026-01-01'
}

describe('update manifest download', () => {
  beforeEach(() => {
    appFetch.mockReset()
    setLocale('en')
  })

  it('refuses a manifest larger than 1 MB', async () => {
    appFetch.mockImplementation(
      async () => new Response('x', { headers: { 'content-length': String(5 * 1024 * 1024) } })
    )
    const result = await verifyDownloadedUpdate(download, { baseUrl: 'https://trust.example/u' })
    expect(result.ok).toBe(false)
    expect(result.ok ? '' : result.reason).toContain('Response too large')
  })

  it('reports HTTP errors with the URL', async () => {
    appFetch.mockImplementation(async () => new Response('gone', { status: 404 }))
    const result = await verifyDownloadedUpdate(download, { baseUrl: 'https://trust.example/u' })
    expect(result.ok ? '' : result.reason).toContain('HTTP 404: https://trust.example/u/9.9.9.json')
  })
})
