import { beforeEach, describe, expect, it, vi } from 'vitest'

const { appFetch, resolveTxtReliable } = vi.hoisted(() => ({
  appFetch: vi.fn(),
  resolveTxtReliable: vi.fn()
}))

vi.mock('../src/main/http', () => ({
  appFetch,
  formatNetworkError: (err: unknown) => (err instanceof Error ? err.message : String(err))
}))
vi.mock('../src/main/dns-env', () => ({
  configureDnsEnvironment: vi.fn(),
  resolveMxReliable: vi.fn(),
  resolveTxtReliable
}))

import { setLocale } from '../src/shared/i18n'
import { checkMtaSts } from '../src/main/transport'

const POLICY = 'version: STSv1\r\nmode: enforce\r\nmx: mx1.example.com\r\nmax_age: 604800\r\n'

describe('checkMtaSts', () => {
  beforeEach(() => {
    appFetch.mockReset()
    resolveTxtReliable.mockReset()
    resolveTxtReliable.mockResolvedValue([['v=STSv1; id=20261211'] as string[]])
    setLocale('en')
  })

  it('fetches the policy from the well-known URL without following redirects', async () => {
    appFetch.mockResolvedValue(new Response(POLICY))

    const result = await checkMtaSts('example.com')

    const [url, init] = appFetch.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('https://mta-sts.example.com/.well-known/mta-sts.txt')
    expect(init.redirect).toBe('error')
    expect(result).toMatchObject({ found: true, id: '20261211', policy: { mode: 'enforce' } })
    expect(result.policyError).toBeUndefined()
  })

  it('rejects a policy file larger than 64 KB', async () => {
    appFetch.mockResolvedValue(new Response(`${POLICY}${'#'.repeat(70 * 1024)}`))

    const result = await checkMtaSts('example.com')

    expect(result.policy).toBeNull()
    expect(result.policyError).toBeTruthy()
  })

  it('reports HTTP errors and skips the fetch without a TXT record', async () => {
    appFetch.mockResolvedValue(new Response('missing', { status: 404 }))
    expect((await checkMtaSts('example.com')).policyError).toBe('HTTP 404')

    appFetch.mockClear()
    resolveTxtReliable.mockResolvedValue([])
    expect((await checkMtaSts('example.com')).found).toBe(false)
    expect(appFetch).not.toHaveBeenCalled()
  })
})
