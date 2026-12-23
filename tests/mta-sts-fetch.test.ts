import { beforeEach, describe, expect, it, vi } from 'vitest'

const { appFetch, resolveMxReliable, resolveTxtReliable } = vi.hoisted(() => ({
  appFetch: vi.fn(),
  resolveMxReliable: vi.fn(),
  resolveTxtReliable: vi.fn()
}))

vi.mock('../src/main/http', () => ({
  appFetch,
  formatNetworkError: (err: unknown) => (err instanceof Error ? err.message : String(err))
}))
vi.mock('../src/main/dns-env', () => ({
  configureDnsEnvironment: vi.fn(),
  isEmptyDnsError: (err: unknown) =>
    ['ENOTFOUND', 'ENODATA', 'ENONAME'].includes((err as { code?: string }).code ?? ''),
  resolveMxReliable,
  resolveTxtReliable
}))

import { setLocale } from '../src/shared/i18n'
import { checkMtaSts, checkTransportSecurity } from '../src/main/transport'

function dnsError(code: string): Error {
  return Object.assign(new Error(`query ${code}`), { code })
}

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

  it('does not take an error page answered with status 200 for a policy', async () => {
    // A single-page site answers every path; one of its lines even reads like a mode.
    appFetch.mockResolvedValue(
      new Response('<!doctype html>\n<title>Shop</title>\n<script>\nmode: none\n</script>\n')
    )
    const result = await checkMtaSts('example.com')
    expect(result.policy).toBeNull()
    expect(result.policyError).toContain('version: STSv1')
  })

  it('refuses a policy that lacks a required field', async () => {
    const cases: Array<[string, string]> = [
      ['mode: enforce\nmx: mx1.example.com\nmax_age: 604800\n', 'version: STSv1'],
      ['version: STSv1\nmode: enforce\nmx: mx1.example.com\n', 'max_age'],
      ['version: STSv1\nmode: enforce\nmx: mx1.example.com\nmax_age: 1 week\n', 'max_age'],
      ['version: STSv1\nmode: enforce\nmx: mx1.example.com\nmax_age: 99999999\n', 'max_age'],
      ['version: STSv1\nmode: enforce\nmax_age: 604800\n', 'mx entry'],
      ['version: STSv1\nmode: sometimes\nmx: mx1.example.com\nmax_age: 604800\n', 'valid mode']
    ]
    for (const [body, hint] of cases) {
      appFetch.mockResolvedValue(new Response(body))
      const result = await checkMtaSts('example.com')
      expect(result.policy, body).toBeNull()
      expect(result.policyError, body).toContain(hint)
    }
    // mode none needs no MX: it is how a policy is withdrawn.
    appFetch.mockResolvedValue(new Response('version: STSv1\nmode: none\nmax_age: 86400\n'))
    expect((await checkMtaSts('example.com')).policy).toMatchObject({ mode: 'none' })
  })

  it('reports HTTP errors and skips the fetch without a TXT record', async () => {
    appFetch.mockResolvedValue(new Response('missing', { status: 404 }))
    const missing = await checkMtaSts('example.com')
    expect(missing.policyError).toBe('HTTP 404')
    expect(missing.policyUnreachable).toBeUndefined()

    // An outage says nothing about the policy.
    appFetch.mockResolvedValue(new Response('', { status: 503 }))
    expect((await checkMtaSts('example.com')).policyUnreachable).toBe(true)
    appFetch.mockRejectedValue(new Error('ETIMEDOUT'))
    expect((await checkMtaSts('example.com')).policyUnreachable).toBe(true)

    appFetch.mockClear()
    resolveTxtReliable.mockResolvedValue([])
    expect((await checkMtaSts('example.com')).found).toBe(false)
    expect(appFetch).not.toHaveBeenCalled()
  })
})

describe('checkTransportSecurity', () => {
  beforeEach(() => {
    appFetch.mockReset()
    resolveTxtReliable.mockReset()
    resolveMxReliable.mockReset()
    setLocale('en')
  })

  it('tells a domain without records from a resolver that did not answer', async () => {
    resolveTxtReliable.mockRejectedValue(dnsError('ENOTFOUND'))
    resolveMxReliable.mockRejectedValue(dnsError('ENODATA'))

    const missing = await checkTransportSecurity('example.com')

    expect(missing.tlsrpt.found).toBe(false)
    expect(missing.mtaSts.found).toBe(false)
    expect(missing.lookupFailed).toBeUndefined()

    // Offline: the same empty result, but it says nothing about what is published.
    resolveTxtReliable.mockRejectedValue(dnsError('ETIMEOUT'))
    resolveMxReliable.mockRejectedValue(dnsError('ECONNREFUSED'))

    const offline = await checkTransportSecurity('example.com')

    expect(offline.tlsrpt.found).toBe(false)
    expect(offline.lookupFailed).toBe(true)
  })

  it('flags a failed MX lookup alone as well', async () => {
    resolveTxtReliable.mockResolvedValue([])
    resolveMxReliable.mockRejectedValue(dnsError('ESERVFAIL'))

    expect((await checkTransportSecurity('example.com')).lookupFailed).toBe(true)
  })
})
