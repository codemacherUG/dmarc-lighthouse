import { X509Certificate } from 'node:crypto'
import { createServer, type AddressInfo, type Server } from 'node:net'
import { createSecureContext, TLSSocket } from 'node:tls'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('electron', () => ({ app: { isReady: () => false }, net: {} }))

import {
  describeCertificate,
  offersStartTls,
  smtpSession,
  takeSmtpReply,
  tlsaMatchesChain
} from '../src/main/mx-probe'
import { evaluateMxProbe } from '../src/shared/transport'
import type { MxTlsCertInfo, MxTlsProbe } from '../src/shared/types'
import {
  MX_TEST_CERT_PEM,
  MX_TEST_CERT_SHA256,
  MX_TEST_KEY_PEM,
  MX_TEST_SPKI_SHA256
} from './fixtures/mx-probe-cert'

const certPem = MX_TEST_CERT_PEM
const keyPem = MX_TEST_KEY_PEM
const certDer = new X509Certificate(certPem).raw
const CERT_SHA256 = MX_TEST_CERT_SHA256
const SPKI_SHA256 = MX_TEST_SPKI_SHA256
const NOW = Date.parse('2027-01-01T00:00:00Z')

describe('takeSmtpReply', () => {
  it('waits for the final line of a multi-line reply', () => {
    expect(takeSmtpReply('250-mx.example.test\r\n250-SIZE 1000\r\n')).toBeNull()
    expect(takeSmtpReply('250-mx.example.test\r\n250-SIZE 1000\r\n250 STARTTLS\r\n')).toEqual({
      reply: { code: 250, lines: ['mx.example.test', 'SIZE 1000', 'STARTTLS'] },
      rest: ''
    })
  })

  it('keeps data that follows the reply', () => {
    expect(takeSmtpReply('220 ready\n250 next\r\n')).toEqual({
      reply: { code: 220, lines: ['ready'] },
      rest: '250 next\r\n'
    })
  })

  it('rejects a line that is not an SMTP reply', () => {
    expect(() => takeSmtpReply('SSH-2.0-OpenSSH\r\n')).toThrow(/Unexpected SMTP reply/)
  })
})

describe('offersStartTls', () => {
  it('finds the extension keyword only as a whole word', () => {
    expect(offersStartTls({ code: 250, lines: ['mx', 'starttls'] })).toBe(true)
    expect(offersStartTls({ code: 250, lines: ['mx', 'SIZE 10', 'X-STARTTLS-LATER'] })).toBe(false)
  })
})

describe('tlsaMatchesChain', () => {
  const other = Buffer.from('not the leaf')

  it('matches DANE-EE records on the certificate hash and on the public key hash', () => {
    const chain = [certDer]
    expect(
      tlsaMatchesChain({ usage: 3, selector: 0, matchingType: 1, data: CERT_SHA256 }, chain)
    ).toBe(true)
    expect(
      tlsaMatchesChain(
        { usage: 3, selector: 1, matchingType: 1, data: SPKI_SHA256.toUpperCase() },
        chain
      )
    ).toBe(true)
    expect(
      tlsaMatchesChain({ usage: 3, selector: 1, matchingType: 1, data: CERT_SHA256 }, chain)
    ).toBe(false)
  })

  it('matches the full certificate without hashing', () => {
    expect(
      tlsaMatchesChain({ usage: 3, selector: 0, matchingType: 0, data: certDer.toString('hex') }, [
        certDer
      ])
    ).toBe(true)
  })

  it('pins end-entity usages to the leaf and trust-anchor usages to any chain certificate', () => {
    const chain = [other, certDer]
    const record = { selector: 0, matchingType: 1, data: CERT_SHA256 }
    expect(tlsaMatchesChain({ ...record, usage: 3 }, chain)).toBe(false)
    expect(tlsaMatchesChain({ ...record, usage: 2 }, chain)).toBe(true)
  })

  it('ignores unknown usages and selectors', () => {
    expect(
      tlsaMatchesChain({ usage: 9, selector: 0, matchingType: 1, data: CERT_SHA256 }, [certDer])
    ).toBe(false)
    expect(
      tlsaMatchesChain({ usage: 3, selector: 7, matchingType: 1, data: CERT_SHA256 }, [certDer])
    ).toBe(false)
  })
})

describe('describeCertificate', () => {
  it('reads names, validity and the remaining days', () => {
    const info = describeCertificate(certDer, 'mx.example.test', null, NOW)
    expect(info).toMatchObject({
      subject: 'mx.example.test',
      issuer: 'mx.example.test',
      hostMatch: true,
      trusted: true
    })
    expect(info.validTo.slice(0, 4)).toBe('2126')
    expect(info.daysLeft).toBeGreaterThan(36_000)
  })

  it('reports a name mismatch and an untrusted chain separately', () => {
    const info = describeCertificate(certDer, 'mail.other.test', 'DEPTH_ZERO_SELF_SIGNED_CERT', NOW)
    expect(info.hostMatch).toBe(false)
    expect(info.trusted).toBe(false)
    expect(info.trustError).toBe('DEPTH_ZERO_SELF_SIGNED_CERT')
  })

  it('does not call the chain untrusted when only the name or the date is wrong', () => {
    expect(
      describeCertificate(certDer, 'x.test', 'ERR_TLS_CERT_ALTNAME_INVALID', NOW).trusted
    ).toBe(true)
    const expired = describeCertificate(
      certDer,
      'mx.example.test',
      'CERT_HAS_EXPIRED',
      Date.parse('2130-01-01T00:00:00Z')
    )
    expect(expired.trusted).toBe(true)
    expect(expired.daysLeft).toBeLessThan(0)
  })
})

describe('evaluateMxProbe', () => {
  const goodCert: MxTlsCertInfo = {
    subject: 'mx.example.test',
    issuer: 'Test CA',
    validFrom: '2026-01-01T00:00:00.000Z',
    validTo: '2027-06-01T00:00:00.000Z',
    daysLeft: 150,
    hostMatch: true,
    trusted: true
  }
  const probe = (
    over: Partial<Omit<MxTlsProbe, 'status' | 'reasons'>> = {}
  ): Omit<MxTlsProbe, 'status' | 'reasons'> => ({
    host: 'mx.example.test',
    preference: 10,
    connected: true,
    starttls: true,
    tlsVersion: 'TLSv1.3',
    cert: goodCert,
    ...over
  })
  const keys = (out: ReturnType<typeof evaluateMxProbe>): string[] => out.reasons.map((r) => r.key)

  it('is ok for a valid certificate over modern TLS', () => {
    const out = evaluateMxProbe(probe(), null)
    expect(out.status).toBe('ok')
    expect(keys(out)).toEqual(['mxProbe.reason.ok'])
  })

  it('is unknown, not bad, when port 25 could not be reached', () => {
    const out = evaluateMxProbe(
      probe({ connected: false, starttls: null, cert: undefined }),
      'enforce'
    )
    expect(out.status).toBe('unknown')
    expect(keys(out)).toEqual(['mxProbe.reason.connectFailed'])
  })

  it('is unknown when the server refuses the session before STARTTLS', () => {
    const out = evaluateMxProbe(probe({ starttls: null, cert: undefined }), null)
    expect(out.status).toBe('unknown')
    expect(keys(out)).toEqual(['mxProbe.reason.smtpFailed'])
  })

  it('is bad without STARTTLS and when the handshake fails', () => {
    expect(evaluateMxProbe(probe({ starttls: false, cert: undefined }), null).status).toBe('bad')
    const out = evaluateMxProbe(probe({ cert: undefined }), null)
    expect(out.status).toBe('bad')
    expect(keys(out)).toEqual(['mxProbe.reason.handshakeFailed'])
  })

  it('warns about a broken certificate under opportunistic TLS', () => {
    const out = evaluateMxProbe(probe({ cert: { ...goodCert, trusted: false } }), null)
    expect(out.status).toBe('warn')
    expect(keys(out)).toEqual(['mxProbe.reason.certUntrusted'])
  })

  it('is bad when MTA-STS enforce meets an expired or mismatching certificate', () => {
    const out = evaluateMxProbe(
      probe({ cert: { ...goodCert, daysLeft: -3, hostMatch: false } }),
      'enforce'
    )
    expect(out.status).toBe('bad')
    expect(keys(out)).toEqual(
      expect.arrayContaining([
        'mxProbe.reason.certExpired',
        'mxProbe.reason.certNameMismatch',
        'mxProbe.reason.mtaStsBlocks'
      ])
    )
  })

  it('warns before the certificate expires', () => {
    const out = evaluateMxProbe(probe({ cert: { ...goodCert, daysLeft: 5 } }), 'enforce')
    expect(out.status).toBe('warn')
    expect(keys(out)).toEqual(['mxProbe.reason.certExpiresSoon'])
  })

  it('accepts a self-signed certificate that a DNSSEC-signed TLSA record pins', () => {
    const out = evaluateMxProbe(
      probe({
        cert: { ...goodCert, trusted: false },
        dane: { records: 1, matched: true, dnssecValidated: true }
      }),
      null
    )
    expect(out.status).toBe('ok')
    expect(keys(out)).toContain('mxProbe.reason.daneMatch')
  })

  it('still requires a public certificate when MTA-STS enforce is published next to DANE', () => {
    const out = evaluateMxProbe(
      probe({
        cert: { ...goodCert, trusted: false },
        dane: { records: 1, matched: true, dnssecValidated: true }
      }),
      'enforce'
    )
    expect(out.status).toBe('bad')
  })

  it('is bad when signed TLSA records do not match and warns when they are unsigned', () => {
    const mismatch = { records: 2, matched: false, dnssecValidated: true }
    expect(evaluateMxProbe(probe({ dane: mismatch }), null).status).toBe('bad')
    expect(
      evaluateMxProbe(probe({ dane: { ...mismatch, dnssecValidated: false } }), null).status
    ).toBe('warn')
  })

  it('warns about TLS 1.0 and 1.1', () => {
    const out = evaluateMxProbe(probe({ tlsVersion: 'TLSv1.1' }), null)
    expect(out.status).toBe('warn')
    expect(keys(out)).toEqual(['mxProbe.reason.oldTls'])
  })
})

describe('smtpSession', () => {
  let server: Server | null = null

  afterEach(async () => {
    await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()))
    server = null
  })

  /** Minimal MX: greeting, EHLO, optional STARTTLS with the fixture certificate. */
  async function startMx(options: { starttls: boolean; greeting?: string }): Promise<number> {
    const secureContext = createSecureContext({ key: keyPem, cert: certPem })
    server = createServer((socket) => {
      socket.on('error', () => undefined)
      socket.write(options.greeting ?? '220 mx.example.test ESMTP\r\n')
      const onData = (chunk: Buffer): void => {
        const line = chunk.toString('latin1')
        if (/^EHLO /i.test(line)) {
          socket.write(
            options.starttls
              ? '250-mx.example.test\r\n250-SIZE 1000\r\n250 STARTTLS\r\n'
              : '250-mx.example.test\r\n250 SIZE 1000\r\n'
          )
        } else if (/^STARTTLS/i.test(line)) {
          socket.off('data', onData)
          socket.write('220 Go ahead\r\n')
          const secure = new TLSSocket(socket, { isServer: true, secureContext })
          secure.on('error', () => undefined)
          secure.on('data', () => secure.end('221 Bye\r\n'))
        } else {
          socket.end('221 Bye\r\n')
        }
      }
      socket.on('data', onData)
    })
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve))
    return (server.address() as AddressInfo).port
  }

  it('upgrades with STARTTLS and returns the presented certificate', async () => {
    const port = await startMx({ starttls: true })
    const { facts, chain } = await smtpSession('localhost', 10, port)
    expect(facts).toMatchObject({ connected: true, starttls: true })
    expect(facts.error).toBeUndefined()
    expect(facts.tlsVersion).toMatch(/^TLSv1\.[23]$/)
    expect(facts.cert).toMatchObject({
      subject: 'mx.example.test',
      hostMatch: true,
      trusted: false
    })
    expect(chain).toHaveLength(1)
    expect(
      tlsaMatchesChain({ usage: 3, selector: 1, matchingType: 1, data: SPKI_SHA256 }, chain)
    ).toBe(true)
  })

  it('reports a server without STARTTLS', async () => {
    const port = await startMx({ starttls: false })
    const { facts } = await smtpSession('localhost', 10, port)
    expect(facts).toMatchObject({ connected: true, starttls: false })
    expect(facts.cert).toBeUndefined()
  })

  it('keeps STARTTLS undecided when the greeting refuses the client', async () => {
    const port = await startMx({ starttls: true, greeting: '554 5.7.1 Access denied\r\n' })
    const { facts } = await smtpSession('localhost', 10, port)
    expect(facts).toMatchObject({ connected: true, starttls: null })
    expect(facts.error).toContain('554')
  })

  it('marks a closed port as not connected', async () => {
    const port = await startMx({ starttls: true })
    await new Promise<void>((resolve) => server!.close(() => resolve()))
    server = null
    const { facts } = await smtpSession('127.0.0.1', 10, port)
    expect(facts).toMatchObject({ connected: false, starttls: null })
    expect(facts.error).toBeTruthy()
  })
})
