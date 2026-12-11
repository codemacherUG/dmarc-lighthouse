import { describe, expect, it } from 'vitest'
import { formatImapError, startTlsOption } from '../src/main/imap'
import { t } from '../src/shared/i18n'

describe('startTlsOption', () => {
  it('requires STARTTLS when direct TLS is off', () => {
    expect(startTlsOption({ host: 'imap.example.com', secure: false })).toEqual({
      doSTARTTLS: true
    })
  })

  it('leaves direct TLS connections alone', () => {
    expect(startTlsOption({ host: 'imap.example.com', secure: true })).toEqual({})
  })

  it('keeps plaintext possible on loopback hosts', () => {
    for (const host of ['localhost', '127.0.0.1', '::1', '[::1]']) {
      expect(startTlsOption({ host, secure: false })).toEqual({})
    }
  })
})

describe('formatImapError', () => {
  it('explains a missing STARTTLS offer', () => {
    const err = Object.assign(new Error('Server does not support STARTTLS'), { tlsFailed: true })
    expect(formatImapError(err)).toBe(
      t('imap.starttlsRequired', { detail: 'Server does not support STARTTLS' })
    )
  })

  it('keeps other errors unchanged', () => {
    expect(formatImapError(new Error('Invalid credentials'))).toBe('Invalid credentials')
  })

  it('does not mistake a STARTTLS injection for a missing offer', () => {
    const msg = 'Server sent data after the STARTTLS response and before the TLS handshake'
    expect(formatImapError(Object.assign(new Error(msg), { tlsFailed: true }))).toBe(msg)
  })
})
