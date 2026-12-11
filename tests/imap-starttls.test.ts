import { describe, expect, it } from 'vitest'
import { startTlsOption } from '../src/main/imap'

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
