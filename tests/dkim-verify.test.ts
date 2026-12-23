import { createHash, generateKeyPairSync, sign } from 'crypto'
import { describe, expect, it } from 'vitest'
import { verifyDkimSignatureCryptographically } from '../src/main/dkim-verify'
import { decodeEmailBytes, inspectEmail, rawEmailBytes } from '../src/shared/email-inspect'

/** The signed example message of RFC 8463, Appendix A.3, with its two key records (A.2). */
const RFC8463_MESSAGE = [
  'DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;',
  ' d=football.example.com; i=@football.example.com;',
  ' q=dns/txt; s=brisbane; t=1528637909; h=from : to :',
  ' subject : date : message-id : from : subject : date;',
  ' bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;',
  ' b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus',
  ' Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==',
  'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;',
  ' d=football.example.com; i=@football.example.com;',
  ' q=dns/txt; s=test; t=1528637909; h=from : to : subject :',
  ' date : message-id : from : subject : date;',
  ' bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;',
  ' b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3',
  ' DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz',
  ' dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=',
  'From: Joe SixPack <joe@football.example.com>',
  'To: Suzie Q <suzie@shopping.example.net>',
  'Subject: Is dinner ready?',
  'Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)',
  'Message-ID: <20030712040037.46341.5F8J@football.example.com>',
  '',
  'Hi.',
  '',
  'We lost the game.  Are you hungry yet?',
  '',
  'Joe.',
  ''
].join('\r\n')

const RFC8463_KEYS: Record<string, string> = {
  brisbane: 'v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=',
  test:
    'v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR' +
    'iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC' +
    'DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3' +
    'Ip3G+2kryOTIKT+l/K4w3QIDAQAB'
}

/**
 * A message signed here with simple/simple canonicalisation, where nothing is rewritten:
 * the signature covers the header lines and the body exactly as the bytes are.
 */
function signSimple(options: { body: Buffer; signatureHeader?: (bh: string) => string }): {
  message: Buffer
  dnsRecord: string
} {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 1024 })
  const dnsRecord = `v=DKIM1; k=rsa; p=${(
    publicKey.export({ type: 'spki', format: 'der' }) as Buffer
  ).toString('base64')}`
  const bh = createHash('sha256').update(options.body).digest('base64')
  const from = 'From: Sender <sender@example.com>'
  const subject = 'Subject: Test'
  const header =
    options.signatureHeader?.(bh) ??
    `DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=example.com; s=sel1; h=from:subject; bh=${bh}; b=`
  const signature = sign(
    'sha256',
    Buffer.from(`${from}\r\n${subject}\r\n${header.replace('b=@', 'b=')}`, 'latin1'),
    privateKey
  ).toString('base64')
  const signed = header.includes('b=@')
    ? header.replace('b=@', `b=\r\n\t${signature.slice(0, 40)}\r\n\t${signature.slice(40)}`)
    : `${header}${signature}`
  return {
    message: Buffer.concat([
      Buffer.from(`${signed}\r\n${from}\r\n${subject}\r\n\r\n`, 'latin1'),
      options.body
    ]),
    dnsRecord
  }
}

function signatures(
  message: Uint8Array | string
): ReturnType<typeof inspectEmail>['dkimSignatures'] {
  const text = typeof message === 'string' ? message : decodeEmailBytes(message)
  return inspectEmail(text, 'message.eml').dkimSignatures
}

describe('DKIM verification', () => {
  it('verifies both signatures of the RFC 8463 example message', () => {
    const sigs = signatures(RFC8463_MESSAGE)
    expect(sigs.map((s) => s.selector)).toEqual(['brisbane', 'test'])
    for (const sig of sigs) {
      expect(
        verifyDkimSignatureCryptographically(RFC8463_MESSAGE, sig, RFC8463_KEYS[sig.selector!]!)
      ).toMatchObject({ status: 'verified' })
    }
    // A changed header breaks the Ed25519 signature like any other.
    const altered = RFC8463_MESSAGE.replace('Is dinner ready?', 'Is lunch ready?')
    expect(
      verifyDkimSignatureCryptographically(altered, sigs[0]!, RFC8463_KEYS.brisbane!).status
    ).toBe('signatureInvalid')
  })

  it('hashes the body byte for byte, whatever its character set', () => {
    // ISO-8859-1 text sent as 8bit: not valid UTF-8.
    const body = Buffer.from('Gr\xfc\xdfe aus K\xf6ln\r\n', 'latin1')
    const { message, dnsRecord } = signSimple({ body })
    const [sig] = signatures(message)
    expect(
      verifyDkimSignatureCryptographically(rawEmailBytes(message)!, sig!, dnsRecord).status
    ).toBe('verified')
  })

  it('checks the whole body of a message larger than what the inspector reads as text', () => {
    const body = Buffer.from(`${'A line of the attachment.\r\n'.repeat(20_000)}`, 'latin1')
    expect(body.length).toBeGreaterThan(256 * 1024)
    const { message, dnsRecord } = signSimple({ body })
    const [sig] = signatures(message)
    expect(
      verifyDkimSignatureCryptographically(rawEmailBytes(message)!, sig!, dnsRecord).status
    ).toBe('verified')
    // The text the checks read is cut off; hashed, it would look like a changed body.
    expect(decodeEmailBytes(message).length).toBeLessThan(message.length)
  })

  it('removes a folded signature value completely before verifying', () => {
    const { message, dnsRecord } = signSimple({
      body: Buffer.from('Hello\r\n'),
      signatureHeader: (bh) =>
        `DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=example.com; s=sel1;\r\n\th=from:subject; bh=${bh}; b=@`
    })
    const [sig] = signatures(message)
    expect(verifyDkimSignatureCryptographically(message, sig!, dnsRecord).status).toBe('verified')
  })

  it('calls a message without its body unverified, not altered', () => {
    const { message, dnsRecord } = signSimple({ body: Buffer.from('Hello\r\n') })
    const headersOnly = message.toString('latin1').split('\r\n\r\n')[0]!
    const [sig] = signatures(headersOnly)
    // Only the header block pasted.
    expect(verifyDkimSignatureCryptographically(headersOnly, sig!, dnsRecord)).toEqual({
      status: 'unverified',
      detail: 'Message body not available'
    })
    // An Outlook .msg: the inspector has the headers, never the message as sent.
    expect(
      verifyDkimSignatureCryptographically(`${headersOnly}\r\n\r\nsome text`, sig!, dnsRecord, {
        bodyAvailable: false
      }).status
    ).toBe('unverified')
    // With the body at hand, a difference is a difference.
    expect(
      verifyDkimSignatureCryptographically(`${headersOnly}\r\n\r\nGoodbye\r\n`, sig!, dnsRecord)
        .status
    ).toBe('bodyMismatch')
  })

  it('skips a byte-order mark and a leading size line in front of the message', () => {
    const { message, dnsRecord } = signSimple({ body: Buffer.from('Hello\r\n') })
    const wrapped = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('1234\n'), message])
    expect(Buffer.from(rawEmailBytes(wrapped)!).equals(message)).toBe(true)
    const [sig] = signatures(wrapped)
    expect(
      verifyDkimSignatureCryptographically(rawEmailBytes(wrapped)!, sig!, dnsRecord).status
    ).toBe('verified')
  })
})
