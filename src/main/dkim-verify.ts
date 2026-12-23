import { createHash, createPublicKey, verify } from 'crypto'
import type { DkimCryptoStatus, DkimSignatureInfo } from '../shared/types'

function parseTagMap(raw: string): Map<string, string> {
  const map = new Map<string, string>()
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=')
    if (eq <= 0) continue
    const key = part.slice(0, eq).trim().toLowerCase()
    const value = part.slice(eq + 1).trim()
    if (key) map.set(key, value)
  }
  return map
}

function splitRawHeadersAndBody(rawEmail: string): {
  headerLines: Array<{ name: string; rawLine: string }>
  body: string
} {
  const normalized = rawEmail.replace(/\r?\n/g, '\r\n')
  const sep = normalized.indexOf('\r\n\r\n')
  const headerPart = sep >= 0 ? normalized.slice(0, sep) : normalized
  const body = sep >= 0 ? normalized.slice(sep + 4) : ''

  const physicalLines = headerPart.split('\r\n')
  const unfoldedLines: string[] = []
  for (const line of physicalLines) {
    if (/^[ \t]/.test(line) && unfoldedLines.length > 0) {
      unfoldedLines[unfoldedLines.length - 1] += `\r\n${line}`
    } else if (line.includes(':')) {
      unfoldedLines.push(line)
    }
  }

  const headerLines = unfoldedLines.map((rawLine) => {
    const colon = rawLine.indexOf(':')
    const name = colon > 0 ? rawLine.slice(0, colon).trim() : ''
    return { name, rawLine }
  })

  return { headerLines, body }
}

/** RFC 6376 §3.4.3 / §3.4.4 body canonicalization. */
export function canonicalizeDkimBody(body: string, mode: 'simple' | 'relaxed'): string {
  const crlf = body.replace(/\r?\n/g, '\r\n')
  let lines = crlf.split('\r\n')
  // If body ended with \r\n, split leaves an empty trailing element
  if (crlf.endsWith('\r\n')) {
    lines.pop()
  }

  if (mode === 'relaxed') {
    lines = lines.map((line) => line.replace(/[ \t]+/g, ' ').replace(/ $/g, ''))
  }

  while (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop()
  }

  if (lines.length === 0) {
    return mode === 'simple' ? '\r\n' : ''
  }
  return `${lines.join('\r\n')}\r\n`
}

/** RFC 6376 §3.4.1 / §3.4.2 header line canonicalization. */
export function canonicalizeDkimHeaderLine(rawLine: string, mode: 'simple' | 'relaxed'): string {
  if (mode === 'simple') return rawLine
  const unfolded = rawLine.replace(/\r?\n([ \t]+)/g, '$1')
  const colon = unfolded.indexOf(':')
  if (colon <= 0) return unfolded
  const name = unfolded.slice(0, colon).trim().toLowerCase()
  const value = unfolded
    .slice(colon + 1)
    .replace(/[ \t]+/g, ' ')
    // Only blanks: `trim()` would also take the byte 0xA0, which ends an "à" in UTF-8.
    .replace(/^ | $/g, '')
  return `${name}:${value}`
}

/**
 * The signature header with the value of its `b=` tag removed, surrounding blanks and line
 * folds included (RFC 6376 §3.5). The tag may also be the first of the header.
 */
function stripDkimBTagValue(rawDkimHeaderLine: string): string {
  const colon = rawDkimHeaderLine.indexOf(':')
  return (
    rawDkimHeaderLine.slice(0, colon + 1) +
    rawDkimHeaderLine.slice(colon + 1).replace(/(^|;)(\s*b\s*=)[^;]*/i, '$1$2')
  )
}

/**
 * The message as a string with one character per byte. Canonicalisation only ever touches
 * blanks and line ends, so every other byte reaches the hash exactly as it was sent - 8-bit
 * text in any character set included. Pasted text has no bytes of its own; UTF-8 is what a
 * mail client showing the source would have decoded it from.
 */
function byteString(rawEmail: string | Uint8Array): string {
  return (
    typeof rawEmail === 'string' ? Buffer.from(rawEmail, 'utf8') : Buffer.from(rawEmail)
  ).toString('latin1')
}

/**
 * The RSA key of a `p=` tag. RFC 6376 describes the PKCS#1 form, everyone publishes the
 * SPKI form, and verifiers accept both. Null for a value that is no complete key, such as
 * one a DNS panel cut off at 255 characters.
 */
export function rsaKeyFromDkimTag(p: string): ReturnType<typeof createPublicKey> | null {
  const key = Buffer.from(p, 'base64')
  for (const type of ['spki', 'pkcs1'] as const) {
    try {
      const parsed = createPublicKey({ key, format: 'der', type })
      if (parsed.asymmetricKeyType === 'rsa') return parsed
    } catch {
      // not this form
    }
  }
  return null
}

function publicKeyFromDkimDnsRecord(record: string): ReturnType<typeof createPublicKey> | null {
  const tags = parseTagMap(record)
  const k = (tags.get('k') || 'rsa').toLowerCase()
  const p = (tags.get('p') || '').replace(/\s+/g, '')
  if (!p) return null
  try {
    if (k === 'ed25519') {
      const rawKey = Buffer.from(p, 'base64')
      if (rawKey.length !== 32) return null
      // RFC 8410 Ed25519 SPKI prefix (12 bytes) + 32-byte raw key
      const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex')
      return createPublicKey({
        key: Buffer.concat([spkiPrefix, rawKey]),
        format: 'der',
        type: 'spki'
      })
    }
    return k === 'rsa' ? rsaKeyFromDkimTag(p) : null
  } catch {
    return null
  }
}

/**
 * Cryptographically verify a single `DKIM-Signature` header against the raw RFC 5322 email
 * and the corresponding `_domainkey` TXT record.
 */
export function verifyDkimSignatureCryptographically(
  rawEmail: string | Uint8Array,
  sig: DkimSignatureInfo,
  dnsTxtRecord: string | null,
  options: {
    /** False when only the headers of the message are at hand (Outlook `.msg`). */
    bodyAvailable?: boolean
  } = {}
): { status: DkimCryptoStatus; detail: string | null } {
  const tags = parseTagMap(sig.raw.replace(/\r?\n[ \t]+/g, ' '))
  const algo = (tags.get('a') || sig.algorithm || 'rsa-sha256').toLowerCase()
  const bhExpected = (tags.get('bh') || '').replace(/\s+/g, '')
  const bSignature = (tags.get('b') || '').replace(/\s+/g, '')
  const hFields = (tags.get('h') || '')
    .split(':')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean)
  const canonParts = (tags.get('c') || 'simple/simple').toLowerCase().split('/')
  const headerCanon: 'simple' | 'relaxed' = canonParts[0] === 'relaxed' ? 'relaxed' : 'simple'
  const bodyCanon: 'simple' | 'relaxed' = canonParts[1] === 'relaxed' ? 'relaxed' : 'simple'

  if (!bhExpected || !bSignature || hFields.length === 0) {
    return { status: 'unverified', detail: 'Incomplete DKIM-Signature tags' }
  }

  const hashAlg = algo.includes('sha1') ? 'sha1' : 'sha256'
  const { headerLines, body } = splitRawHeadersAndBody(byteString(rawEmail))
  let canonBody = canonicalizeDkimBody(body, bodyCanon)
  const lTag = tags.get('l')
  if (lTag && /^\d+$/.test(lTag)) {
    // One character is one byte here, see byteString().
    const limit = Number(lTag)
    if (limit < canonBody.length) canonBody = canonBody.slice(0, limit)
  }

  const bhActual = createHash(hashAlg).update(canonBody, 'latin1').digest('base64')
  if (bhActual !== bhExpected) {
    // Headers alone - a `.msg` file, or only the header block pasted - say nothing about
    // the body: that is a message that cannot be checked, not one that was altered.
    if (options.bodyAvailable === false || !body.trim()) {
      return { status: 'unverified', detail: 'Message body not available' }
    }
    return { status: 'bodyMismatch', detail: `bh mismatch` }
  }

  if (!dnsTxtRecord) {
    return { status: 'keyMissing', detail: 'DKIM DNS key not found' }
  }
  const pubKey = publicKeyFromDkimDnsRecord(dnsTxtRecord)
  if (!pubKey) {
    return { status: 'keyMissing', detail: 'DKIM DNS key invalid or revoked' }
  }

  // RFC 6376 §5.4.2: consume matching headers bottom-up
  const consumed = new Set<number>()
  const signedHeaderLines: string[] = []
  for (const fieldName of hFields) {
    for (let i = headerLines.length - 1; i >= 0; i--) {
      if (consumed.has(i)) continue
      if (headerLines[i].name.toLowerCase() === fieldName) {
        consumed.add(i)
        signedHeaderLines.push(
          `${canonicalizeDkimHeaderLine(headerLines[i].rawLine, headerCanon)}\r\n`
        )
        break
      }
    }
  }

  // Find the matching DKIM-Signature header line itself (without trailing \r\n)
  const dkimHeaderEntry = headerLines.find(
    (h) =>
      /^(?:x-google-)?dkim-signature$/i.test(h.name) &&
      h.rawLine.replace(/\s+/g, '').includes(bSignature.slice(0, 16))
  ) ?? {
    name: 'DKIM-Signature',
    rawLine: `DKIM-Signature: ${sig.raw}`
  }

  const strippedDkimLine = canonicalizeDkimHeaderLine(
    stripDkimBTagValue(dkimHeaderEntry.rawLine),
    headerCanon
  )
  const signingInput = Buffer.from(`${signedHeaderLines.join('')}${strippedDkimLine}`, 'latin1')
  const sigBytes = Buffer.from(bSignature, 'base64')

  try {
    // RFC 8463 §3: Ed25519 signs the SHA-256 hash of the headers, not the headers themselves.
    const ok = algo.startsWith('ed25519')
      ? verify(null, createHash('sha256').update(signingInput).digest(), pubKey, sigBytes)
      : verify(hashAlg, signingInput, pubKey, sigBytes)
    return ok
      ? { status: 'verified', detail: algo }
      : { status: 'signatureInvalid', detail: 'Cryptographic signature mismatch' }
  } catch (err) {
    return {
      status: 'signatureInvalid',
      detail: err instanceof Error ? err.message : String(err)
    }
  }
}
