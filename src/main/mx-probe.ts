import { createHash, X509Certificate } from 'node:crypto'
import { connect as netConnect, type Socket } from 'node:net'
import { connect as tlsConnect, type DetailedPeerCertificate, type TLSSocket } from 'node:tls'
import { t } from '../shared/i18n'
import { evaluateMxProbe } from '../shared/transport'
import type { MtaStsPolicy, MxTlsCertInfo, MxTlsProbe, MxTlsProbeResult } from '../shared/types'
import { configureDnsEnvironment, isEmptyDnsError, resolveMxReliable } from './dns-env'
import { queryTlsaWithMeta, type TlsaRecord } from './dnswire'
import { formatNetworkError } from './network-error'
import { checkMtaSts } from './transport'

const SMTP_PORT = 25
/** Whole session per host: greeting delays of several seconds are normal on port 25. */
const HOST_TIMEOUT_MS = 15_000
const MAX_MX_HOSTS = 5
/** A reply larger than this is not an SMTP greeting or EHLO answer. */
const MAX_REPLY_BYTES = 64 * 1024
const DAY_MS = 86_400_000

export interface SmtpReply {
  code: number
  lines: string[]
}

/**
 * Split one complete SMTP reply off the front of `buffer` (RFC 5321 §4.2:
 * `250-text` continues, `250 text` ends). Returns null while the reply is incomplete.
 */
export function takeSmtpReply(buffer: string): { reply: SmtpReply; rest: string } | null {
  const lines: string[] = []
  let pos = 0
  for (;;) {
    const end = buffer.indexOf('\n', pos)
    if (end < 0) return null
    const line = buffer.slice(pos, end).replace(/\r$/, '')
    pos = end + 1
    const match = /^(\d{3})([ -]?)(.*)$/.exec(line)
    if (!match) throw new Error(`Unexpected SMTP reply: ${line.slice(0, 80)}`)
    lines.push(match[3])
    if (match[2] !== '-')
      return { reply: { code: Number(match[1]), lines }, rest: buffer.slice(pos) }
  }
}

/** True when the EHLO answer lists the STARTTLS extension. */
export function offersStartTls(reply: SmtpReply): boolean {
  return reply.lines.some((line) => /^STARTTLS(\s|$)/i.test(line))
}

/** Data a TLSA record is compared against: the whole certificate or its public key. */
function tlsaSelectorData(der: Buffer, selector: number): Buffer | null {
  if (selector === 0) return der
  if (selector !== 1) return null
  try {
    return new X509Certificate(der).publicKey.export({ type: 'spki', format: 'der' })
  } catch {
    return null
  }
}

/**
 * RFC 6698 match of one TLSA record against the presented chain (leaf first).
 * End-entity usages (1, 3) pin the leaf, trust-anchor usages (0, 2) any chain certificate.
 */
export function tlsaMatchesChain(record: TlsaRecord, chainDer: Buffer[]): boolean {
  const endEntity = record.usage === 1 || record.usage === 3
  if (!endEntity && record.usage !== 0 && record.usage !== 2) return false
  const wanted = record.data.toLowerCase()
  for (const der of endEntity ? chainDer.slice(0, 1) : chainDer) {
    const data = tlsaSelectorData(der, record.selector)
    if (!data) continue
    const value =
      record.matchingType === 0
        ? data.toString('hex')
        : record.matchingType === 1
          ? createHash('sha256').update(data).digest('hex')
          : record.matchingType === 2
            ? createHash('sha512').update(data).digest('hex')
            : null
    if (value === wanted) return true
  }
  return false
}

/** Leaf-first DER chain from Node's linked peer certificate; a root points at itself. */
function chainFromPeer(peer: DetailedPeerCertificate): Buffer[] {
  const chain: Buffer[] = []
  const seen = new Set<string>()
  let cur: DetailedPeerCertificate | undefined = peer
  while (cur?.raw && !seen.has(cur.fingerprint256) && chain.length < 10) {
    seen.add(cur.fingerprint256)
    chain.push(cur.raw)
    cur = cur.issuerCertificate
  }
  return chain
}

function nameFromDn(dn: string, fallback: string): string {
  const pick = (attr: string): string | null =>
    new RegExp(`(?:^|\\n)${attr}=(.+)`).exec(dn)?.[1]?.trim() || null
  return pick('CN') ?? pick('O') ?? fallback
}

/** Read validity, names and trust state of the presented leaf certificate. */
export function describeCertificate(
  leafDer: Buffer,
  host: string,
  verifyError: string | null,
  now = Date.now()
): MxTlsCertInfo {
  const cert = new X509Certificate(leafDer)
  const validTo = Date.parse(cert.validTo)
  const validFrom = Date.parse(cert.validFrom)
  const firstAltName = /DNS:([^,\s]+)/.exec(cert.subjectAltName ?? '')?.[1] ?? '—'
  // Name and expiry are reported on their own, so they do not count as an untrusted chain.
  const trusted =
    verifyError === null ||
    verifyError === 'ERR_TLS_CERT_ALTNAME_INVALID' ||
    verifyError === 'CERT_HAS_EXPIRED'
  return {
    subject: nameFromDn(cert.subject ?? '', firstAltName),
    issuer: nameFromDn(cert.issuer ?? '', '—'),
    validFrom: Number.isFinite(validFrom) ? new Date(validFrom).toISOString() : cert.validFrom,
    validTo: Number.isFinite(validTo) ? new Date(validTo).toISOString() : cert.validTo,
    daysLeft: Number.isFinite(validTo) ? Math.floor((validTo - now) / DAY_MS) : -1,
    hostMatch: cert.checkHost(host) !== undefined,
    trusted,
    ...(trusted || !verifyError ? {} : { trustError: verifyError })
  }
}

/** Collects socket data and hands out one SMTP reply at a time. */
function createReplyReader(socket: Socket): { read: () => Promise<SmtpReply>; detach: () => void } {
  let buffer = ''
  let failure: Error | null = null
  let waiter: { resolve: (reply: SmtpReply) => void; reject: (err: Error) => void } | null = null

  const deliver = (): void => {
    if (!waiter) return
    const pending = waiter
    try {
      const taken = takeSmtpReply(buffer)
      if (taken) {
        buffer = taken.rest
        waiter = null
        pending.resolve(taken.reply)
        return
      }
    } catch (err) {
      failure = err instanceof Error ? err : new Error(String(err))
    }
    if (failure) {
      waiter = null
      pending.reject(failure)
    }
  }
  const onData = (chunk: Buffer): void => {
    buffer += chunk.toString('latin1')
    if (buffer.length > MAX_REPLY_BYTES) failure = new Error('SMTP reply too large')
    deliver()
  }
  const onError = (err: Error): void => {
    failure ??= err
    deliver()
  }
  const onClose = (): void => {
    failure ??= new Error('Connection closed by server')
    deliver()
  }
  socket.on('data', onData)
  socket.on('error', onError)
  socket.on('close', onClose)
  return {
    read: () =>
      new Promise<SmtpReply>((resolve, reject) => {
        waiter = { resolve, reject }
        deliver()
      }),
    // The TLS layer takes over the socket; plaintext parsing must stop first.
    detach: () => {
      socket.off('data', onData)
      socket.off('close', onClose)
    }
  }
}

function replyText(reply: SmtpReply): string {
  return `${reply.code} ${reply.lines[0] ?? ''}`.trim().slice(0, 160)
}

/** `EHLO` argument: an address literal, since a desktop has no public host name. */
function ehloName(socket: Socket): string {
  const address = socket.localAddress?.replace(/^::ffff:/, '') ?? '127.0.0.1'
  return address.includes(':') ? `[IPv6:${address}]` : `[${address}]`
}

type ProbeFacts = Omit<MxTlsProbe, 'status' | 'reasons'>

/** One SMTP session up to the TLS handshake; never sends MAIL FROM. */
export async function smtpSession(
  host: string,
  preference: number,
  port = SMTP_PORT
): Promise<{
  facts: ProbeFacts
  chain: Buffer[]
}> {
  const facts: ProbeFacts = { host, preference, connected: false, starttls: null }
  let chain: Buffer[] = []
  const socket = netConnect({ host, port })
  let secure: TLSSocket | null = null
  const timer = setTimeout(() => {
    const err = Object.assign(new Error('Timed out'), { code: 'ETIMEDOUT' })
    ;(secure ?? socket).destroy(err)
  }, HOST_TIMEOUT_MS)

  try {
    const reader = createReplyReader(socket)
    await new Promise<void>((resolve, reject) => {
      socket.once('connect', resolve)
      socket.once('error', reject)
    })
    facts.connected = true
    if (socket.remoteAddress) facts.address = socket.remoteAddress

    const greeting = await reader.read()
    if (greeting.code !== 220) throw new Error(replyText(greeting))
    socket.write(`EHLO ${ehloName(socket)}\r\n`)
    const ehlo = await reader.read()
    if (ehlo.code !== 250) throw new Error(replyText(ehlo))
    facts.starttls = offersStartTls(ehlo)
    if (!facts.starttls) {
      socket.write('QUIT\r\n')
      return { facts, chain }
    }

    socket.write('STARTTLS\r\n')
    const ready = await reader.read()
    if (ready.code !== 220) {
      facts.error = replyText(ready)
      return { facts, chain }
    }
    reader.detach()

    try {
      // The certificate is judged below, so the handshake must not abort on it.
      const tlsSocket = tlsConnect({ socket, servername: host, rejectUnauthorized: false })
      secure = tlsSocket
      await new Promise<void>((resolve, reject) => {
        tlsSocket.once('secureConnect', resolve)
        tlsSocket.once('error', reject)
      })
      facts.tlsVersion = tlsSocket.getProtocol() ?? undefined
      facts.cipher = tlsSocket.getCipher()?.name
      const peer = tlsSocket.getPeerCertificate(true)
      if (peer?.raw) {
        chain = chainFromPeer(peer)
        const verifyError = tlsSocket.authorized ? null : String(tlsSocket.authorizationError)
        facts.cert = describeCertificate(peer.raw, host, verifyError)
      }
      tlsSocket.on('error', () => undefined)
      tlsSocket.write('QUIT\r\n')
    } catch (err) {
      facts.error = formatNetworkError(err)
    }
    return { facts, chain }
  } catch (err) {
    facts.error = formatNetworkError(err)
    return { facts, chain }
  } finally {
    clearTimeout(timer)
    socket.on('error', () => undefined)
    ;(secure ?? socket).destroy()
    socket.destroy()
  }
}

async function probeHost(
  host: string,
  preference: number,
  mtaStsMode: MtaStsPolicy['mode']
): Promise<MxTlsProbe> {
  const [{ facts, chain }, tlsa] = await Promise.all([
    smtpSession(host, preference),
    queryTlsaWithMeta(`_25._tcp.${host}`).catch(() => null)
  ])
  if (tlsa && tlsa.records.length > 0 && chain.length > 0) {
    facts.dane = {
      records: tlsa.records.length,
      matched: tlsa.records.some((record) => tlsaMatchesChain(record, chain)),
      dnssecValidated: tlsa.dnssecValidated
    }
  }
  return { ...facts, ...evaluateMxProbe(facts, mtaStsMode) }
}

/**
 * Connect to each MX host on port 25 and inspect what STARTTLS really delivers:
 * protocol, certificate, and whether it satisfies the published TLSA records and
 * MTA-STS policy. User-triggered only, because many networks block outbound port 25.
 */
export async function probeMxTls(domainRaw: string): Promise<MxTlsProbeResult> {
  configureDnsEnvironment()
  const domain = (domainRaw ?? '').trim().toLowerCase().replace(/\.$/, '')
  if (!domain || !/^[a-z0-9.-]+$/i.test(domain)) {
    throw new Error(t('main.invalidDomain'))
  }

  const [mtaSts, mx] = await Promise.all([
    checkMtaSts(domain),
    resolveMxReliable(domain).then(
      (list) => ({ list, error: undefined as string | undefined }),
      (err: unknown) => ({
        list: [] as Awaited<ReturnType<typeof resolveMxReliable>>,
        error: isEmptyDnsError(err) ? undefined : formatNetworkError(err)
      })
    )
  ])
  const mtaStsMode = mtaSts.policy?.mode ?? null
  const targets = mx.list
    .map((entry) => ({
      host: entry.exchange.toLowerCase().replace(/\.$/, ''),
      preference: entry.priority
    }))
    // A lone "." is a null MX (RFC 7505): the domain accepts no mail.
    .filter((entry) => /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(entry.host))
    .sort((a, b) => a.preference - b.preference || a.host.localeCompare(b.host))
    .slice(0, MAX_MX_HOSTS)

  const hosts = await Promise.all(
    targets.map((target) => probeHost(target.host, target.preference, mtaStsMode))
  )
  return {
    domain,
    mtaStsMode,
    hosts,
    unreachable: hosts.length > 0 && hosts.every((host) => !host.connected),
    checkedAt: new Date().toISOString(),
    ...(mx.error ? { error: mx.error } : {})
  }
}
