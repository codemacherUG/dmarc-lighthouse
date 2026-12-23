import { X509Certificate } from 'crypto'
import {
  bimiHost,
  BIMI_SVG_MAX_BYTES,
  DEFAULT_BIMI_SELECTOR,
  isValidBimiSelector,
  normalizeBimiHttpsUrl,
  normalizeBimiSelector,
  parseBimiRecord,
  validateBimiSvgContent
} from '../shared/bimi-builder'
import { isDmarcRecord } from '../shared/dmarc-builder'
import { externalReportTargets, isReportAuthRecord } from '../shared/dmarc-report-auth'
import type {
  BimiAuthorityValidation,
  BimiCheckResult,
  BimiSvgValidation,
  DkimSelectorCheck,
  DmarcReportAuthCheck,
  DnsCheckResult,
  DnssecCheckResult,
  GlobalSettings,
  DnsResolverInfo
} from '../shared/types'
import { t } from '../shared/i18n'
import { validateSpfRecordSyntax } from '../shared/spf-builder'
import {
  configureDnsEnvironment,
  createResolverForServers,
  isEmptyDnsError,
  resolve4Reliable,
  resolve6Reliable,
  resolveMxReliable,
  resolveNsReliable,
  resolveTxtReliable,
  withDnsTimeout
} from './dns-env'
import { rsaKeyFromDkimTag } from './dkim-verify'
import { encodeQuery } from './dnswire'
import { loadSettings } from './settings'
import { normalizeDkimSelector } from '../shared/dkim-selector'
import { lookupMxDnsbl } from './dnsbl'
import { appFetch } from './http'
import { readBodyCapped } from './http-body'

/** URLs come from the checked domain's DNS: never read more than this from them. */
const BIMI_FETCH_MAX_BYTES = 1024 * 1024
const BIMI_AUTHORITY_MAX_BYTES = 256 * 1024
/** A DNS message is at most 64 KB; the JSON form of one answer stays well below. */
const DOH_MAX_BYTES = 64 * 1024

async function readDohBody(response: Response): Promise<Buffer> {
  const { bytes, truncated } = await readBodyCapped(response, DOH_MAX_BYTES)
  if (truncated) throw new Error(t('dns.dnssecTooLarge'))
  return bytes
}

export { normalizeDkimSelector } from '../shared/dkim-selector'

function flattenTxt(records: string[][]): string[] {
  return records.map((parts) => parts.join(''))
}

interface DnssecDohResponse {
  Status?: number
  AD?: boolean
  Comment?: string
}

/** Maps a validating DoH response to the DNSSEC status shown by the DNS check. */
export function parseDnssecResponse(
  response: DnssecDohResponse,
  resolver: string
): DnssecCheckResult {
  if (response.Status === 0) {
    return { status: response.AD === true ? 'validated' : 'unsigned', resolver }
  }
  return {
    status: 'error',
    resolver,
    error: response.Comment || t('dns.dnssecStatus', { status: String(response.Status ?? '?') })
  }
}

export function parseDnssecWireResponse(response: Buffer, resolver: string): DnssecCheckResult {
  if (response.length < 4) {
    return { status: 'error', resolver, error: t('dns.dnssecShortResponse') }
  }
  const flags = response.readUInt16BE(2)
  const rcode = flags & 0x000f
  if (rcode !== 0)
    return { status: 'error', resolver, error: t('dns.dnssecStatus', { status: String(rcode) }) }
  return { status: flags & 0x0020 ? 'validated' : 'unsigned', resolver }
}

function dnssecResolverUrl(settings: GlobalSettings): URL {
  const preset = 'https://cloudflare-dns.com/dns-query'
  if (settings.dnssecResolver !== 'custom' || !settings.dnssecResolverUrl) return new URL(preset)
  return new URL(settings.dnssecResolverUrl)
}

export async function checkDnssec(
  domain: string,
  settings: GlobalSettings
): Promise<DnssecCheckResult> {
  const url = dnssecResolverUrl(settings)
  const resolver = url.hostname
  try {
    if (settings.dnssecResolver !== 'cloudflare') {
      const query = encodeQuery(domain, 6, Math.floor(Math.random() * 0xffff))
      const response = await withDnsTimeout(
        appFetch(url, {
          method: 'POST',
          headers: {
            accept: 'application/dns-message',
            'content-type': 'application/dns-message'
          },
          body: Uint8Array.from(query)
        }),
        5_000
      )
      if (!response.ok) {
        return {
          status: 'error',
          resolver,
          error: t('dns.dnssecHttp', { status: String(response.status) })
        }
      }
      return parseDnssecWireResponse(await readDohBody(response), resolver)
    }
    url.searchParams.set('name', domain)
    url.searchParams.set('type', 'SOA')
    url.searchParams.set('do', 'true')
    const response = await withDnsTimeout(
      appFetch(url, { headers: { accept: 'application/dns-json' } }),
      5_000
    )
    if (!response.ok) {
      return {
        status: 'error',
        resolver,
        error: t('dns.dnssecHttp', { status: String(response.status) })
      }
    }
    return parseDnssecResponse(
      JSON.parse((await readDohBody(response)).toString('utf8')) as DnssecDohResponse,
      resolver
    )
  } catch (err) {
    return { status: 'error', resolver, error: err instanceof Error ? err.message : String(err) }
  }
}

export function parseDmarcPolicy(records: string[]): {
  policy: string | null
  /** `sp=`: what subdomains without a record of their own get instead of `p=`. */
  subdomainPolicy: string | null
  rua: string | null
  ruf: string | null
  testing: boolean
  np: string | null
  psd: boolean
} {
  const joined = records.find(isDmarcRecord) ?? ''
  const policyMatch = joined.match(/(?:^|;)\s*p\s*=\s*([^;\s]+)/i)
  const spMatch = joined.match(/(?:^|;)\s*sp\s*=\s*([^;\s]+)/i)
  const ruaMatch = joined.match(/(?:^|;)\s*rua\s*=\s*([^;]+)/i)
  const rufMatch = joined.match(/(?:^|;)\s*ruf\s*=\s*([^;]+)/i)
  const tMatch = joined.match(/(?:^|;)\s*t\s*=\s*([^;\s]+)/i)
  const npMatch = joined.match(/(?:^|;)\s*np\s*=\s*([^;\s]+)/i)
  const psdMatch = joined.match(/(?:^|;)\s*psd\s*=\s*([^;\s]+)/i)
  return {
    policy: policyMatch?.[1]?.trim().toLowerCase() ?? null,
    subdomainPolicy: spMatch?.[1]?.trim().toLowerCase() ?? null,
    rua: ruaMatch?.[1]?.trim() ?? null,
    ruf: rufMatch?.[1]?.trim() ?? null,
    // RFC 9989: t=y marks a testing rollout stage.
    testing: (tMatch?.[1]?.trim() ?? '').toLowerCase() === 'y',
    np: npMatch?.[1]?.trim() ?? null,
    psd: (psdMatch?.[1]?.trim() ?? '').toLowerCase() === 'y'
  }
}

/**
 * Accept selector, `selector._domainkey`, or a full DKIM hostname.
 * Lookup always uses `{selector}._domainkey.{domain}`.
 */
/** Zones to try for NS, longest first. Stops before the TLD (single label). */
export function ancestorZones(domain: string): string[] {
  const labels = domain.toLowerCase().replace(/\.+$/, '').split('.').filter(Boolean)
  const zones: string[] = []
  for (let i = 0; i <= labels.length - 2; i++) {
    zones.push(labels.slice(i).join('.'))
  }
  return zones
}

async function resolveHostIps(host: string): Promise<string[]> {
  const settled = await Promise.allSettled([resolve4Reliable(host), resolve6Reliable(host)])
  const ips: string[] = []
  for (const item of settled) {
    if (item.status === 'fulfilled') ips.push(...item.value)
  }
  return ips
}

type AuthResolver = Pick<
  ReturnType<typeof createResolverForServers>,
  'resolveTxt' | 'resolveCname'
> &
  Partial<Pick<ReturnType<typeof createResolverForServers>, 'resolveMx'>>

interface AuthoritativeNs {
  zone: string
  names: string[]
  servers: string[]
}

/** Find NS for the domain or a parent zone, then resolve those names to IPs. */
async function findAuthoritativeNs(domain: string): Promise<AuthoritativeNs | null> {
  configureDnsEnvironment()
  for (const zone of ancestorZones(domain)) {
    try {
      const names = [
        ...new Set((await resolveNsReliable(zone)).map((n) => n.replace(/\.$/, '').toLowerCase()))
      ]
      if (names.length === 0) continue
      const servers: string[] = []
      for (const name of names) {
        for (const ip of await resolveHostIps(name)) {
          if (!servers.includes(ip)) servers.push(ip)
        }
        if (servers.length >= 6) break
      }
      if (servers.length > 0) return { zone, names, servers }
    } catch {
      // try parent zone
    }
  }
  return null
}

/**
 * True when a service label at or above `name` (`_dmarc`, `_domainkey`) is delegated to
 * other name servers. The domain's own server then answers "no data" with a referral,
 * which says nothing about the record.
 */
async function isServiceNameDelegated(name: string): Promise<boolean> {
  const labels = name.split('.')
  const last = labels.findLastIndex((label) => label.startsWith('_'))
  for (let i = 0; i <= last; i++) {
    try {
      if ((await resolveNsReliable(labels.slice(i).join('.'))).length > 0) return true
    } catch (err) {
      // Not known: let the recursive resolver decide, which reports an outage as such.
      if (!isEmptyDnsError(err)) return true
    }
  }
  return false
}

export async function resolveTxtRecords(
  name: string,
  auth: AuthResolver | null
): Promise<string[][]> {
  if (auth) {
    try {
      const records = await withDnsTimeout(auth.resolveTxt(name))
      if (records.length > 0) return records
    } catch (err) {
      if (!isEmptyDnsError(err)) return resolveTxtReliable(name)
    }

    // An authoritative server returns a CNAME but does not follow it into another zone.
    // Continue through a recursive resolver, which is required for providers such as M365.
    try {
      const aliases = await withDnsTimeout(auth.resolveCname(name))
      if (aliases[0]) return resolveTxtReliable(aliases[0])
    } catch (err) {
      if (!isEmptyDnsError(err)) return resolveTxtReliable(name)
    }
    return (await isServiceNameDelegated(name)) ? resolveTxtReliable(name) : []
  }
  return resolveTxtReliable(name)
}

/** Resolve and normalize MX records, preferring the domain's authoritative nameserver. */
export async function resolveMxRecords(
  domain: string,
  auth: AuthResolver | null
): Promise<Array<{ exchange: string; priority: number }>> {
  let records: Array<{ exchange: string; priority: number }>
  try {
    records =
      auth?.resolveMx != null
        ? await withDnsTimeout(auth.resolveMx(domain))
        : await resolveMxReliable(domain)
  } catch (err) {
    if (isEmptyDnsError(err)) return []
    if (!auth) throw err
    records = await resolveMxReliable(domain)
  }
  return records
    .map(({ exchange, priority }) => ({
      exchange: exchange.toLowerCase().replace(/\.$/, ''),
      priority
    }))
    .filter(({ exchange }) => Boolean(exchange))
    .sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange))
}

/**
 * RFC 9989 policy discovery: try `_dmarc.{domain}` first, then walk up the ancestor
 * zones until a record is found. `treeWalked` is true once we leave the exact domain.
 */
export async function discoverDmarcRecords(
  domain: string,
  auth: AuthResolver | null
): Promise<{ zone: string; records: string[]; treeWalked: boolean; error?: string }> {
  for (const [index, zone] of ancestorZones(domain).entries()) {
    try {
      // Other TXT values at the name (a stray SPF record, a verification token) are no
      // DMARC records; listed first they would otherwise be read as the policy.
      const records = flattenTxt(await resolveTxtRecords(`_dmarc.${zone}`, auth)).filter(
        isDmarcRecord
      )
      if (records.length > 0) {
        return { zone, records, treeWalked: index > 0 }
      }
    } catch (err) {
      if (isEmptyDnsError(err)) continue
      // This name could not be read. A record further up must not stand in for it: one
      // at this name would take precedence, and nobody knows whether there is one.
      return {
        zone: domain,
        records: [],
        treeWalked: false,
        error: err instanceof Error ? err.message : String(err)
      }
    }
  }
  return { zone: domain, records: [], treeWalked: false }
}

/**
 * RFC 7489 §7.1: ask each external report destination whether it accepts reports
 * for `policyDomain`. The destination's zone is foreign, so this uses the recursive
 * resolver; a wildcard `*._report._dmarc` answers like any other name.
 */
export async function checkReportAuthorization(
  policyDomain: string,
  rua: string | null,
  ruf: string | null
): Promise<DmarcReportAuthCheck[]> {
  return Promise.all(
    externalReportTargets(policyDomain, rua, ruf).map(async (target) => {
      try {
        const records = flattenTxt(await resolveTxtReliable(target.queryName))
        const record = records.find(isReportAuthRecord)
        return { ...target, authorized: Boolean(record), ...(record ? { record } : {}) }
      } catch (err) {
        if (isEmptyDnsError(err)) return { ...target, authorized: false }
        return {
          ...target,
          authorized: null,
          error: err instanceof Error ? err.message : String(err)
        }
      }
    })
  )
}

interface ParsedDkimKeyInfo {
  found: boolean
  revoked: boolean
  /** The `p=` value is no usable public key. */
  invalidKey?: boolean
  keyType: string
  keyBits: number | null
  weakKey: boolean
  testing: boolean
}

/**
 * Inspect a DKIM DNS TXT record (`v=DKIM1; k=rsa; p=...; t=y`).
 * An empty `p=` tag revokes the selector per RFC 6376 §3.6.1 (`found: false`, `revoked: true`).
 */
export function inspectDkimRecord(record: string | null | undefined): ParsedDkimKeyInfo {
  if (!record || !record.trim()) {
    return {
      found: false,
      revoked: false,
      keyType: 'rsa',
      keyBits: null,
      weakKey: false,
      testing: false
    }
  }
  const tags = new Map<string, string>()
  for (const part of record.split(';')) {
    const eq = part.indexOf('=')
    if (eq <= 0) continue
    const key = part.slice(0, eq).trim().toLowerCase()
    const val = part.slice(eq + 1).trim()
    if (key) tags.set(key, val)
  }

  const keyType = (tags.get('k') || 'rsa').toLowerCase()
  const tFlags = (tags.get('t') || '')
    .toLowerCase()
    .split(':')
    .map((s) => s.trim())
  const testing = tFlags.includes('y')
  const pRaw = (tags.get('p') ?? '').replace(/\s+/g, '')

  if (!pRaw) {
    return {
      found: false,
      revoked: tags.has('p'),
      keyType,
      keyBits: null,
      weakKey: false,
      testing
    }
  }

  let keyBits: number | null = null
  if (keyType === 'ed25519') {
    if (Buffer.from(pRaw, 'base64').length === 32) keyBits = 256
  } else if (keyType === 'rsa') {
    keyBits = rsaKeyFromDkimTag(pRaw)?.asymmetricKeyDetails?.modulusLength ?? null
  }
  // A key no receiver can read (cut off, mistyped, unknown type) verifies nothing: every
  // signature made with this selector fails, as if the record were missing.
  if (keyBits == null) {
    return {
      found: false,
      revoked: false,
      invalidKey: true,
      keyType,
      keyBits: null,
      weakKey: false,
      testing
    }
  }

  return {
    found: true,
    revoked: false,
    keyType,
    keyBits,
    weakKey: keyType === 'rsa' && keyBits <= 1024,
    testing
  }
}

async function checkDkimSelector(
  domain: string,
  selector: string,
  auth: AuthResolver | null
): Promise<DkimSelectorCheck> {
  try {
    const txt = flattenTxt(await resolveTxtRecords(`${selector}._domainkey.${domain}`, auth))
    const record = txt.find((r) => /v\s*=\s*DKIM1/i.test(r) || /(?:^|;)\s*p\s*=/i.test(r)) ?? null
    if (!record) {
      return { selector, found: false, record: null }
    }
    const info = inspectDkimRecord(record)
    return {
      selector,
      found: info.found,
      record,
      revoked: info.revoked,
      ...(info.invalidKey ? { invalidKey: true } : {}),
      keyType: info.keyType,
      keyBits: info.keyBits,
      weakKey: info.weakKey,
      testing: info.testing
    }
  } catch (err) {
    // No such name is an answer (the selector is missing), not a failed lookup.
    if (isEmptyDnsError(err)) return { selector, found: false, record: null }
    return {
      selector,
      found: false,
      record: null,
      error: err instanceof Error ? err.message : String(err)
    }
  }
}

const BIMI_FETCH_TIMEOUT_MS = 5000

function parseBimiAuthorityPem(pemText: string, now = Date.now()): BimiAuthorityValidation {
  const match =
    /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/.exec(pemText)?.[0] ?? null
  if (!match) {
    return { ok: false, error: t('bimi.error.noPem') }
  }
  try {
    const cert = new X509Certificate(match)
    const validToMs = Date.parse(cert.validTo)
    const validFromMs = Date.parse(cert.validFrom)
    const expired =
      (Number.isFinite(validToMs) && validToMs < now) ||
      (Number.isFinite(validFromMs) && validFromMs > now)
    const validToIso = Number.isFinite(validToMs) ? new Date(validToMs).toISOString() : cert.validTo
    return {
      ok: !expired,
      subject: cert.subject || null,
      issuer: cert.issuer || null,
      validTo: validToIso,
      expired,
      ...(expired ? { error: t('bimi.error.certExpired') } : {})
    }
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) }
  }
}

export async function validateBimiSvgUrl(
  locationRaw: string | null
): Promise<BimiSvgValidation | null> {
  if (!locationRaw) return null
  const url = normalizeBimiHttpsUrl(locationRaw)
  if (!url) return { ok: false, error: t('bimi.error.invalidUrl') }
  try {
    const res = await appFetch(url, {
      signal: AbortSignal.timeout(BIMI_FETCH_TIMEOUT_MS),
      headers: { accept: 'image/svg+xml, text/xml, */*' }
    })
    if (!res.ok) return { ok: false, error: `HTTP ${res.status}` }
    // Read a bit past the BIMI limit so an oversized logo still reports its real size.
    const { bytes: buf, truncated } = await readBodyCapped(res, BIMI_FETCH_MAX_BYTES)
    if (truncated) return validateBimiSvgContent('', BIMI_FETCH_MAX_BYTES + 1)
    if (buf.byteLength > BIMI_SVG_MAX_BYTES) {
      return validateBimiSvgContent('', buf.byteLength)
    }
    return validateBimiSvgContent(buf.toString('utf8'), buf.byteLength)
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) }
  }
}

export async function validateBimiAuthorityUrl(
  authorityRaw: string | null
): Promise<BimiAuthorityValidation | null> {
  const trimmed = (authorityRaw ?? '').trim()
  if (!trimmed || trimmed.toLowerCase() === 'self') return null
  const url = normalizeBimiHttpsUrl(trimmed)
  if (!url) return { ok: false, error: t('bimi.error.invalidUrl') }
  try {
    const res = await appFetch(url, {
      signal: AbortSignal.timeout(BIMI_FETCH_TIMEOUT_MS),
      headers: { accept: 'application/x-pem-file, text/plain, */*' }
    })
    if (!res.ok) return { ok: false, error: `HTTP ${res.status}` }
    const { bytes, truncated } = await readBodyCapped(res, BIMI_AUTHORITY_MAX_BYTES)
    if (truncated) return { ok: false, error: t('bimi.error.certTooLarge') }
    return parseBimiAuthorityPem(bytes.toString('utf8'))
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) }
  }
}

async function lookupBimi(
  domain: string,
  selector: string,
  auth: AuthResolver | null
): Promise<BimiCheckResult> {
  const host = bimiHost(domain, selector)
  const empty: BimiCheckResult = {
    domain,
    selector,
    host,
    found: false,
    records: [],
    location: null,
    authority: null
  }
  try {
    const records = flattenTxt(await resolveTxtRecords(host, auth))
    const parsed =
      records.map(parseBimiRecord).find((r) => r.found) ?? parseBimiRecord(records[0] ?? '')
    if (!parsed.found) {
      return { ...empty, records }
    }
    const [svgValidation, authorityValidation] = await Promise.all([
      validateBimiSvgUrl(parsed.location),
      validateBimiAuthorityUrl(parsed.authority)
    ])
    return {
      ...empty,
      found: true,
      records,
      location: parsed.location,
      authority: parsed.authority,
      ...(svgValidation ? { svgValidation } : {}),
      ...(authorityValidation ? { authorityValidation } : {})
    }
  } catch (err) {
    if (isEmptyDnsError(err)) return empty
    return { ...empty, error: err instanceof Error ? err.message : String(err) }
  }
}

export async function checkDomainDns(
  domainRaw: string,
  selectorsRaw: string[] = []
): Promise<DnsCheckResult> {
  configureDnsEnvironment()
  const domain = domainRaw.trim().toLowerCase().replace(/\.$/, '')
  if (!domain || !/^[a-z0-9.-]+$/i.test(domain)) {
    throw new Error(t('main.invalidDomain'))
  }

  const selectors = [
    ...new Set(
      (selectorsRaw ?? []).map(normalizeDkimSelector).filter((s): s is string => Boolean(s))
    )
  ].slice(0, 10)

  const authNs = await findAuthoritativeNs(domain)
  let auth: AuthResolver | null = null
  const resolver: DnsResolverInfo = authNs
    ? { mode: 'authoritative', zone: authNs.zone, nameservers: authNs.names }
    : { mode: 'recursive', zone: null, nameservers: [] }
  if (authNs) {
    auth = createResolverForServers(authNs.servers)
  }

  const checkedAt = new Date().toISOString()
  const result: DnsCheckResult = {
    domain,
    dmarc: { found: false, records: [], policy: null, rua: null, ruf: null },
    spf: { found: false, records: [] },
    mx: { records: [] },
    dkim: { selectors: [] },
    resolver,
    checkedAt
  }

  // Set once a resolver error (not "no such record") kept the DMARC or SPF record from
  // being read: the sign of being offline. A single DKIM selector that fails to resolve
  // (a broken CNAME target) is a finding about that selector and carries its own `error`.
  let lookupFailed = false
  try {
    const discovered = await discoverDmarcRecords(domain, auth)
    result.dmarc.records = discovered.records
    result.dmarc.found = discovered.records.length > 0
    if (discovered.records.length > 1) result.dmarc.multipleRecords = true
    result.dmarc.host = `_dmarc.${discovered.zone}`
    result.dmarc.treeWalked = discovered.treeWalked
    const parsed = parseDmarcPolicy(discovered.records)
    // A record found further up applies through its `sp=` when it has one.
    result.dmarc.policy =
      discovered.treeWalked && parsed.subdomainPolicy ? parsed.subdomainPolicy : parsed.policy
    result.dmarc.rua = parsed.rua
    result.dmarc.ruf = parsed.ruf
    result.dmarc.testing = parsed.testing
    result.dmarc.np = parsed.np
    result.dmarc.psd = parsed.psd
    if (discovered.error && !result.dmarc.found) {
      result.dmarc.error = discovered.error
      lookupFailed = true
    }
    if (result.dmarc.found) {
      result.dmarc.reportAuth = await checkReportAuthorization(
        discovered.zone,
        parsed.rua,
        parsed.ruf
      )
    }
  } catch (err) {
    result.dmarc.error = err instanceof Error ? err.message : String(err)
    if (!result.dmarc.found && !isEmptyDnsError(err)) lookupFailed = true
  }

  try {
    const txt = flattenTxt(await resolveTxtRecords(domain, auth))
    const spf = txt.filter((r) => /v\s*=\s*spf1/i.test(r))
    result.spf.records = spf
    result.spf.found = spf.length > 0
    if (spf.length > 1) {
      result.spf.multipleRecords = true
    }
    const syntaxErrors = [...new Set(spf.flatMap((r) => validateSpfRecordSyntax(r)))]
    if (syntaxErrors.length > 0) {
      result.spf.syntaxErrors = syntaxErrors
    }
  } catch (err) {
    result.spf.error = err instanceof Error ? err.message : String(err)
    if (!isEmptyDnsError(err)) lookupFailed = true
  }

  const settings = loadSettings().global
  const [dkimSelectors, bimi, dnssec, mx] = await Promise.all([
    Promise.all(selectors.map((sel) => checkDkimSelector(domain, sel, auth))),
    lookupBimi(domain, DEFAULT_BIMI_SELECTOR, auth),
    settings.dnssecEnabled ? checkDnssec(domain, settings) : undefined,
    resolveMxRecords(domain, auth)
      .then(async (records) => ({
        records,
        ...(settings.dnsblEnabled !== false ? { blacklist: await lookupMxDnsbl(records) } : {})
      }))
      .catch((err: unknown) =>
        isEmptyDnsError(err)
          ? {
              records: [],
              ...(settings.dnsblEnabled !== false ? { blacklist: [] } : {})
            }
          : { records: [], error: err instanceof Error ? err.message : String(err) }
      )
  ])
  result.dkim.selectors = dkimSelectors
  result.bimi = bimi
  result.mx = mx
  if (dnssec) result.dnssec = dnssec
  if (lookupFailed) result.lookupFailed = true

  return result
}

export async function checkBimiDns(
  domainRaw: string,
  selectorRaw = DEFAULT_BIMI_SELECTOR
): Promise<BimiCheckResult> {
  configureDnsEnvironment()
  const domain = domainRaw.trim().toLowerCase().replace(/\.$/, '')
  if (!domain || !/^[a-z0-9.-]+$/i.test(domain)) {
    throw new Error(t('main.invalidDomain'))
  }
  const selector = isValidBimiSelector(selectorRaw)
    ? normalizeBimiSelector(selectorRaw)
    : DEFAULT_BIMI_SELECTOR

  const authNs = await findAuthoritativeNs(domain)
  let auth: AuthResolver | null = null
  if (authNs) {
    auth = createResolverForServers(authNs.servers)
  }

  return lookupBimi(domain, selector, auth)
}
