import { externalReportTargets, REPORT_AUTH_RECORD_VALUE } from './dmarc-report-auth'

export type DmarcPolicy = 'none' | 'quarantine' | 'reject'
type AlignmentMode = 'r' | 's'
/** `same` = omit `sp=` (inherits organizational policy). */
export type SubdomainPolicyOption = 'same' | DmarcPolicy
export type FailureOption = '0' | '1' | 'd' | 's'

export type DmarcBuilderStep = 'domain' | 'policy' | 'reporting' | 'result'

export const BUILDER_STEPS: DmarcBuilderStep[] = ['domain', 'policy', 'reporting', 'result']

export interface DmarcBuilderInput {
  domain: string
  policy: DmarcPolicy
  subdomainPolicy: SubdomainPolicyOption
  /** `same` = omit `np=` (only applies to non-existent subdomains, RFC 9989). */
  nonexistentSubdomainPolicy: SubdomainPolicyOption
  /**
   * 0–100; omitted from record when 100.
   * @deprecated Historical per RFC 9989 — use `testing` (`t=y`) for a test rollout stage instead.
   */
  pct: number
  /** `t=y`: ask receivers to still deliver failing mail while it is emitted (RFC 9989 testing mode). */
  testing: boolean
  /** `psd=y`: this record applies to a public suffix domain (RFC 9989 tree walk). */
  psd: boolean
  /** One or more report addresses (email or mailto:), comma/space separated. */
  rua: string
  ruf: string
  fo: FailureOption[]
  adkim: AlignmentMode
  aspf: AlignmentMode
}

interface DmarcTag {
  key: string
  value: string
}

interface DmarcRecordResult {
  domain: string
  host: string
  type: 'TXT'
  value: string
  tags: DmarcTag[]
  /** Translation keys for issues worth surfacing (e.g. use of the deprecated `pct=`). */
  warnings: string[]
  /**
   * TXT records the external report destinations have to publish before receivers
   * send them reports for this domain (RFC 7489 §7.1). Empty for own-domain addresses.
   */
  reportAuthRecords: Array<{ host: string; value: string }>
}

export const DEFAULT_BUILDER_INPUT: DmarcBuilderInput = {
  domain: '',
  policy: 'none',
  subdomainPolicy: 'same',
  nonexistentSubdomainPolicy: 'same',
  pct: 100,
  testing: false,
  psd: false,
  rua: '',
  ruf: '',
  fo: ['0'],
  adkim: 'r',
  aspf: 'r'
}

export function stepIndex(step: DmarcBuilderStep): number {
  return BUILDER_STEPS.indexOf(step)
}

/**
 * True for a TXT value that is a DMARC record. Receivers discard everything at `_dmarc.`
 * that does not begin with the version tag (RFC 7489 §6.6.3), wherever else it may hold it.
 */
export function isDmarcRecord(value: string): boolean {
  return /^\s*v\s*=\s*DMARC1\s*(;|$)/i.test(value)
}

export function normalizeDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.$/, '')
}

export function isValidDomain(raw: string): boolean {
  const domain = normalizeDomain(raw)
  return (
    Boolean(domain) &&
    /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(domain)
  )
}

/** Suggested mailbox for rua=/ruf= (same address for both). */
export function defaultDmarcMailbox(domain: string): string {
  const d = normalizeDomain(domain)
  return d ? `dmarc@${d}` : ''
}

function splitAddresses(raw: string): string[] {
  return [
    ...new Set(
      raw
        .split(/[,;\s]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    )
  ]
}

function normalizeMailto(raw: string): string {
  const value = raw.trim()
  if (!value) return ''
  if (/^(mailto|https?):/i.test(value)) return value
  return `mailto:${value}`
}

export function normalizePolicy(value: unknown): DmarcPolicy {
  return value === 'quarantine' || value === 'reject' ? value : 'none'
}

function normalizeAlignment(value: unknown): AlignmentMode {
  return value === 's' ? 's' : 'r'
}

/**
 * `pct=0` is a real setting - the policy applies to no message, the usual way of testing a
 * stricter policy before `t=y` existed - and must survive loading a record: raised to 1 it
 * would start quarantining mail. An empty or unreadable value is the default, 100.
 */
export function normalizePct(value: unknown): number {
  if (value == null || (typeof value === 'string' && !value.trim())) return 100
  const n = Math.round(Number(value))
  if (!Number.isFinite(n)) return 100
  return Math.min(100, Math.max(0, n))
}

export function normalizeFo(values: unknown): FailureOption[] {
  const allowed: FailureOption[] = ['0', '1', 'd', 's']
  const list = Array.isArray(values) ? values.map(String) : []
  const filtered = allowed.filter((v) => list.includes(v))
  return filtered.length > 0 ? filtered : ['0']
}

function normalizeTesting(value: unknown): boolean {
  return value === true || value === 'y'
}

function normalizePsd(value: unknown): boolean {
  return value === true || value === 'y'
}

/** Build the TXT record and structured tags. */
export function buildDmarcRecord(input: DmarcBuilderInput): DmarcRecordResult {
  const domain = normalizeDomain(input.domain)
  const tags: DmarcTag[] = [
    { key: 'v', value: 'DMARC1' },
    { key: 'p', value: normalizePolicy(input.policy) }
  ]

  if (input.subdomainPolicy !== 'same') {
    tags.push({ key: 'sp', value: normalizePolicy(input.subdomainPolicy) })
  }

  const np = input.nonexistentSubdomainPolicy ?? 'same'
  if (np !== 'same') {
    tags.push({ key: 'np', value: normalizePolicy(np) })
  }

  const warnings: string[] = []
  const pct = normalizePct(input.pct)
  if (pct < 100) {
    // RFC 9989: pct= is historical, kept for compatibility but should not drive new rollouts.
    tags.push({ key: 'pct', value: String(pct) })
    warnings.push('builder.warning.pctDeprecated')
  }

  const rua = splitAddresses(input.rua).map(normalizeMailto).filter(Boolean)
  if (rua.length > 0) {
    tags.push({ key: 'rua', value: rua.join(',') })
  }

  const ruf = splitAddresses(input.ruf).map(normalizeMailto).filter(Boolean)
  if (ruf.length > 0) {
    tags.push({ key: 'ruf', value: ruf.join(',') })
  }

  const fo = normalizeFo(input.fo)
  if (!(fo.length === 1 && fo[0] === '0')) {
    tags.push({ key: 'fo', value: fo.join(':') })
  }

  // Include alignment explicitly so the copied record is self-explanatory.
  tags.push({ key: 'adkim', value: normalizeAlignment(input.adkim) })
  tags.push({ key: 'aspf', value: normalizeAlignment(input.aspf) })

  if (normalizeTesting(input.testing)) {
    tags.push({ key: 't', value: 'y' })
  }
  if (normalizePsd(input.psd)) {
    tags.push({ key: 'psd', value: 'y' })
  }

  const value = tags.map((t) => `${t.key}=${t.value}`).join('; ')
  return {
    domain,
    host: domain ? `_dmarc.${domain}` : '_dmarc',
    type: 'TXT',
    value,
    tags,
    warnings,
    reportAuthRecords: externalReportTargets(domain, rua.join(','), ruf.join(',')).map(
      (target) => ({ host: target.queryName, value: REPORT_AUTH_RECORD_VALUE })
    )
  }
}

/** Prefill builder fields from an existing DMARC TXT record. */
export function parseDmarcRecord(record: string): Partial<DmarcBuilderInput> {
  const parts = record
    .split(';')
    .map((p) => p.trim())
    .filter(Boolean)
  const map = new Map<string, string>()
  for (const part of parts) {
    const eq = part.indexOf('=')
    if (eq <= 0) continue
    map.set(part.slice(0, eq).trim().toLowerCase(), part.slice(eq + 1).trim())
  }
  // Keyword values are case-insensitive (RFC 5234 literals): `p=Reject` is `p=reject`.
  const keyword = (key: string): string => (map.get(key) ?? '').toLowerCase()

  const out: Partial<DmarcBuilderInput> = {}
  if (map.has('p')) out.policy = normalizePolicy(keyword('p'))
  if (map.has('sp')) out.subdomainPolicy = normalizePolicy(keyword('sp'))
  else out.subdomainPolicy = 'same'
  if (map.has('np')) out.nonexistentSubdomainPolicy = normalizePolicy(keyword('np'))
  else out.nonexistentSubdomainPolicy = 'same'
  // Legacy tag (RFC 9989: historical) — still read for older records.
  if (map.has('pct')) out.pct = normalizePct(map.get('pct'))
  if (map.has('t')) out.testing = normalizeTesting(keyword('t'))
  if (map.has('psd')) out.psd = normalizePsd(keyword('psd'))
  if (map.has('rua')) {
    out.rua = map
      .get('rua')!
      .split(',')
      .map((s) => s.trim().replace(/^mailto:/i, ''))
      .join(', ')
  }
  if (map.has('ruf')) {
    out.ruf = map
      .get('ruf')!
      .split(',')
      .map((s) => s.trim().replace(/^mailto:/i, ''))
      .join(', ')
  }
  if (map.has('fo')) {
    out.fo = normalizeFo(
      keyword('fo')
        .split(/[:]/)
        .map((s) => s.trim())
    )
  }
  if (map.has('adkim')) out.adkim = normalizeAlignment(keyword('adkim'))
  if (map.has('aspf')) out.aspf = normalizeAlignment(keyword('aspf'))
  return out
}

export function validateBuilderStep(
  step: DmarcBuilderStep,
  input: DmarcBuilderInput
): string | null {
  if (step === 'domain' || step === 'result') {
    if (!isValidDomain(input.domain)) return 'builder.error.domain'
  }
  if (step === 'reporting' || step === 'result') {
    if (!splitAddresses(input.rua).length) return 'builder.error.rua'
  }
  const pct = Number(input.pct)
  if (!Number.isFinite(pct) || pct < 0 || pct > 100) return 'builder.error.pct'
  return null
}
