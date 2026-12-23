import { isValidDomain, normalizeDomain } from './dmarc-builder'
import { normalizeAuthorizedSenderEntry } from './ipcidr'

export type SpfAllQualifier = '-all' | '~all' | '?all' | '+all'
/**
 * `none` = the record has no `all` term because it ends in `redirect=`: next to an `all`
 * the redirect would be ignored (RFC 7208 §6.1).
 */
export type SpfAllOption = SpfAllQualifier | 'none'
export type SpfBuilderStep = 'domain' | 'mechanisms' | 'result'

export const SPF_BUILDER_STEPS: SpfBuilderStep[] = ['domain', 'mechanisms', 'result']

export interface SpfBuilderInput {
  domain: string
  /** include: hostnames (without include: prefix). */
  includes: string[]
  /** ip4: values (IP or CIDR). */
  ip4: string[]
  /** ip6: values (IP or CIDR). */
  ip6: string[]
  useA: boolean
  useMx: boolean
  /**
   * Terms the form has no field for, written into the record as they are: `a:host`,
   * `mx:host`, `exists:`, `ptr`, `redirect=`, `exp=`, macros and mechanisms with a
   * qualifier such as `-ip4:…`. A record loaded from DNS keeps them here; dropped or turned
   * into a plain `a`/`ip4:` they would change who may send for the domain.
   */
  other?: string[]
  all: SpfAllOption
  /** The record the fields were loaded from; its terms keep their order. */
  template?: string | null
}

interface SpfTerm {
  key: string
  value: string
}

interface SpfRecordResult {
  domain: string
  host: string
  type: 'TXT'
  value: string
  terms: SpfTerm[]
}

export const DEFAULT_SPF_BUILDER_INPUT: SpfBuilderInput = {
  domain: '',
  includes: [],
  ip4: [],
  ip6: [],
  useA: false,
  useMx: false,
  other: [],
  all: '-all'
}

export function spfStepIndex(step: SpfBuilderStep): number {
  return SPF_BUILDER_STEPS.indexOf(step)
}

function splitLines(raw: string): string[] {
  return [
    ...new Set(
      raw
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    )
  ]
}

/** Hostnames allowed in include:/a:/mx: (may contain underscores). */
function isSpfDnsName(value: string): boolean {
  const v = value.trim().toLowerCase().replace(/\.$/, '')
  return Boolean(v) && /^[a-z0-9_]([a-z0-9._-]*[a-z0-9_])?$/i.test(v)
}

/** Validates an RFC 7208 `<domain-spec>` (DNS hostname or hostname with SPF macros). */
function isValidSpfDomainSpec(value: string): boolean {
  const v = value.trim().replace(/\.$/, '')
  if (!v) return false
  const macroReplaced = v.replace(/%(?:\{[slodiphcrtv][0-9]*r?[.\-+,/_=]*\}|%|-|_)/gi, 'a')
  if (macroReplaced.includes('%')) return false
  return isSpfDnsName(macroReplaced)
}

function isValidSpfDualCidr(value: string): boolean {
  const m = /^(?:\/(\d{1,2}))?(?:\/\/(\d{1,3}))?$/.exec(value.trim())
  if (!m || (!m[1] && !m[2])) return false
  if (m[1] !== undefined) {
    const v4 = Number(m[1])
    if (!Number.isInteger(v4) || v4 < 0 || v4 > 32) return false
  }
  if (m[2] !== undefined) {
    const v6 = Number(m[2])
    if (!Number.isInteger(v6) || v6 < 0 || v6 > 128) return false
  }
  return true
}

/**
 * True for a TXT value that is an SPF record: it begins with the version `v=spf1`, followed
 * by a blank or nothing (RFC 7208 §4.5). `v=spf10`, `spf2.0/…` or a text that only mentions
 * `v=spf1` are other records.
 */
export function isSpfRecord(value: string): boolean {
  return /^\s*v=spf1(?:\s|$)/i.test(value)
}

/**
 * Check whether a single token from a `v=spf1` record is syntactically valid per RFC 7208.
 * Bare hostnames (e.g. `mail.example.org` without `a:` or `include:`) or malformed mechanisms
 * cause an immediate `permerror` on strict receivers.
 */
export function isValidSpfTerm(rawTerm: string): boolean {
  const trimmed = rawTerm.trim()
  if (!trimmed || /^v\s*=\s*spf1$/i.test(trimmed)) return true

  const hasQualifier = /^[+\-~?]/.test(trimmed)
  const term = hasQualifier ? trimmed.slice(1) : trimmed
  if (!term) return false

  const eqIdx = term.indexOf('=')
  const colonIdx = term.indexOf(':')
  if (eqIdx > 0 && (colonIdx === -1 || eqIdx < colonIdx)) {
    if (hasQualifier) return false
    const name = term.slice(0, eqIdx).toLowerCase()
    const val = term.slice(eqIdx + 1)
    if (!/^[a-z][a-z0-9_.-]*$/i.test(name)) return false
    if (name === 'redirect' || name === 'exp') return isValidSpfDomainSpec(val)
    return val.length > 0
  }

  const lower = term.toLowerCase()
  if (lower === 'all' || lower === 'ptr' || lower === 'a' || lower === 'mx') return true
  if (lower.startsWith('include:')) return isValidSpfDomainSpec(term.slice(8))
  if (lower.startsWith('exists:')) return isValidSpfDomainSpec(term.slice(7))
  if (lower.startsWith('ptr:')) return isValidSpfDomainSpec(term.slice(4))

  if (lower.startsWith('a:') || lower.startsWith('mx:')) {
    const rest = term.slice(lower.startsWith('mx:') ? 3 : 2)
    const slashIdx = rest.indexOf('/')
    if (slashIdx === -1) return isValidSpfDomainSpec(rest)
    return isValidSpfDomainSpec(rest.slice(0, slashIdx)) && isValidSpfDualCidr(rest.slice(slashIdx))
  }

  if (lower.startsWith('a/') || lower.startsWith('mx/')) {
    const rest = term.slice(lower.startsWith('mx/') ? 2 : 1)
    return isValidSpfDualCidr(rest)
  }

  if (lower.startsWith('ip4:')) {
    const val = term.slice(4).trim()
    if (!val || val.includes(':')) return false
    return normalizeAuthorizedSenderEntry(val.includes('/') ? val : `${val}/32`) !== null
  }

  if (lower.startsWith('ip6:')) {
    const val = term.slice(4).trim()
    if (!val || !val.includes(':')) return false
    return normalizeAuthorizedSenderEntry(val.includes('/') ? val : `${val}/128`) !== null
  }

  return false
}

/**
 * Return all syntactically invalid tokens in a `v=spf1` record per RFC 7208 §4.6.1.
 * Empty array means the record syntax is valid.
 */
export function validateSpfRecordSyntax(record: string): string[] {
  const invalid: string[] = []
  for (const raw of record
    .trim()
    .split(/\s+/)
    .map((t) => t.trim())
    .filter(Boolean)) {
    if (/^v\s*=\s*spf1$/i.test(raw)) continue
    if (!isValidSpfTerm(raw)) invalid.push(raw)
  }
  return invalid
}

export function normalizeSpfAll(value: unknown): SpfAllOption {
  if (value === '~all' || value === '?all' || value === '+all' || value === '-all') return value
  return value === 'none' ? 'none' : '-all'
}

/** True for `name=value`, the form of `redirect=`, `exp=` and unknown modifiers. */
function isSpfModifier(term: string): boolean {
  return /^[a-z][a-z0-9_.-]*=/i.test(term)
}

function isRedirect(term: string): boolean {
  return /^redirect=/i.test(term)
}

/** Terms of the "other" field: split at whitespace, without a version or an `all` term. */
function normalizeOtherTerms(terms: readonly string[] | undefined): string[] {
  return (terms ?? [])
    .flatMap((term) => term.trim().split(/\s+/))
    .filter((term) => term && !/^v=spf1$/i.test(term) && !/^[+\-~?]?all$/i.test(term))
}

function stripIpPrefix(raw: string, kind: 'ip4' | 'ip6'): string {
  const s = raw.trim()
  const re = kind === 'ip4' ? /^ip4:/i : /^ip6:/i
  return s.replace(re, '').trim()
}

function stripInclude(raw: string): string {
  return raw
    .trim()
    .replace(/^include:/i, '')
    .toLowerCase()
    .replace(/\.$/, '')
}

function normalizeSpfBuilderInput(input: SpfBuilderInput): SpfBuilderInput {
  return {
    domain: normalizeDomain(input.domain),
    includes: input.includes.map(stripInclude).filter(isSpfDnsName),
    ip4: input.ip4.map((v) => stripIpPrefix(v, 'ip4')).filter(Boolean),
    ip6: input.ip6.map((v) => stripIpPrefix(v, 'ip6')).filter(Boolean),
    useA: Boolean(input.useA),
    useMx: Boolean(input.useMx),
    other: normalizeOtherTerms(input.other),
    all: normalizeSpfAll(input.all)
  }
}

function spfTermText(term: SpfTerm): string {
  if (term.key === 'v') return `v=${term.value}`
  if (term.key === 'all' || term.key === 'other') return term.value
  return term.key === 'a' || term.key === 'mx' ? term.key : `${term.key}:${term.value}`
}

/** Build a v=spf1 TXT record from structured fields. */
export function buildSpfRecord(input: SpfBuilderInput): SpfRecordResult {
  const norm = normalizeSpfBuilderInput(input)
  const terms: SpfTerm[] = [{ key: 'v', value: 'spf1' }]
  const other = norm.other ?? []

  for (const term of other) {
    if (!isSpfModifier(term)) terms.push({ key: 'other', value: term })
  }
  for (const inc of norm.includes) {
    terms.push({ key: 'include', value: inc })
  }
  for (const ip of norm.ip4) {
    terms.push({ key: 'ip4', value: ip })
  }
  for (const ip of norm.ip6) {
    terms.push({ key: 'ip6', value: ip })
  }
  if (norm.useA) terms.push({ key: 'a', value: '' })
  if (norm.useMx) terms.push({ key: 'mx', value: '' })

  // Mechanisms are tried from left to right, so the order of a loaded record is part of its
  // meaning: `ip4:192.0.2.10 -ip4:192.0.2.0/24` lets one address of the network pass, the
  // other way round none. Of the terms added here those with a qualifier go first (behind
  // a mechanism that already matches they would have no effect), the others last.
  const order = new Map<string, number>()
  for (const term of normalizeSpfMechanisms(input.template ?? '')) {
    if (!order.has(term)) order.set(term, order.size)
  }
  const rank = (term: SpfTerm): number =>
    term.key === 'v'
      ? -2
      : (order.get(normalizeSpfTerm(spfTermText(term))) ??
        (term.key === 'other' ? -1 : Number.POSITIVE_INFINITY))
  const ranked = terms.map((term) => ({ term, rank: rank(term) }))
  ranked.sort((a, b) => (a.rank === b.rank ? 0 : a.rank - b.rank))
  terms.splice(0, terms.length, ...ranked.map(({ term }) => term))

  if (norm.all !== 'none') terms.push({ key: 'all', value: norm.all })
  // Modifiers apply wherever they stand; by convention they close the record.
  for (const term of other) {
    if (isSpfModifier(term)) terms.push({ key: 'other', value: term })
  }

  const parts = terms.map(spfTermText)

  return {
    domain: norm.domain,
    host: '@',
    type: 'TXT',
    value: parts.join(' '),
    terms
  }
}

/**
 * Prefill builder fields from an existing SPF TXT record. Every term ends up somewhere:
 * what the form has no field for goes to `other` unchanged, so that the record built from
 * the fields authorises the same senders as the one that was read. Only mechanisms behind
 * an `all` are left out: receivers never get to them.
 */
export function parseSpfRecord(record: string): Partial<SpfBuilderInput> {
  const tokens = record
    .trim()
    .split(/\s+/)
    .map((t) => t.trim())
    .filter(Boolean)

  const includes: string[] = []
  const ip4: string[] = []
  const ip6: string[] = []
  const other: string[] = []
  let useA = false
  let useMx = false
  let all: SpfAllOption | null = null

  for (const raw of tokens) {
    if (/^v\s*=\s*spf1$/i.test(raw)) continue
    const lowerRaw = raw.toLowerCase()
    if (all !== null && !isSpfModifier(raw)) continue

    if (lowerRaw === '-all' || lowerRaw === '~all' || lowerRaw === '?all') {
      all = lowerRaw
      continue
    }
    if (lowerRaw === 'all' || lowerRaw === '+all') {
      all = '+all'
      continue
    }
    // A qualifier other than the default `+` turns a match into fail, softfail or neutral.
    if (/^[-~?]/.test(raw)) {
      other.push(raw)
      continue
    }
    const term = raw.startsWith('+') ? raw.slice(1) : raw
    const lower = term.toLowerCase()

    if (lower.startsWith('include:') && isSpfDnsName(term.slice(8))) {
      includes.push(stripInclude(term))
    } else if (lower.startsWith('ip4:') && stripIpPrefix(term, 'ip4')) {
      ip4.push(stripIpPrefix(term, 'ip4'))
    } else if (lower.startsWith('ip6:') && stripIpPrefix(term, 'ip6')) {
      ip6.push(stripIpPrefix(term, 'ip6'))
    } else if (lower === 'a') {
      useA = true
    } else if (lower === 'mx') {
      useMx = true
    } else {
      // `a:host`, `mx:host`, `a/24`, `exists:`, `ptr`, modifiers, includes with macros.
      other.push(term)
    }
  }

  // Without `all` a record ends in its redirect, or else in a neutral result.
  if (all === null) all = other.some(isRedirect) ? 'none' : '?all'
  return { includes, ip4, ip6, useA, useMx, other, all }
}

export function linesToList(raw: string): string[] {
  return splitLines(raw)
}

/** Terms of the "other" field as typed: one per line or separated by blanks. */
export function termsToList(raw: string): string[] {
  return normalizeOtherTerms([raw])
}

export function listToLines(list: readonly string[]): string {
  return list.join('\n')
}

/** One term in a comparable form: without the default `+`, names in lower case. */
function normalizeSpfTerm(raw: string): string {
  const lower = raw.toLowerCase()
  if (lower === 'all' || lower === '+all') return '+all'
  const term = lower.startsWith('+') ? lower.slice(1) : lower
  return term.startsWith('include:') ? `include:${stripInclude(term)}` : term
}

/** Terms of a record in their order; mechanisms behind `all` never count and are dropped. */
function normalizeSpfMechanisms(record: string): string[] {
  const out: string[] = []
  let ended = false
  for (const raw of record.trim().split(/\s+/).filter(Boolean)) {
    if (/^v\s*=\s*spf1$/i.test(raw)) continue
    if (ended && !isSpfModifier(raw)) continue
    if (/^[+\-~?]?all$/i.test(raw)) ended = true
    out.push(normalizeSpfTerm(raw))
  }
  return out
}

/**
 * True when two SPF records mean the same: whitespace, `+` and the place of modifiers do
 * not matter. The order of mechanisms does as soon as one has a qualifier of its own.
 */
export function spfRecordsEquivalent(a: string, b: string): boolean {
  const canonical = (record: string): string => {
    const terms = normalizeSpfMechanisms(record)
    const modifiers = terms.filter(isSpfModifier).sort()
    const mechanisms = terms.filter((term) => !isSpfModifier(term))
    const ordered = mechanisms.some((term) => /^[-~?]/.test(term) && !/^.all$/.test(term))
    return [...(ordered ? mechanisms : mechanisms.sort()), ...modifiers].join(' ')
  }
  return canonical(a) === canonical(b)
}

export function validateSpfBuilderStep(
  step: SpfBuilderStep,
  input: SpfBuilderInput
): string | null {
  const norm = normalizeSpfBuilderInput(input)
  if (step === 'domain' || step === 'result') {
    if (!isValidDomain(norm.domain)) return 'spfBuilder.error.domain'
  }
  if (step === 'mechanisms' || step === 'result') {
    const other = norm.other ?? []
    const hasMechanism =
      norm.includes.length > 0 ||
      norm.ip4.length > 0 ||
      norm.ip6.length > 0 ||
      norm.useA ||
      norm.useMx ||
      other.length > 0
    if (!hasMechanism) return 'spfBuilder.error.mechanisms'
    for (const inc of input.includes.map(stripInclude).filter(Boolean)) {
      if (!isSpfDnsName(inc)) return 'spfBuilder.error.include'
    }
    if (other.some((term) => !isValidSpfTerm(term))) return 'spfBuilder.error.other'
    const redirects = other.filter(isRedirect).length
    // Next to `all` a redirect is never followed; without either the record just ends.
    if (redirects > 0 && norm.all !== 'none') return 'spfBuilder.error.redirectWithAll'
    if (redirects !== 1 && norm.all === 'none') return 'spfBuilder.error.noAllWithoutRedirect'
  }
  return null
}

export { isValidDomain, normalizeDomain }
