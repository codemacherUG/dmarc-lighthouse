import { isCidrSubnetOf, normalizeAuthorizedSenderEntry } from '../shared/ipcidr'
import { t } from '../shared/i18n'
import { isSpfRecord, isValidSpfTerm } from '../shared/spf-builder'
import type { SpfExpandResult, SpfLookupTreeNode, SpfOptimizationHint } from '../shared/types'
import {
  configureDnsEnvironment,
  resolve4Reliable,
  resolve6Reliable,
  resolveMxReliable,
  resolveTxtReliable
} from './dns-env'

const MAX_DNS_LOOKUPS = 10
const WARN_DNS_LOOKUPS = 8

function flattenTxt(records: string[][]): string[] {
  return records.map((parts) => parts.join(''))
}

/** DNS labels in SPF may include underscores (e.g. _spf.google.com). */
function isDnsName(value: string): boolean {
  return Boolean(value) && /^[a-z0-9_]([a-z0-9._-]*[a-z0-9_])?$/i.test(value)
}

/** Extract mechanisms/modifiers from a v=spf1 record (exported for tests). */
export function parseSpfTerms(record: string): string[] {
  return record
    .trim()
    .split(/\s+/)
    .map((t) => t.trim())
    .filter((t) => t && !/^v\s*=\s*spf1$/i.test(t))
}

function stripQualifier(term: string): string {
  return /^[+\-~?]/.test(term) ? term.slice(1) : term
}

function hostMechanismKind(lower: string): 'a' | 'mx' | null {
  if (lower === 'a' || lower.startsWith('a:') || lower.startsWith('a/')) return 'a'
  if (lower === 'mx' || lower.startsWith('mx:') || lower.startsWith('mx/')) return 'mx'
  return null
}

/**
 * Splits `a`, `a/24`, `a:host`, `mx:host/24//64` into the host to resolve and the prefix
 * lengths that apply to its addresses: `a/24` authorises the whole /24 around each address,
 * not the address alone.
 */
function parseHostMechanism(
  term: string,
  kind: 'a' | 'mx',
  self: string
): { host: string; v4Length: number; v6Length: number } {
  const rest = term.slice(kind.length)
  const slash = rest.indexOf('/')
  const spec = slash === -1 ? rest : rest.slice(0, slash)
  const lengths = /^(?:\/(\d{1,2}))?(?:\/\/(\d{1,3}))?$/.exec(slash === -1 ? '' : rest.slice(slash))
  const host = spec.startsWith(':') ? spec.slice(1).trim().toLowerCase().replace(/\.$/, '') : ''
  return {
    host: host || self,
    v4Length: lengths?.[1] !== undefined ? Number(lengths[1]) : 32,
    v6Length: lengths?.[2] !== undefined ? Number(lengths[2]) : 128
  }
}

/** Normalize ip4:/ip6: mechanism value to a CIDR string. */
export function spfIpMechanismToCidr(kind: 'ip4' | 'ip6', value: string): string | null {
  const raw = value.trim()
  if (!raw) return null
  if (kind === 'ip4') {
    return normalizeAuthorizedSenderEntry(raw.includes('/') ? raw : `${raw}/32`)
  }
  return normalizeAuthorizedSenderEntry(raw.includes('/') ? raw : `${raw}/128`)
}

type ExpandSpfOptions = {
  /** When set, use this as the root SPF record instead of looking it up via DNS. */
  record?: string | null
  /** Optional DNS resolver overrides for deterministic unit tests. */
  resolvers?: {
    resolveTxt?: (host: string) => Promise<string[][]>
    resolve4?: (host: string) => Promise<string[]>
    resolve6?: (host: string) => Promise<string[]>
    resolveMx?: (host: string) => Promise<Array<{ exchange: string; priority: number }>>
  }
}

function collectSubtreeCidrs(node: SpfLookupTreeNode): string[] {
  const out = new Set<string>(node.cidrs)
  for (const child of node.children) {
    for (const c of collectSubtreeCidrs(child)) out.add(c)
  }
  return [...out]
}

/**
 * Derive actionable optimization hints from an expanded SPF lookup tree.
 */
function buildSpfOptimizationHints(
  tree: SpfLookupTreeNode,
  totalLookups: number
): SpfOptimizationHint[] {
  const hints: SpfOptimizationHint[] = []
  const seenKeys = new Set<string>()
  const pushHint = (hint: SpfOptimizationHint): void => {
    const key = `${hint.code}|${hint.subject ?? ''}|${hint.related ?? ''}`
    if (seenKeys.has(key)) return
    seenKeys.add(key)
    hints.push(hint)
  }

  if (totalLookups > MAX_DNS_LOOKUPS) {
    pushHint({
      code: 'lookup-limit-exceeded',
      severity: 'error',
      lookups: totalLookups
    })
  } else if (totalLookups >= WARN_DNS_LOOKUPS) {
    pushHint({
      code: 'lookup-budget-high',
      severity: 'warn',
      lookups: totalLookups
    })
  }

  if (tree.record) {
    for (const raw of parseSpfTerms(tree.record)) {
      const lower = raw.toLowerCase()
      if (lower === '+all' || lower === 'all') {
        pushHint({ code: 'all-pass', severity: 'error', subject: raw })
      } else if (lower === '~all') {
        pushHint({ code: 'all-softfail', severity: 'info', subject: raw })
      }
    }
  }

  // Root-level CIDR redundancy and include coverage checks
  const rootIpNodes = tree.children.filter((c) => c.kind === 'ip4' || c.kind === 'ip6')
  const includeBranches = tree.children
    // One with a qualifier (`?include:`) does not let its addresses pass.
    .filter((c) => (c.kind === 'include' || c.kind === 'redirect') && !/^[-~?]/.test(c.term))
    .map((c) => ({ term: c.term, cidrs: collectSubtreeCidrs(c) }))

  for (let i = 0; i < rootIpNodes.length; i++) {
    const nodeA = rootIpNodes[i]!
    const cidrA = nodeA.cidrs[0]
    if (!cidrA) continue

    for (let j = 0; j < rootIpNodes.length; j++) {
      if (i === j) continue
      const nodeB = rootIpNodes[j]!
      const cidrB = nodeB.cidrs[0]
      if (!cidrB) continue
      if (cidrA === cidrB && i > j) {
        pushHint({
          code: 'redundant-cidr',
          severity: 'warn',
          subject: nodeA.term,
          related: nodeB.term
        })
      } else if (cidrA !== cidrB && isCidrSubnetOf(cidrA, cidrB)) {
        pushHint({
          code: 'redundant-cidr',
          severity: 'warn',
          subject: nodeA.term,
          related: nodeB.term
        })
      }
    }

    for (const branch of includeBranches) {
      const covering = branch.cidrs.find((incCidr) => isCidrSubnetOf(cidrA, incCidr))
      if (covering) {
        pushHint({
          code: 'covered-by-include',
          severity: 'info',
          subject: nodeA.term,
          related: `${branch.term} (${covering})`
        })
        break
      }
    }
  }

  const walk = (node: SpfLookupTreeNode, depth: number): void => {
    for (const child of node.children) {
      if (child.kind === 'invalid') {
        pushHint({
          code: 'syntax-error',
          severity: 'error',
          subject: child.term,
          related: node.target ?? undefined
        })
      }
      if (child.kind === 'ptr') {
        pushHint({
          code: 'deprecated-ptr',
          severity: 'warn',
          subject: child.term
        })
      }
      if (child.duplicate && (child.kind === 'include' || child.kind === 'redirect')) {
        pushHint({
          code: depth === 0 ? 'duplicate-include' : 'nested-duplicate-include',
          severity: 'warn',
          subject: child.term,
          related: child.target ?? undefined,
          lookups: child.totalLookups
        })
      }
      if (child.empty && !child.error && (child.kind === 'a' || child.kind === 'mx')) {
        pushHint({
          code: 'empty-mechanism',
          severity: 'warn',
          subject: child.term
        })
      }
      walk(child, depth + 1)
    }
  }
  walk(tree, 0)

  return hints
}

/**
 * Expand SPF for a domain into concrete IP/CIDR allowlist entries
 * (ip4/ip6/include/a/mx/redirect) and build a lookup tree + optimization hints.
 * Respects the RFC 7208 10 DNS-lookup limit.
 */
export async function expandSpf(
  domainRaw: string,
  options: ExpandSpfOptions = {}
): Promise<SpfExpandResult> {
  configureDnsEnvironment()
  const domain = domainRaw.trim().toLowerCase().replace(/\.$/, '')
  if (!domain || !isDnsName(domain)) {
    throw new Error(t('main.invalidDomain'))
  }

  const txtLookup = options.resolvers?.resolveTxt ?? resolveTxtReliable
  const v4Lookup = options.resolvers?.resolve4 ?? resolve4Reliable
  const v6Lookup = options.resolvers?.resolve6 ?? resolve6Reliable
  const mxLookup = options.resolvers?.resolveMx ?? resolveMxReliable

  /** Addresses of a host, each widened to the prefix length the mechanism asks for. */
  const resolveHost = async (host: string, v4Length = 32, v6Length = 128): Promise<string[]> => {
    const out: string[] = []
    try {
      const v4 = await v4Lookup(host)
      for (const ip of v4) {
        const cidr = normalizeAuthorizedSenderEntry(v4Length === 32 ? ip : `${ip}/${v4Length}`)
        if (cidr) out.push(cidr)
      }
    } catch {
      // no A records
    }
    try {
      const v6 = await v6Lookup(host)
      for (const ip of v6) {
        const cidr = normalizeAuthorizedSenderEntry(v6Length === 128 ? ip : `${ip}/${v6Length}`)
        if (cidr) out.push(cidr)
      }
    } catch {
      // no AAAA records
    }
    return out
  }

  const overrideRoot = options.record?.trim() || null
  const errors: string[] = []
  const visited = new Set<string>()
  const activeStack = new Set<string>()
  /**
   * Per name: the addresses its record lets pass. Only these count for whoever includes the
   * name - a match on `-ip4:…` or `~include:…` is a fail or softfail, not a permission.
   */
  const passing = new Map<string, Set<string>>()
  /** Per name: the lookups its record takes, which every further include spends again. */
  const subtreeLookups = new Map<string, number>()
  let lookups = 0
  let limitReported = false
  let rootRecord: string | null = null

  const leaf = (
    kind: SpfLookupTreeNode['kind'],
    term: string,
    target: string | null
  ): SpfLookupTreeNode => ({
    kind,
    term,
    target,
    record: null,
    ownLookups: 0,
    totalLookups: 0,
    cidrs: [],
    children: []
  })

  /**
   * Counts one of the ten lookups a receiver spends on a record (RFC 7208 §4.6.4). Past the
   * tenth the term is still counted, so that the total shows the record is over the limit,
   * but it is not resolved: a receiver stops there with a PermError.
   */
  const spendLookup = (node: SpfLookupTreeNode, rawTerm: string): boolean => {
    return spendLookups(node, rawTerm, 1)
  }

  const spendLookups = (node: SpfLookupTreeNode, rawTerm: string, count: number): boolean => {
    lookups += count
    node.ownLookups += count
    node.totalLookups += count
    if (lookups <= MAX_DNS_LOOKUPS) return true
    node.error = `DNS lookup limit (${MAX_DNS_LOOKUPS}) exceeded at ${rawTerm}`
    if (!limitReported) errors.push(node.error)
    limitReported = true
    return false
  }

  async function processDomain(
    name: string,
    isRoot: boolean,
    termLabel: string,
    nodeKind: 'root' | 'include' | 'redirect'
  ): Promise<SpfLookupTreeNode> {
    const key = name.toLowerCase().replace(/\.$/, '')
    const node = leaf(nodeKind, termLabel, key || null)
    if (!key) return node

    if (activeStack.has(key)) {
      node.cycle = true
      node.duplicate = true
      node.error = `Recursive SPF loop at ${key}`
      errors.push(node.error)
      return node
    }

    const alreadyVisited = visited.has(key)
    visited.add(key)

    let record: string | null = null
    if (isRoot && overrideRoot) {
      record = overrideRoot
    } else {
      // Reading the record of the domain itself is not one of the ten lookups.
      if (!isRoot && !spendLookup(node, termLabel)) return node
      if (alreadyVisited) {
        node.duplicate = true
        spendLookups(node, termLabel, subtreeLookups.get(key) ?? 0)
        return node
      }
      try {
        const records = flattenTxt(await txtLookup(key)).filter(isSpfRecord)
        if (records.length > 1) {
          const msg = `${key}: ${records.length} SPF records (RFC 7208 PermError)`
          node.error = msg
          errors.push(msg)
          return node
        }
        record = records[0] ?? null
      } catch (err) {
        const msg = `${key}: ${err instanceof Error ? err.message : String(err)}`
        node.error = msg
        errors.push(msg)
        return node
      }
    }

    if (!record) {
      const msg = `${key}: no SPF record`
      node.error = msg
      errors.push(msg)
      return node
    }
    node.record = record
    if (isRoot) rootRecord = record

    const pass = new Set<string>()
    passing.set(key, pass)
    activeStack.add(key)
    try {
      const terms = parseSpfTerms(record)
      const hasAll = terms.some((term) => /^[+\-~?]?all$/i.test(term))
      let redirect: string | null = null
      let redirectRawTerm = ''
      let ended = false
      for (const rawTerm of terms) {
        if (!isValidSpfTerm(rawTerm)) {
          const msg = `${key}: invalid SPF mechanism "${rawTerm}" (RFC 7208 PermError)`
          errors.push(msg)
          node.children.push({ ...leaf('invalid', rawTerm, null), error: msg })
          continue
        }
        // Only a match without qualifier, or with `+`, lets the sender pass.
        const authorizes = !/^[-~?]/.test(rawTerm)
        const term = stripQualifier(rawTerm)
        const lower = term.toLowerCase()

        if (ended && !/^[a-z][a-z0-9_.-]*=/i.test(rawTerm)) {
          // Receivers stop at `all`: what stands behind it authorises nobody.
          errors.push(`${key}: ${rawTerm} is ignored because it stands behind the "all" term`)
          continue
        }
        if (lower === 'all') {
          ended = true
          continue
        }
        if (lower.startsWith('exp=')) continue

        if (lower.startsWith('exists:')) {
          const target = term.slice('exists:'.length).trim().toLowerCase()
          const existsNode = leaf('exists', rawTerm, target || null)
          spendLookup(existsNode, rawTerm)
          node.children.push(existsNode)
          continue
        }

        if (lower === 'ptr' || lower.startsWith('ptr:')) {
          const target = lower.startsWith('ptr:') ? term.slice(4).trim().toLowerCase() : key
          const ptrNode = leaf('ptr', rawTerm, target || key)
          spendLookup(ptrNode, rawTerm)
          node.children.push(ptrNode)
          continue
        }

        if (lower.startsWith('redirect=')) {
          redirect = term.slice('redirect='.length).trim().toLowerCase().replace(/\.$/, '')
          redirectRawTerm = rawTerm
          continue
        }

        if (lower.startsWith('ip4:') || lower.startsWith('ip6:')) {
          const kind = lower.startsWith('ip4:') ? 'ip4' : 'ip6'
          const cidr = spfIpMechanismToCidr(kind, term.slice(4))
          if (!cidr) continue
          const ipNode = leaf(kind, rawTerm, cidr)
          if (authorizes) {
            pass.add(cidr)
            node.cidrs.push(cidr)
            ipNode.cidrs.push(cidr)
          }
          node.children.push(ipNode)
          continue
        }

        if (lower.startsWith('include:')) {
          const inc = term.slice('include:'.length).trim().toLowerCase().replace(/\.$/, '')
          if (!isDnsName(inc)) {
            // A macro: the name depends on the message, the lookup is spent all the same.
            const macroNode = leaf('include', rawTerm, inc || null)
            spendLookup(macroNode, rawTerm)
            node.children.push(macroNode)
            continue
          }
          const child = await processDomain(inc, false, rawTerm, 'include')
          if (authorizes && !child.error) for (const c of passing.get(inc) ?? []) pass.add(c)
          node.children.push(child)
          continue
        }

        const hostKind = hostMechanismKind(lower)
        if (hostKind) {
          const { host, v4Length, v6Length } = parseHostMechanism(term, hostKind, key)
          const hostNode = leaf(hostKind, rawTerm, host)
          node.children.push(hostNode)
          // A macro in the host name cannot be resolved here; it costs its lookup anyway.
          if (!spendLookup(hostNode, rawTerm) || !isDnsName(host)) continue
          const resolved: string[] = []
          if (hostKind === 'a') {
            resolved.push(...(await resolveHost(host, v4Length, v6Length)))
          } else {
            try {
              const mxs = await mxLookup(host)
              for (const mx of mxs.slice(0, 10)) {
                resolved.push(...(await resolveHost(mx.exchange, v4Length, v6Length)))
              }
            } catch (err) {
              const msg = `mx ${host}: ${err instanceof Error ? err.message : String(err)}`
              hostNode.error = msg
              errors.push(msg)
            }
          }
          if (resolved.length === 0) hostNode.empty = true
          if (authorizes) {
            for (const c of resolved) {
              pass.add(c)
              hostNode.cidrs.push(c)
            }
          }
        }
      }

      if (redirect !== null) {
        if (hasAll) {
          // RFC 7208 §6.1: next to an `all` mechanism the redirect is never followed.
          errors.push(`${key}: ${redirectRawTerm} is ignored because the record has an "all" term`)
        } else if (!isDnsName(redirect)) {
          const macroNode = leaf('redirect', redirectRawTerm, redirect || null)
          spendLookup(macroNode, redirectRawTerm)
          node.children.push(macroNode)
        } else {
          const child = await processDomain(redirect, false, redirectRawTerm, 'redirect')
          for (const c of passing.get(redirect) ?? []) pass.add(c)
          node.children.push(child)
        }
      }
    } finally {
      activeStack.delete(key)
    }

    node.totalLookups =
      node.ownLookups + node.children.reduce((sum, child) => sum + child.totalLookups, 0)
    subtreeLookups.set(key, node.totalLookups - node.ownLookups)
    return node
  }

  const tree = await processDomain(domain, true, domain, 'root')
  const hints = buildSpfOptimizationHints(tree, lookups)

  return {
    domain,
    record: rootRecord,
    cidrs: [...(passing.get(domain) ?? [])].sort(),
    lookups,
    errors,
    tree,
    hints
  }
}
