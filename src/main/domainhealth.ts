import type {
  DomainHealth,
  DomainHealthStatus,
  DomainStats,
  DnsCheckResult,
  ReportRow
} from '../shared/types'
import { buildDomainStats, mergeDomainHealth, reportsForDomainHealth } from '../shared/analyze'
import { isDkimSelectorChecked } from '../shared/dkim-selector'
import { checkDomainDns, normalizeDkimSelector } from './dnscheck'
import {
  addDiscoveredDomainDkimSelectors,
  getDnsHealthCache,
  getDomainDkimSelectors,
  recordDnsHistory,
  setVerifiedDomainDkimSelectors,
  upsertDnsHealthCache
} from './cache'

async function dnsForDomain(domain: string, selectors: string[]): Promise<DnsCheckResult> {
  const cached = getDnsHealthCache(domain)
  const requestedSelectors = selectors
    .map(normalizeDkimSelector)
    .filter((selector): selector is string => Boolean(selector))
    .sort()
  const cachedSelectors = cached?.dkim.selectors.map(({ selector }) => selector).sort() ?? []
  const cachedMissingDkim = cached?.dkim.selectors.some(({ found }) => !found) ?? false
  if (cached && !cachedMissingDkim && requestedSelectors.join('|') === cachedSelectors.join('|')) {
    return cached
  }
  const result = await checkDomainDns(domain, selectors)
  // Without an answer from the resolver the result is neither history nor worth caching:
  // it would show every record as removed until the cache entry expires.
  if (result.lookupFailed) return result
  recordDnsHistory(result)
  upsertDnsHealthCache(domain, result, undefined, { replaceDkim: true })
  return result
}

/** Build multi-domain health (Ampel) for the last 14 days of the given report set or precomputed stats. */
export async function buildDomainHealth(
  reportsOrStats: Array<ReportRow | DomainStats>
): Promise<DomainHealth[]> {
  const first = reportsOrStats[0]
  const stats: DomainStats[] =
    first && 'records' in first
      ? buildDomainStats(reportsForDomainHealth(reportsOrStats as ReportRow[]))
      : (reportsOrStats as DomainStats[])
  const results: DomainHealth[] = []

  // Limit concurrent DNS lookups
  const concurrency = 4
  for (let i = 0; i < stats.length; i += concurrency) {
    const chunk = stats.slice(i, i + concurrency)
    const resolved = await Promise.all(
      chunk.map(async (s) => {
        try {
          const discovered = s.dkimSelectors
            .map(normalizeDkimSelector)
            .filter((selector): selector is string => Boolean(selector))
          addDiscoveredDomainDkimSelectors(s.domain, discovered)
          // Only selectors that passed DKIM are proven to be ours; forged or foreign
          // signatures must not turn the Ampel yellow.
          const verified = (s.dkimVerifiedSelectors ?? [])
            .map(normalizeDkimSelector)
            .filter((selector): selector is string => Boolean(selector))
          setVerifiedDomainDkimSelectors(s.domain, verified)
          const activeSelectors = getDomainDkimSelectors(s.domain)
            .filter(isDkimSelectorChecked)
            .map(({ selector }) => selector)
          const dns = await dnsForDomain(s.domain, activeSelectors)
          return mergeDomainHealth(s, dns)
        } catch {
          return mergeDomainHealth(s, null)
        }
      })
    )
    results.push(...resolved)
  }

  const order: Record<DomainHealthStatus, number> = { bad: 0, warn: 1, unknown: 2, ok: 3 }
  return results.sort((a, b) => {
    const byStatus = order[a.status] - order[b.status]
    if (byStatus !== 0) return byStatus
    return b.total - a.total
  })
}
