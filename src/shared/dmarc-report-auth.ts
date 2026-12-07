import { organizationalDomain } from './domain'

export type DmarcReportTag = 'rua' | 'ruf'

/** A report destination outside the policy domain's organizational domain. */
export interface ExternalReportTarget {
  /** Host part of the `mailto:` report address. */
  host: string
  /** Tags that name this host. */
  tags: DmarcReportTag[]
  /** TXT name the destination must answer: `<policy domain>._report._dmarc.<host>`. */
  queryName: string
}

/** Value the destination publishes to accept reports (RFC 7489 §7.1). */
export const REPORT_AUTH_RECORD_VALUE = 'v=DMARC1'

/** Upper bound on lookups for one record; real records name one or two destinations. */
export const MAX_EXTERNAL_REPORT_TARGETS = 10

/** Host of a `mailto:` report URI, without the optional `!10m` size limit; null for other schemes. */
export function reportUriHost(uri: string): string | null {
  const match = /^\s*mailto:([^?]*)/i.exec(uri)
  if (!match) return null
  const address = match[1].trim().replace(/!\d+[kmgt]?$/i, '')
  const at = address.lastIndexOf('@')
  if (at < 0) return null
  const host = address
    .slice(at + 1)
    .toLowerCase()
    .replace(/\.$/, '')
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host) ? host : null
}

/**
 * Report destinations that need the external-destination check of RFC 7489 §7.1:
 * a receiver only sends reports to a host in another organizational domain when
 * that host publishes `<policy domain>._report._dmarc.<host>` with `v=DMARC1`.
 */
export function externalReportTargets(
  policyDomain: string,
  rua: string | null | undefined,
  ruf: string | null | undefined
): ExternalReportTarget[] {
  const domain = policyDomain.trim().toLowerCase().replace(/\.$/, '')
  const ownOrg = organizationalDomain(domain)
  if (!domain || !ownOrg) return []
  const byHost = new Map<string, ExternalReportTarget>()
  const collect = (tag: DmarcReportTag, value: string | null | undefined): void => {
    for (const uri of (value ?? '').split(',')) {
      const host = reportUriHost(uri)
      if (!host || organizationalDomain(host) === ownOrg) continue
      const known = byHost.get(host)
      if (known) {
        if (!known.tags.includes(tag)) known.tags.push(tag)
      } else {
        byHost.set(host, { host, tags: [tag], queryName: `${domain}._report._dmarc.${host}` })
      }
    }
  }
  collect('rua', rua)
  collect('ruf', ruf)
  return [...byHost.values()].slice(0, MAX_EXTERNAL_REPORT_TARGETS)
}

/** True when one of the TXT strings is a DMARC record, which is what authorizes the destination. */
export function isReportAuthRecord(record: string): boolean {
  return /^\s*v\s*=\s*DMARC1\s*(;|$)/i.test(record)
}

/** Wildcard name that authorizes reports for every domain at once. */
export function reportAuthWildcardName(host: string): string {
  return `*._report._dmarc.${host}`
}
