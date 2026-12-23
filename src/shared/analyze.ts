import type {
  AlignmentBreakdown,
  AnalyzeResult,
  DashboardData,
  DashboardFilter,
  DateRangePreset,
  DispositionFilter,
  DnsCheckResult,
  DomainHealth,
  DomainHealthStatus,
  DomainStats,
  FailCategory,
  FailCategoryCounts,
  ForensicReportRow,
  IpInfo,
  NamedBucket,
  NewSendingSourceGroup,
  ProblemSourceRow,
  RecipientCount,
  ReportRow,
  SerializedRecord,
  TlsRptReportRow,
  VolumePoint
} from './types'
import { isRelaxedAligned } from './domain'
import { isLikelyMailboxIp, type MailboxNoiseProvider } from './mailbox-ip'
import { matchesScannerNoise, type ScannerNoiseMatcher } from './scanner-noise'
import { validateSpfRecordSyntax } from './spf-builder'
import { emptyAnalyzeResult, emptyDashboard } from './types'

type MailboxIpInfo = Pick<IpInfo, 'cloudProvider' | 'provider' | 'asn' | 'asOrg' | 'senderKind'>

/** True when enrichment labels the IP as Google (cloud, PTR, or ASN). */
export function isGoogleIpInfo(
  info: Pick<IpInfo, 'cloudProvider' | 'provider' | 'asn' | 'asOrg'> | null | undefined
): boolean {
  if (!info) return false
  if (info.cloudProvider === 'Google' || info.provider === 'Google') return true
  if (info.asn === 15169) return true
  if (info.asOrg && /\bgoogle\b/i.test(info.asOrg)) return true
  return false
}

/** Which mailbox-noise family enrichment assigned, if any. */
function mailboxNoiseProviderFromInfo(
  info: MailboxIpInfo | null | undefined
): MailboxNoiseProvider | null {
  if (!info) return null
  if (isGoogleIpInfo(info)) return 'google'
  const provider = (info.provider ?? '').toLowerCase()
  if (/\b(microsoft 365|outlook|hotmail)\b/.test(provider)) return 'microsoft'
  if (/\b(yahoo|aol)\b/.test(provider)) return 'yahoo'
  if (/\bicloud\b/.test(provider)) return 'apple'
  if (info.asn === 10310 || info.asn === 26101 || info.asn === 14778 || info.asn === 1668) {
    return 'yahoo'
  }
  if (info.asn === 714) return 'apple'
  if (info.asOrg && /\b(yahoo|aol|oath|verizon media)\b/i.test(info.asOrg)) return 'yahoo'
  if (info.asOrg && /\b(apple|icloud)\b/i.test(info.asOrg)) return 'apple'
  if (info.asOrg && /\b(hotmail|outlook)\b/i.test(info.asOrg)) return 'microsoft'
  if (info.senderKind === 'mailbox') return 'other'
  return null
}

/** True when enrichment labels the IP as an enabled mailbox provider. */
export function isMailboxIpInfo(
  info: MailboxIpInfo | null | undefined,
  enabled?: ReadonlySet<MailboxNoiseProvider>
): boolean {
  const family = mailboxNoiseProviderFromInfo(info)
  if (!family) return false
  return !enabled || enabled.has(family)
}

/** Auth pattern of mailbox forwarding / report-echo noise (IP not checked). */
export function isMailboxNoiseAuthPattern(rec: SerializedRecord): boolean {
  if (!rec.passesDmarc) return false
  const spf = (rec.spfResult ?? '').toLowerCase()
  const dkim = (rec.dkimResult ?? '').toLowerCase()
  return spf === 'fail' && dkim === 'pass'
}

function isForwardingReason(type: string, comment: string | null): boolean {
  if (type === 'forwarded' || type === 'mailing_list' || type === 'trusted_forwarder') return true
  return type === 'local_policy' && /\barc\s*=\s*pass\b/i.test(comment ?? '')
}

/** Delivered forwarding failure explicitly accepted by the receiver, e.g. via ARC. */
function isMailboxForwardingOverride(rec: SerializedRecord): boolean {
  if (rec.passesDmarc) return false
  const disposition = (rec.disposition ?? 'none').toLowerCase()
  if (disposition === 'reject' || disposition === 'quarantine') return false
  return (rec.reasons ?? []).some((reason) =>
    isForwardingReason((reason.type ?? '').toLowerCase(), reason.comment)
  )
}

/** A receiver override is healthy only when it explicitly trusts the forwarder or ARC chain. */
export function isHealthyForwardingOverride(rec: SerializedRecord): boolean {
  return (rec.reasons ?? []).some((reason) => {
    const type = (reason.type ?? '').toLowerCase()
    return (
      type === 'trusted_forwarder' ||
      (type === 'local_policy' && /\barc\s*=\s*pass\b/i.test(reason.comment ?? ''))
    )
  })
}

/** True when the IP is listed or its PTR matches the configured scanner-noise hosts. */
export function isScannerNoiseIpInfo(
  info: (Pick<IpInfo, 'ptr'> & Partial<Pick<IpInfo, 'ip'>>) | null | undefined,
  matchers: readonly ScannerNoiseMatcher[]
): boolean {
  if (!info || matchers.length === 0) return false
  return matchesScannerNoise(info.ip, info.ptr, matchers)
}

/** Delivered failure on a relay hop inside the recipient's own infrastructure. */
function isDeliveredRecipientRelay(rec: SerializedRecord): boolean {
  if (!rec.recipientRelay || rec.passesDmarc) return false
  const disposition = (rec.disposition ?? 'none').toLowerCase()
  return disposition !== 'reject' && disposition !== 'quarantine'
}

/**
 * Mailbox-provider hop / report-echo noise: either SPF fails while DKIM keeps DMARC
 * passing, the receiver explicitly accepts a forwarding failure (e.g. ARC pass), or the
 * failure was measured on a recipient-side relay hop after a passing direct delivery.
 * Configured recipient-scanner hops are noise for every delivered auth outcome;
 * reject/quarantine remains visible as enforcement. Uses well-known mailbox prefixes
 * when enrichment is missing.
 */
export function isMailboxNoiseRecord(
  rec: SerializedRecord,
  mailboxIps?: ReadonlySet<string>,
  scannerNoiseIps?: ReadonlySet<string>,
  mailboxProviders?: ReadonlySet<MailboxNoiseProvider>
): boolean {
  if (scannerNoiseIps?.has(rec.sourceIp)) {
    const disposition = (rec.disposition ?? 'none').toLowerCase()
    if (disposition !== 'reject' && disposition !== 'quarantine') return true
  }
  const isMailboxIp =
    mailboxIps?.has(rec.sourceIp) || isLikelyMailboxIp(rec.sourceIp, mailboxProviders)
  if (!isMailboxIp) return false
  return (
    isMailboxNoiseAuthPattern(rec) ||
    isMailboxForwardingOverride(rec) ||
    isDeliveredRecipientRelay(rec)
  )
}

/** Remove source IPs represented exclusively by mailbox- or scanner-noise records. */
export function sourceIpsWithoutMailboxNoise(
  ips: readonly string[],
  reports: readonly ReportRow[],
  scannerNoiseIps?: ReadonlySet<string>,
  mailboxIps?: ReadonlySet<string>,
  mailboxProviders?: ReadonlySet<MailboxNoiseProvider>
): string[] {
  const candidates = new Set(ips)
  const represented = new Set<string>()
  const hasNonNoiseRecord = new Set<string>()
  for (const report of reports) {
    for (const rec of report.records) {
      if (!candidates.has(rec.sourceIp)) continue
      represented.add(rec.sourceIp)
      if (!isMailboxNoiseRecord(rec, mailboxIps, scannerNoiseIps, mailboxProviders)) {
        hasNonNoiseRecord.add(rec.sourceIp)
      }
    }
  }
  return ips.filter((ip) => !represented.has(ip) || hasNonNoiseRecord.has(ip))
}

/** Remove mail-noise IPs from pending sending-source groups. */
export function sendingSourceGroupsWithoutMailboxNoise(
  groups: readonly NewSendingSourceGroup[],
  reports: readonly ReportRow[],
  scannerNoiseIps?: ReadonlySet<string>,
  mailboxIps?: ReadonlySet<string>,
  mailboxProviders?: ReadonlySet<MailboxNoiseProvider>
): NewSendingSourceGroup[] {
  return groups
    .map((group) => ({
      ...group,
      ips: sourceIpsWithoutMailboxNoise(
        group.ips,
        reports,
        scannerNoiseIps,
        mailboxIps,
        mailboxProviders
      )
    }))
    .filter((group) => group.ips.length > 0)
}

function dayKey(iso: string): string {
  if (!iso) return 'unbekannt'
  return iso.slice(0, 10)
}

function alignmentBucket(value: string | null | undefined): keyof AlignmentBreakdown {
  if (value === 'pass') return 'pass'
  if (value === 'fail') return 'fail'
  return 'other'
}

function bumpNamed(
  map: Map<string, { count: number; passing: number; failing: number; delivered: number }>,
  name: string,
  count: number,
  passes: boolean,
  delivered: boolean
): void {
  const key = name || '(unbekannt)'
  const cur = map.get(key) ?? { count: 0, passing: 0, failing: 0, delivered: 0 }
  cur.count += count
  if (passes) cur.passing += count
  else cur.failing += count
  if (delivered) cur.delivered += count
  map.set(key, cur)
}

function toNamedBuckets(
  map: Map<string, { count: number; passing: number; failing: number; delivered: number }>,
  limit = 25
): NamedBucket[] {
  return [...map.entries()]
    .map(([name, v]) => ({
      name,
      count: v.count,
      passing: v.passing,
      failing: v.failing,
      delivered: v.delivered,
      passRate: v.count ? Math.round((v.passing / v.count) * 1000) / 10 : 0
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit)
}

/**
 * Why a delivered message failed DMARC. `dkimResult` / `spfResult` are the
 * *aligned* results from policy_evaluated, so a failing record failed both;
 * the auth-result domains tell us which of these situations it is. Forwarding and
 * recipient-side relays are decided first: there the sender's setup is not the cause.
 */
export function categorizeFailure(rec: SerializedRecord, policyDomain?: string): FailCategory {
  if (
    (rec.reasons ?? []).some((reason) =>
      isForwardingReason((reason.type ?? '').toLowerCase(), reason.comment)
    )
  ) {
    return 'forwarder'
  }
  if (rec.recipientRelay) return 'recipientRelay'

  const from = rec.headerFrom || policyDomain || null
  const dkimDomain = rec.dkimDomain?.trim() || null
  const spfDomain = rec.spfDomain?.trim() || null

  if (!dkimDomain && !spfDomain) return 'unauthenticated'

  const dkimForeign = Boolean(dkimDomain) && !isRelaxedAligned(dkimDomain, from)
  const spfForeign = Boolean(spfDomain) && !isRelaxedAligned(spfDomain, from)
  // Signed or sent under someone else's domain: an ESP without alignment setup.
  if ((dkimDomain ? dkimForeign : true) && (spfDomain ? spfForeign : true)) return 'thirdParty'

  // Own domain authenticated but alignment/verification still failed.
  return 'broken'
}

function topCategory(counts: FailCategoryCounts): FailCategory | null {
  let best: FailCategory | null = null
  let bestCount = 0
  for (const [category, count] of Object.entries(counts) as Array<[FailCategory, number]>) {
    if (count > bestCount) {
      bestCount = count
      best = category
    }
  }
  return best
}

function addCategoryCounts(
  target: FailCategoryCounts,
  source: FailCategoryCounts
): FailCategoryCounts {
  for (const [category, count] of Object.entries(source) as Array<[FailCategory, number]>) {
    target[category] = (target[category] ?? 0) + count
  }
  return target
}

/** Recipient domains shown per problem source; the rest only adds noise. */
const MAX_PROBLEM_RECIPIENTS = 8

function addRecipient(target: Map<string, number>, domain: string, count: number): void {
  target.set(domain, (target.get(domain) ?? 0) + count)
}

function topRecipients(
  counts: Map<string, number>,
  limit = MAX_PROBLEM_RECIPIENTS
): RecipientCount[] {
  return [...counts.entries()]
    .map(([domain, count]) => ({ domain, count }))
    .sort((a, b) => b.count - a.count || a.domain.localeCompare(b.domain))
    .slice(0, limit)
}

/**
 * Recipient domains of the given records, by message count (empty when not reported).
 * Cut to the most frequent ones unless the caller sets its own `limit`.
 */
export function summarizeRecipients(
  records: readonly SerializedRecord[],
  limit = MAX_PROBLEM_RECIPIENTS
): RecipientCount[] {
  const counts = new Map<string, number>()
  for (const rec of records) {
    const to = (rec.envelopeTo ?? '').trim().toLowerCase()
    if (to) addRecipient(counts, to, rec.count || 0)
  }
  return topRecipients(counts, limit)
}

/**
 * IPs with unhealthy DMARC outcomes for rollout review
 * (delivered auth-fails; reject/quarantine / local_policy excluded).
 */
export function buildProblemSources(reports: ReportRow[], limit = 200): ProblemSourceRow[] {
  type Acc = {
    sourceIp: string
    headerFrom: string
    count: number
    spfFail: number
    dkimFail: number
    spfAuthPass: number
    dkimAuthPass: number
    categories: FailCategoryCounts
    recipients: Map<string, number>
  }
  const map = new Map<string, Acc>()

  for (const report of reports) {
    for (const rec of report.records) {
      if (isHealthyDmarcOutcome(rec)) continue
      const ip = (rec.sourceIp || '').trim() || '(unbekannt)'
      const from = (rec.headerFrom || '').trim() || '(unbekannt)'
      const n = rec.count || 0
      const key = `${ip}\u0000${from}`
      const cur = map.get(key) ?? {
        sourceIp: ip,
        headerFrom: from,
        count: 0,
        spfFail: 0,
        dkimFail: 0,
        spfAuthPass: 0,
        dkimAuthPass: 0,
        categories: {} as FailCategoryCounts,
        recipients: new Map<string, number>()
      }
      cur.count += n
      if ((rec.spfResult ?? '').toLowerCase() !== 'pass') cur.spfFail += n
      if ((rec.dkimResult ?? '').toLowerCase() !== 'pass') cur.dkimFail += n
      if ((rec.spfRawResult ?? '').toLowerCase() === 'pass') cur.spfAuthPass += n
      if ((rec.dkimRawResult ?? '').toLowerCase() === 'pass') cur.dkimAuthPass += n
      const category = categorizeFailure(rec, report.domain)
      cur.categories[category] = (cur.categories[category] ?? 0) + n
      const to = (rec.envelopeTo ?? '').trim().toLowerCase()
      if (to) addRecipient(cur.recipients, to, n)
      map.set(key, cur)
    }
  }

  return [...map.entries()]
    .map(([, v]) => {
      return {
        sourceIp: v.sourceIp,
        count: v.count,
        spfFail: v.spfFail,
        dkimFail: v.dkimFail,
        ...(v.spfAuthPass ? { spfAuthPass: v.spfAuthPass } : {}),
        ...(v.dkimAuthPass ? { dkimAuthPass: v.dkimAuthPass } : {}),
        headerFrom: v.headerFrom,
        categories: v.categories,
        category: topCategory(v.categories),
        ...(v.recipients.size ? { recipients: topRecipients(v.recipients) } : {})
      }
    })
    .sort((a, b) => b.count - a.count)
    .slice(0, limit)
}

type ProblemSourceIpInfo = Pick<IpInfo, 'asn' | 'provider' | 'cloudProvider'>

function problemSourceNetworkKey(info: ProblemSourceIpInfo | null | undefined): string | null {
  if (info?.asn != null) return `as:${info.asn}`
  const cloud = info?.cloudProvider?.trim()
  if (cloud) return `cloud:${cloud.toLowerCase()}`
  const provider = info?.provider?.trim()
  if (provider) return `prov:${provider.toLowerCase()}`
  return null
}

/**
 * Collapse problem IPs that share a network (ASN / cloud / provider) and the same From.
 * Unenriched IPs stay separate so the table can regroup after lookup.
 */
export function groupProblemSources(
  rows: ProblemSourceRow[],
  infoFor: (ip: string) => ProblemSourceIpInfo | null | undefined
): ProblemSourceRow[] {
  type Acc = {
    sourceIp: string
    count: number
    spfFail: number
    dkimFail: number
    spfAuthPass: number
    dkimAuthPass: number
    headerFrom: string | null
    ips: string[]
    topCount: number
    categories: FailCategoryCounts
    recipients: Map<string, number>
  }
  const recipientsOf = (row: ProblemSourceRow): Map<string, number> =>
    new Map((row.recipients ?? []).map((r) => [r.domain, r.count]))
  const map = new Map<string, Acc>()
  for (const row of rows) {
    const net = problemSourceNetworkKey(infoFor(row.sourceIp))
    const key = `${net ?? `ip:${row.sourceIp}`}|${row.headerFrom ?? ''}`
    const cur = map.get(key)
    if (!cur) {
      map.set(key, {
        sourceIp: row.sourceIp,
        count: row.count,
        spfFail: row.spfFail,
        dkimFail: row.dkimFail,
        spfAuthPass: row.spfAuthPass ?? 0,
        dkimAuthPass: row.dkimAuthPass ?? 0,
        headerFrom: row.headerFrom,
        ips: [row.sourceIp],
        topCount: row.count,
        categories: addCategoryCounts({}, row.categories ?? {}),
        recipients: recipientsOf(row)
      })
      continue
    }
    cur.count += row.count
    cur.spfFail += row.spfFail
    cur.dkimFail += row.dkimFail
    cur.spfAuthPass += row.spfAuthPass ?? 0
    cur.dkimAuthPass += row.dkimAuthPass ?? 0
    cur.ips.push(row.sourceIp)
    addCategoryCounts(cur.categories, row.categories ?? {})
    for (const r of row.recipients ?? []) addRecipient(cur.recipients, r.domain, r.count)
    if (row.count > cur.topCount) {
      cur.sourceIp = row.sourceIp
      cur.topCount = row.count
    }
  }
  return [...map.values()]
    .map((v) => {
      const extraIps = v.ips.filter((ip) => ip !== v.sourceIp)
      return {
        sourceIp: v.sourceIp,
        count: v.count,
        spfFail: v.spfFail,
        dkimFail: v.dkimFail,
        ...(v.spfAuthPass ? { spfAuthPass: v.spfAuthPass } : {}),
        ...(v.dkimAuthPass ? { dkimAuthPass: v.dkimAuthPass } : {}),
        headerFrom: v.headerFrom,
        categories: v.categories,
        category: topCategory(v.categories),
        ...(v.recipients.size ? { recipients: topRecipients(v.recipients) } : {}),
        ...(extraIps.length ? { extraIps } : {})
      }
    })
    .sort((a, b) => b.count - a.count)
}

/** Parse a single IP or a comma-separated group used as drill-down filter. */
export function parseSourceIpFilter(sourceIp: string | undefined): string[] | null {
  if (!sourceIp?.trim()) return null
  const ips = sourceIp
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  return ips.length ? ips : null
}

export function normalizeDispositionFilter(value: unknown): DispositionFilter {
  return value === 'reject' || value === 'not-reject' ? value : 'all'
}

/** True when the applied disposition (or forensic Delivery-Result) is reject. */
function isRejectDisposition(value: string | null | undefined): boolean {
  const v = (value ?? '').trim().toLowerCase()
  return v === 'reject' || v === 'rejected'
}

export function matchesDispositionFilter(
  value: string | null | undefined,
  filter: DispositionFilter | undefined
): boolean {
  const mode = normalizeDispositionFilter(filter)
  if (mode === 'all') return true
  const rejected = isRejectDisposition(value)
  return mode === 'reject' ? rejected : !rejected
}

export function recordMatchesSourceIp(recIp: string, filter: string | undefined): boolean {
  const ips = parseSourceIpFilter(filter)
  if (!ips) return true
  if (ips.length === 1) return recIp === ips[0]
  return ips.includes(recIp)
}

/**
 * Problem sources handed to the views. They hide, filter and group the rows by network
 * before showing the largest ones, and the PDF sums them up, so the list has to be whole:
 * cut to what one table shows, a network spread over many addresses came out too small and
 * a hidden row left the table empty. The cap only bounds a pathological report set.
 */
const MAX_DASHBOARD_PROBLEM_SOURCES = 2000

export function buildDashboard(reports: ReportRow[]): DashboardData {
  if (reports.length === 0) return emptyDashboard()

  const dmarc: AlignmentBreakdown = { pass: 0, fail: 0, other: 0 }
  const spf: AlignmentBreakdown = { pass: 0, fail: 0, other: 0 }
  const dkim: AlignmentBreakdown = { pass: 0, fail: 0, other: 0 }
  const dispositionMap = new Map<
    string,
    { count: number; passing: number; failing: number; delivered: number }
  >()
  const byOrg = new Map<
    string,
    { count: number; passing: number; failing: number; delivered: number }
  >()
  const bySourceIp = new Map<
    string,
    { count: number; passing: number; failing: number; delivered: number }
  >()
  const byHeaderFrom = new Map<
    string,
    { count: number; passing: number; failing: number; delivered: number }
  >()
  const volumeMap = new Map<string, VolumePoint>()

  for (const report of reports) {
    const day = dayKey(report.dateEnd || report.dateBegin)
    const vol = volumeMap.get(day) ?? {
      date: day,
      total: 0,
      passing: 0,
      failing: 0,
      passRate: 0
    }
    vol.total += report.total
    vol.passing += report.passing
    vol.failing += report.failing
    vol.passRate = vol.total ? Math.round((vol.passing / vol.total) * 1000) / 10 : 0
    volumeMap.set(day, vol)

    for (const rec of report.records) {
      const n = rec.count || 0
      dmarc[rec.passesDmarc ? 'pass' : 'fail'] += n
      spf[alignmentBucket(rec.spfResult)] += n
      dkim[alignmentBucket(rec.dkimResult)] += n
      const delivered = (rec.disposition ?? 'none') === 'none'
      bumpNamed(dispositionMap, rec.disposition ?? 'none', n, rec.passesDmarc, delivered)
      bumpNamed(byOrg, report.orgName, n, rec.passesDmarc, delivered)
      bumpNamed(bySourceIp, rec.sourceIp, n, rec.passesDmarc, delivered)
      bumpNamed(byHeaderFrom, rec.headerFrom ?? '(unbekannt)', n, rec.passesDmarc, delivered)
    }
  }

  return {
    dmarc,
    spf,
    dkim,
    dispositions: toNamedBuckets(dispositionMap, 10),
    byOrg: toNamedBuckets(byOrg, 25),
    bySourceIp: toNamedBuckets(bySourceIp, 40),
    byHeaderFrom: toNamedBuckets(byHeaderFrom, 25),
    volumeByDay: [...volumeMap.values()].sort((a, b) => a.date.localeCompare(b.date)),
    problemSources: buildProblemSources(reports, MAX_DASHBOARD_PROBLEM_SOURCES),
    orgCount: byOrg.size
  }
}

export function analyzeFromReports(
  reports: ReportRow[],
  extras?: {
    skipped?: number
    errors?: string[]
    fromCache?: boolean
    newReports?: number
    newForensicReports?: number
    forensicReports?: ForensicReportRow[]
    newTlsRptReports?: number
    tlsRptReports?: TlsRptReportRow[]
  }
): AnalyzeResult {
  const forensicReports = extras?.forensicReports ?? []
  const tlsRptReports = extras?.tlsRptReports ?? []
  if (reports.length === 0) {
    return {
      ...emptyAnalyzeResult(),
      forensicReports,
      tlsRptReports,
      skipped: extras?.skipped ?? 0,
      errors: extras?.errors ?? [],
      fromCache: extras?.fromCache,
      newReports: extras?.newReports ?? 0,
      newForensicReports: extras?.newForensicReports ?? 0,
      newTlsRptReports: extras?.newTlsRptReports ?? 0
    }
  }

  let total = 0
  let passing = 0
  let failing = 0
  let dateBegin: string | null = null
  let dateEnd: string | null = null
  const domains = new Set<string>()

  for (const r of reports) {
    total += r.total
    passing += r.passing
    failing += r.failing
    if (r.domain) domains.add(r.domain)
    if (r.dateBegin && (!dateBegin || r.dateBegin < dateBegin)) dateBegin = r.dateBegin
    if (r.dateEnd && (!dateEnd || r.dateEnd > dateEnd)) dateEnd = r.dateEnd
  }

  return {
    aggregate: {
      reportCount: reports.length,
      total,
      passing,
      failing,
      passRate: total ? Math.round((passing / total) * 1000) / 10 : 0,
      dateBegin,
      dateEnd,
      domains: [...domains].sort()
    },
    dashboard: buildDashboard(reports),
    reports,
    forensicReports,
    tlsRptReports,
    skipped: extras?.skipped ?? 0,
    errors: extras?.errors ?? [],
    fromCache: extras?.fromCache,
    newReports: extras?.newReports,
    newForensicReports: extras?.newForensicReports,
    newTlsRptReports: extras?.newTlsRptReports
  }
}

function rangeCutoff(range: DateRangePreset): Date | null {
  if (range === 'all' || range === 'custom') return null
  const days = Number(range)
  if (!Number.isFinite(days) || days <= 0) return null
  return daysAgoCutoff(days)
}

/** Midnight-local cutoff for "last N days" windows (dashboard presets & Ampel). */
function daysAgoCutoff(days: number): Date {
  const d = new Date()
  d.setHours(0, 0, 0, 0)
  d.setDate(d.getDate() - days)
  return d
}

/** Fixed window for Domain-Ampel pass-rate / status (independent of dashboard range). */
export const DOMAIN_HEALTH_WINDOW_DAYS = 14

/** Reports whose window ends within the last `days` days (dateEnd, fallback dateBegin). */
export function filterReportsLastDays(reports: ReportRow[], days: number): ReportRow[] {
  if (days <= 0) return reports
  const cutoffMs = daysAgoCutoff(days).getTime()
  return reports.filter((r) => {
    const end = r.dateEnd || r.dateBegin
    if (!end) return false
    const t = new Date(end).getTime()
    return !Number.isNaN(t) && t >= cutoffMs
  })
}

/** Report slice used for Domain-Ampel volume and pass-rate. */
export function reportsForDomainHealth(reports: ReportRow[]): ReportRow[] {
  return filterReportsLastDays(reports, DOMAIN_HEALTH_WINDOW_DAYS)
}

function inCustomDayRange(
  iso: string | null | undefined,
  from: string | undefined,
  to: string | undefined
): boolean {
  if (!iso) return false
  const day = dayKey(iso)
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return false
  if (from && day < from) return false
  if (to && day > to) return false
  return true
}

const UNKNOWN = '(unbekannt)'

/** Rebuild a report row after its records were filtered (drill-down). */
function withRecords(report: ReportRow, records: ReportRow['records']): ReportRow {
  let total = 0
  let passing = 0
  for (const rec of records) {
    total += rec.count || 0
    if (rec.passesDmarc) passing += rec.count || 0
  }
  return {
    ...report,
    records,
    total,
    passing,
    failing: total - passing,
    passRate: total ? Math.round((passing / total) * 1000) / 10 : 0
  }
}

export function filterReports(reports: ReportRow[], filter: DashboardFilter): ReportRow[] {
  const cutoff = rangeCutoff(filter.range)
  const customRange = filter.range === 'custom'
  const domain = filter.domain.trim().toLowerCase()
  const org = filter.org?.trim()
  const sourceIp = filter.sourceIp?.trim()
  const headerFrom = filter.headerFrom?.trim()
  const hideMailboxNoise = Boolean(filter.hideMailboxNoise)
  const mailboxIps = filter.mailboxIps
  const scannerNoiseIps = filter.scannerNoiseIps
  const mailboxProviders = filter.mailboxNoiseProviders
  const disposition = normalizeDispositionFilter(filter.disposition)
  const filterDisposition = disposition !== 'all'

  const rows: ReportRow[] = []
  for (const r of reports) {
    if (domain && r.domain.toLowerCase() !== domain) continue
    if (org && (r.orgName || UNKNOWN) !== org) continue

    const end = r.dateEnd || r.dateBegin
    if (customRange && (filter.from || filter.to)) {
      if (!inCustomDayRange(end, filter.from, filter.to)) continue
    } else if (cutoff) {
      if (!end) continue
      const t = new Date(end).getTime()
      if (Number.isNaN(t) || t < cutoff.getTime()) continue
    }

    if (sourceIp || headerFrom || hideMailboxNoise || filterDisposition) {
      const records = r.records.filter((rec) => {
        if (sourceIp && !recordMatchesSourceIp(rec.sourceIp, sourceIp)) return false
        if (headerFrom && (rec.headerFrom ?? UNKNOWN) !== headerFrom) return false
        if (
          hideMailboxNoise &&
          isMailboxNoiseRecord(rec, mailboxIps, scannerNoiseIps, mailboxProviders)
        ) {
          return false
        }
        if (filterDisposition && !matchesDispositionFilter(rec.disposition, disposition)) {
          return false
        }
        return true
      })
      if (records.length === 0) continue
      rows.push(withRecords(r, records))
    } else {
      rows.push(r)
    }
  }
  return rows
}

export function filterForensicReports(
  reports: ForensicReportRow[],
  filter: DashboardFilter
): ForensicReportRow[] {
  const cutoff = rangeCutoff(filter.range)
  const customRange = filter.range === 'custom'
  const domain = filter.domain.trim().toLowerCase()
  const sourceIp = filter.sourceIp?.trim()
  const headerFrom = filter.headerFrom?.trim()
  const disposition = normalizeDispositionFilter(filter.disposition)
  const filterDisposition = disposition !== 'all'

  return reports.filter((r) => {
    if (domain && (r.reportedDomain ?? '').toLowerCase() !== domain) return false
    if (sourceIp && !recordMatchesSourceIp(r.sourceIp ?? '', sourceIp)) return false
    if (headerFrom && (r.headerFrom ?? UNKNOWN) !== headerFrom) return false
    if (filterDisposition && !matchesDispositionFilter(r.deliveryResult, disposition)) return false
    const end = r.arrivalDate
    if (customRange && (filter.from || filter.to)) {
      if (!inCustomDayRange(end, filter.from, filter.to)) return false
    } else if (cutoff) {
      if (!end) return false
      const t = new Date(end).getTime()
      if (Number.isNaN(t) || t < cutoff.getTime()) return false
    }
    return true
  })
}

function dropScannerNoiseProblemSources(
  result: AnalyzeResult,
  scannerNoiseIps: ReadonlySet<string> | undefined
): AnalyzeResult {
  if (!scannerNoiseIps?.size) return result
  const next = result.dashboard.problemSources.filter((row) => !scannerNoiseIps.has(row.sourceIp))
  if (next.length === result.dashboard.problemSources.length) return result
  return {
    ...result,
    dashboard: { ...result.dashboard, problemSources: next }
  }
}

export function applyDashboardFilter(full: AnalyzeResult, filter: DashboardFilter): AnalyzeResult {
  const filtered = filterReports(full.reports, filter)
  const forensicReports = filterForensicReports(full.forensicReports ?? [], filter)
  const mutatesRecords = Boolean(
    filter.sourceIp?.trim() ||
    filter.headerFrom?.trim() ||
    filter.hideMailboxNoise ||
    (filter.disposition && filter.disposition !== 'all')
  )
  if (
    !mutatesRecords &&
    filtered.length === full.reports.length &&
    forensicReports.length === (full.forensicReports?.length ?? 0)
  ) {
    return dropScannerNoiseProblemSources(full, filter.scannerNoiseIps)
  }
  return dropScannerNoiseProblemSources(
    analyzeFromReports(filtered, {
      skipped: full.skipped,
      errors: full.errors,
      fromCache: full.fromCache,
      newReports: full.newReports,
      newForensicReports: full.newForensicReports,
      forensicReports,
      newTlsRptReports: full.newTlsRptReports,
      tlsRptReports: full.tlsRptReports
    }),
    filter.scannerNoiseIps
  )
}

/**
 * Ampel-outcome: not every DMARC auth-fail is a domain problem.
 * - Auth pass → healthy
 * - Auth fail + reject/quarantine → policy doing its job → healthy
 * - Auth fail + local_policy / trusted_forwarder → receiver override (e.g. ARC) → healthy
 * - Auth fail + disposition none (delivered) → unhealthy
 */
export function isHealthyDmarcOutcome(rec: SerializedRecord): boolean {
  if (rec.passesDmarc) return true
  const disp = (rec.disposition ?? 'none').toLowerCase()
  if (disp === 'reject' || disp === 'quarantine') return true
  return isHealthyForwardingOverride(rec)
}

/**
 * Selectors of a record that verified. Records cached before per-selector results were
 * stored fall back to the record-level DKIM outcome.
 */
function passedDkimSelectors(rec: SerializedRecord): string[] {
  if (rec.dkimPassSelectors) return rec.dkimPassSelectors
  const passed =
    (rec.dkimResult ?? '').toLowerCase() === 'pass' ||
    (rec.dkimRawResult ?? '').toLowerCase() === 'pass'
  return passed ? (rec.dkimSelectors ?? []) : []
}

/** Aggregate per-domain Ampel stats from records (healthy-outcome rate, not raw DMARC pass rate). */
export function buildDomainStats(reports: ReportRow[]): DomainStats[] {
  const map = new Map<
    string,
    {
      total: number
      passing: number
      failing: number
      selectors: Set<string>
      verified: Set<string>
    }
  >()
  for (const r of reports) {
    const domain = (r.domain || '').trim().toLowerCase()
    if (!domain) continue
    const cur = map.get(domain) ?? {
      total: 0,
      passing: 0,
      failing: 0,
      selectors: new Set<string>(),
      verified: new Set<string>()
    }
    for (const rec of r.records) {
      // Selectors are looked up at `<selector>._domainkey.<policy domain>`. A signature of a
      // subdomain (`d=mg.example.com`) keeps its key there, so its selector must not be
      // reported as missing under the policy domain.
      const dkimDomain = (rec.dkimDomain ?? '').trim().toLowerCase().replace(/\.$/, '')
      if (!dkimDomain || dkimDomain === domain) {
        for (const sel of rec.dkimSelectors ?? []) {
          if (sel) cur.selectors.add(sel)
        }
        for (const sel of passedDkimSelectors(rec)) {
          if (sel) cur.verified.add(sel)
        }
      }
      const n = rec.count || 0
      cur.total += n
      if (isHealthyDmarcOutcome(rec)) cur.passing += n
      else cur.failing += n
    }
    map.set(domain, cur)
  }
  return [...map.entries()]
    .map(([domain, v]) => ({
      domain,
      total: v.total,
      passing: v.passing,
      failing: v.failing,
      passRate: v.total ? Math.round((v.passing / v.total) * 1000) / 10 : 100,
      dkimSelectors: [...v.selectors].sort(),
      dkimVerifiedSelectors: [...v.verified].sort()
    }))
    .sort((a, b) => b.total - a.total)
}

/**
 * Merge Ampel stats (healthy-outcome rate) with a DNS check into status.
 * Rules:
 * - bad: no DMARC, or health rate &lt; 90%, or no SPF
 * - warn: p=none, or health rate 90–98%, or DKIM selectors missing in DNS
 * - ok: quarantine/reject, SPF ok, health rate ≥ 98%
 * - unknown: no DNS result yet
 */
export function mergeDomainHealth(stats: DomainStats, dns: DnsCheckResult | null): DomainHealth {
  // Without an answer from the resolver, missing records are not a finding.
  if (!dns || dns.lookupFailed) {
    return {
      ...stats,
      dmarcPolicy: null,
      spfOk: null,
      dkimOk: null,
      dkimMissingSelectors: [],
      status: 'unknown',
      reasons: [dns ? 'health.reason.dnsFailed' : 'health.reason.dnsPending']
    }
  }

  const dmarcFound = dns.dmarc.found
  const policy = dns.dmarc.policy?.toLowerCase() ?? null
  const spfMultiple = Boolean(dns.spf.multipleRecords) || dns.spf.records.length > 1
  const spfSyntaxErrors =
    dns.spf.syntaxErrors ?? dns.spf.records.flatMap((r) => validateSpfRecordSyntax(r))
  const spfInvalid = dns.spf.found && (spfMultiple || spfSyntaxErrors.length > 0)
  const spfOk = dns.spf.found && !spfInvalid
  const selectors = dns.dkim.selectors
  // A selector whose lookup failed is not known to be missing, nor to be fine.
  const dkimMissingSelectors = selectors.filter((s) => !s.found && !s.error).map((s) => s.selector)
  const dkimLookupFailed = selectors.some((s) => s.error)
  const dkimOk =
    dkimMissingSelectors.length > 0
      ? false
      : selectors.length === 0 || dkimLookupFailed
        ? null
        : true

  const reasons: string[] = []
  let status: DomainHealthStatus = 'ok'

  if (!dmarcFound) {
    status = 'bad'
    reasons.push('health.reason.noDmarc')
  } else if (dns.dmarc.multipleRecords) {
    // Receivers apply no policy at all when the name holds more than one record.
    status = 'bad'
    reasons.push('health.reason.dmarcMultiple')
  }
  if (!dns.spf.found) {
    status = 'bad'
    reasons.push('health.reason.noSpf')
  } else if (spfInvalid) {
    status = 'bad'
    reasons.push('health.reason.spfInvalid')
  }
  if (stats.total > 0 && stats.passRate < 90) {
    status = 'bad'
    reasons.push('health.reason.lowPassRate')
  }

  if (status !== 'bad') {
    if (policy === 'none') {
      status = 'warn'
      reasons.push('health.reason.policyNone')
    }
    if (stats.total > 0 && stats.passRate < 98) {
      status = 'warn'
      reasons.push('health.reason.passRateWarn')
    }
    if (dkimOk === false) {
      status = 'warn'
      reasons.push('health.reason.dkimMissing')
    } else if (dkimLookupFailed) {
      status = 'warn'
      reasons.push('health.reason.dkimLookupFailed')
    }
    // Aggregate reports to an external address are dropped until that host authorizes them.
    if (dns.dmarc.reportAuth?.some((c) => c.tags.includes('rua') && c.authorized === false)) {
      status = 'warn'
      reasons.push('health.reason.reportAuthMissing')
    }
  }

  if (status === 'ok') {
    if (policy !== 'quarantine' && policy !== 'reject') {
      status = 'warn'
      reasons.push('health.reason.policyWeak')
    } else {
      reasons.push('health.reason.ok')
    }
  }

  return {
    ...stats,
    dmarcPolicy: policy,
    spfOk,
    dkimOk,
    dkimMissingSelectors,
    status,
    reasons
  }
}
