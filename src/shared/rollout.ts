import {
  categorizeFailure,
  isHealthyDmarcOutcome,
  isHealthyForwardingOverride,
  summarizeRecipients
} from './analyze'
import { isRelaxedAligned, normalizeHost } from './domain'
import {
  buildDmarcRecord,
  DEFAULT_BUILDER_INPUT,
  defaultDmarcMailbox,
  isDmarcRecord,
  normalizeDomain,
  normalizePct,
  parseDmarcRecord,
  type DmarcBuilderInput,
  type DmarcPolicy
} from './dmarc-builder'
import { validateSpfRecordSyntax } from './spf-builder'
import type {
  DnsCheckResult,
  DnsDriftEvent,
  FailCategory,
  FailCategoryCounts,
  RecipientCount,
  ReportRow,
  SerializedRecord
} from './types'

/** Reports older than this add little to a rollout decision. */
export const ROLLOUT_WINDOW_DAYS = 30
/** Below this volume a percentage says nothing about the next step. */
const ROLLOUT_MIN_MESSAGES = 100
/** Days with reports needed besides the time span: a weekly newsletter has four in the window. */
const ROLLOUT_MIN_REPORT_DAYS = 4
/** Recipient domains listed for clarification; more than that is named as a count. */
const MAX_RELAY_RECIPIENTS = 20

type RolloutStageId =
  'monitor' | 'quarantinePartial' | 'quarantineFull' | 'rejectPartial' | 'rejectFull'

interface StageDef {
  id: RolloutStageId
  policy: DmarcPolicy
  /** `t=y` (RFC 9989): ask receivers to keep delivering failing mail while testing this rung. */
  testing: boolean
  /** Days of observation recommended before entering this stage. */
  minDays: number
  /** Highest share (%) of legitimate-looking fails that may still be delivered. */
  maxRiskRate: number
}

/**
 * The usual DMARC ladder. Each rung tightens either the policy or its testing flag,
 * never both at once, so a surprise stays traceable to a single change.
 * RFC 9989 deprecated `pct=` for staged rollouts in favor of `t=y` (testing mode).
 */
const LADDER: StageDef[] = [
  {
    id: 'monitor',
    policy: 'none',
    testing: false,
    minDays: 0,
    maxRiskRate: Number.POSITIVE_INFINITY
  },
  { id: 'quarantinePartial', policy: 'quarantine', testing: true, minDays: 14, maxRiskRate: 5 },
  { id: 'quarantineFull', policy: 'quarantine', testing: false, minDays: 14, maxRiskRate: 2 },
  { id: 'rejectPartial', policy: 'reject', testing: true, minDays: 14, maxRiskRate: 1 },
  { id: 'rejectFull', policy: 'reject', testing: false, minDays: 14, maxRiskRate: 0.5 }
]

interface RolloutMetrics {
  domain: string
  windowDays: number
  reportCount: number
  reportingOrgs: number
  messages: number
  healthy: number
  /** Share (%) of messages with a healthy DMARC outcome. */
  healthRate: number
  /**
   * Fails from senders that look legitimate: the mail a stricter policy loses. Counted
   * whether it was delivered or already quarantined or rejected: under an enforcing policy
   * every such message is held back, and that is exactly what the next rung makes worse.
   */
  risk: number
  /** Share (%) of `risk` in the mail that is or looks legitimate (`legitMessages`). */
  riskRate: number
  /** Passing mail plus `risk`: everything but spoofing and recipient-side hops. */
  legitMessages: number
  /** Fails without any authenticated domain — what a stricter policy is there to stop. */
  spoof: number
  /**
   * Fails on a relay hop inside a recipient's own infrastructure. Not a risk the domain
   * can fix and not counted in `risk`; to be clarified with the recipients.
   */
  relay: number
  relayRate: number
  riskByCategory: FailCategoryCounts
  riskSourceCount: number
  /** Days of the window that reports cover. */
  daysObserved: number
  /** Days with reports under the policy that is published now. */
  daysAtPolicy: number
  /** Days from the first to the last of them. */
  spanAtPolicy: number
  firstSeen: string | null
  lastSeen: string | null
}

interface RolloutRiskSource {
  sourceIp: string
  count: number
  category: FailCategory
  headerFrom: string | null
}

type RolloutWhatIfScenarioId = 'reject' | 'strictDkim' | 'subdomainReject'
export type RolloutSimulationMode = 'off' | RolloutWhatIfScenarioId

interface RolloutWhatIfAffectedSource extends RolloutRiskSource {
  shareRate: number
}

interface RolloutWhatIfFixPlan {
  sourceCount: number
  messageCount: number
  riskRateAfter: number
}

export interface RolloutWhatIfScenario {
  id: RolloutWhatIfScenarioId
  affected: number
  affectedRate: number
  affectedSources: RolloutWhatIfAffectedSource[]
  fixPlan: RolloutWhatIfFixPlan | null
}

interface RolloutCurrentPolicy {
  found: boolean
  policy: DmarcPolicy | null
  /** @deprecated Historical per RFC 9989; kept only to recognize older records already on a partial rollout. */
  pct: number
  /** `t=y` on the published record, or a legacy `pct<100` treated as equivalent. */
  testing: boolean
  /** More than one DMARC record is published; receivers then apply none of them. */
  multipleRecords: boolean
  /** The record sits at a parent domain and applies to this one by inheritance. */
  inherited: boolean
  rua: string
  spfOk: boolean | null
  dkimOk: boolean | null
  /** The key of at least one selector could not be looked up. */
  dkimLookupFailed: boolean
}

type RolloutBlockerKey =
  | 'dnsPending'
  | 'dnsFailed'
  | 'multipleRecords'
  | 'noRecord'
  | 'noRua'
  | 'noData'
  | 'lowVolume'
  | 'shortWindow'
  | 'fewReportDays'
  | 'highRisk'
  | 'noSpf'
  | 'dkimMissing'
  | 'dkimLookupFailed'

export interface RolloutBlocker {
  key: RolloutBlockerKey
  actual?: number
  limit?: number
}

type RolloutStepState = 'done' | 'current' | 'next' | 'later'

export interface RolloutStep {
  id: RolloutStageId
  policy: DmarcPolicy
  testing: boolean
  minDays: number
  maxRiskRate: number
  host: string
  record: string
  state: RolloutStepState
}

export interface RolloutAssessment {
  metrics: RolloutMetrics
  /** Recipient domains behind `metrics.relay`, by message count; the most frequent ones. */
  relayRecipients: RecipientCount[]
  /** Number of recipient domains behind `metrics.relay`, including those not listed. */
  relayRecipientCount: number
  current: RolloutCurrentPolicy
  /** False when nobody can say which policy applies: DNS unreadable, or several records. */
  stageKnown: boolean
  currentStage: RolloutStageId | null
  nextStage: RolloutStageId | null
  /** True when the next rung can be taken now. */
  ready: boolean
  blockers: RolloutBlocker[]
  riskSources: RolloutRiskSource[]
  whatIf: RolloutWhatIfScenario[]
  plan: RolloutStep[]
}

interface RolloutInput {
  domain: string
  reports: ReportRow[]
  dns?: DnsCheckResult | null
  now?: Date
  windowDays?: number
  /**
   * When the published policy or its `t=` last changed, from the DNS history. Reports name
   * `p=` but not `t=`, so without this the days of `p=quarantine; t=y` count for
   * `p=quarantine` as well. Null when no change was recorded.
   */
  stageSince?: string | null
}

/**
 * Time of the last recorded change of the policy or its testing flag; other edits of the
 * record (a new `rua=`) do not start the observation anew.
 */
export function rolloutStageSince(drifts: readonly DnsDriftEvent[]): string | null {
  const stage = (value: string | null): number => {
    const record = (value ?? '').split('\n').find(isDmarcRecord)
    if (!record) return -1
    const parsed = parseDmarcRecord(record)
    return stageIndexFor(
      parsed.policy ?? 'none',
      Boolean(parsed.testing) || normalizePct(parsed.pct ?? 100) < 100
    )
  }
  // A record that vanished and came back unchanged is no new policy: histories written by
  // earlier versions hold such pairs for every check made without a network.
  let known = -1
  let since: string | null = null
  const events = drifts
    .filter((d) => d.kind === 'dmarc-changed')
    .sort((a, b) => a.checkedAt.localeCompare(b.checkedAt))
  for (const event of events) {
    if (known < 0) known = stage(event.before)
    const next = stage(event.after)
    if (next < 0 || next === known) continue
    known = next
    since = event.checkedAt
  }
  return since
}

/** Current policy from a DNS check; `found: false` means DMARC is not published yet. */
export function readCurrentPolicy(dns: DnsCheckResult | null | undefined): RolloutCurrentPolicy {
  const record = publishedRecord(dns)
  const parsed = record ? parseDmarcRecord(record) : {}
  const selectors = dns?.dkim.selectors ?? []
  const pct = normalizePct(parsed.pct ?? 100)
  const inherited = Boolean(dns?.dmarc.treeWalked)
  // A record inherited from a parent domain applies through `sp=` when it has one.
  const subdomainPolicy = parsed.subdomainPolicy ?? 'same'
  const policy = inherited && subdomainPolicy !== 'same' ? subdomainPolicy : parsed.policy
  const spfInvalid =
    Boolean(dns?.spf.found) &&
    (Boolean(dns?.spf.multipleRecords) ||
      (dns?.spf.records.length ?? 0) > 1 ||
      (dns?.spf.syntaxErrors ?? dns?.spf.records.flatMap((r) => validateSpfRecordSyntax(r)) ?? [])
        .length > 0)
  return {
    found: Boolean(dns?.dmarc.found),
    policy: dns?.dmarc.found ? (policy ?? 'none') : null,
    pct,
    // A legacy pct<100 record is on a partial rollout even without t=y.
    testing: Boolean(parsed.testing) || pct < 100,
    multipleRecords:
      Boolean(dns?.dmarc.multipleRecords) ||
      (dns?.dmarc.records ?? []).filter(isDmarcRecord).length > 1,
    inherited,
    rua: parsed.rua ?? '',
    spfOk: dns ? dns.spf.found && !spfInvalid : null,
    // A selector whose lookup failed is not known to be missing, nor to be fine.
    dkimOk: selectors.some((s) => !s.found && !s.error)
      ? false
      : selectors.length === 0 || selectors.some((s) => s.error)
        ? null
        : true,
    dkimLookupFailed: selectors.some((s) => s.error)
  }
}

/** The DMARC record of a DNS check; other TXT values at the name are not one. */
function publishedRecord(dns: DnsCheckResult | null | undefined): string {
  return dns?.dmarc.records?.find(isDmarcRecord) ?? ''
}

function stageIndexFor(policy: DmarcPolicy | null, testing: boolean): number {
  if (!policy) return -1
  if (policy === 'none') return 0
  const full = !testing
  if (policy === 'quarantine') return full ? 2 : 1
  return full ? 4 : 3
}

const DAY_MS = 86_400_000

/**
 * Days between `fromMs` and `toMs` that the reports cover, and the span from the first to
 * the last of them. A window that claims to end in the future covers nothing beyond today.
 */
function coveredDays(
  reports: readonly ReportRow[],
  fromMs: number,
  toMs: number
): { days: number; span: number } {
  const days = new Set<number>()
  for (const report of reports) {
    const begin = Date.parse(report.dateBegin)
    const end = Date.parse(report.dateEnd)
    if (!Number.isFinite(begin) || !Number.isFinite(end)) continue
    const start = Math.max(begin, fromMs)
    // A window that ends at midnight covers the day before, not the one that begins there;
    // one without a length still stands for the day it names.
    const stop = Math.min(Math.max(end, begin + 1), toMs)
    if (stop <= start) continue
    for (let day = Math.floor(start / DAY_MS); day * DAY_MS < stop; day += 1) days.add(day)
  }
  let first = Number.POSITIVE_INFINITY
  let last = Number.NEGATIVE_INFINITY
  for (const day of days) {
    first = Math.min(first, day)
    last = Math.max(last, day)
  }
  return { days: days.size, span: days.size > 0 ? last - first + 1 : 0 }
}

/** What a record means for the next rung. */
type RolloutOutcome = 'ok' | 'risk' | 'spoof' | 'relay'

/**
 * Mail under a foreign envelope or signing domain that does not even authenticate as that
 * domain. A service sending for the domain passes SPF or DKIM under its own name and only
 * lacks alignment; what fails both ways is a forger naming a domain at random. A foreign domain
 * without an SPF record proves nothing: a web server of one's own often sends like that.
 */
function failsAsForeignDomain(rec: SerializedRecord): boolean {
  const spf = (rec.spfRawResult ?? '').toLowerCase()
  const dkim = (rec.dkimRawResult ?? '').toLowerCase()
  if (spf !== 'fail' && spf !== 'softfail') return false
  return rec.dkimDomain?.trim() ? dkim === 'fail' || dkim === 'none' : dkim !== 'pass'
}

/**
 * `risk` is a fail from a sender that looks legitimate and whose setup is the cause: the
 * mail a stricter policy loses. The disposition does not matter: mail already quarantined
 * under the current policy is rejected under the next one. Spoofing is what the policy
 * should stop, a recipient-side relay fails after a passing direct delivery, and a
 * receiver that trusts the forwarder (ARC) keeps delivering under any policy.
 *
 * The scanner list of the settings is not applied here: it goes by host name only, and
 * providers such as Proofpoint use the same names for outbound mail of their customers.
 */
function rolloutOutcome(
  rec: SerializedRecord,
  policyDomain: string
): { outcome: RolloutOutcome; category: FailCategory | null } {
  if (rec.passesDmarc || isHealthyForwardingOverride(rec)) return { outcome: 'ok', category: null }
  const category = categorizeFailure(rec, policyDomain)
  if (category === 'recipientRelay') return { outcome: 'relay', category }
  if (category === 'unauthenticated') return { outcome: 'spoof', category }
  if (category === 'thirdParty' && failsAsForeignDomain(rec)) return { outcome: 'spoof', category }
  return { outcome: 'risk', category }
}

function isRolloutRisk(rec: SerializedRecord, policyDomain: string): boolean {
  return rolloutOutcome(rec, policyDomain).outcome === 'risk'
}

/** Share in percent with two decimals; 0 without a base. */
function percent(part: number, whole: number): number {
  return whole > 0 ? Math.round((part / whole) * 10_000) / 100 : 0
}

function collectMetrics(
  domain: string,
  reports: ReportRow[],
  windowDays: number,
  nowMs: number,
  currentPolicy: DmarcPolicy | null,
  stageSince?: string | null
): {
  metrics: RolloutMetrics
  riskSources: RolloutRiskSource[]
  relayRecipients: RecipientCount[]
  relayRecipientCount: number
  whatIf: RolloutWhatIfScenario[]
} {
  type SourceAcc = {
    count: number
    categories: FailCategoryCounts
    fromCounts: Map<string, number>
  }
  const sources = new Map<string, SourceAcc>()
  const orgs = new Set<string>()
  const riskByCategory: FailCategoryCounts = {}
  let messages = 0
  let healthy = 0
  let risk = 0
  let spoof = 0
  let relay = 0
  const relayRecords: SerializedRecord[] = []
  let firstSeen: string | null = null
  let lastSeen: string | null = null

  for (const report of reports) {
    orgs.add((report.orgName || '').trim().toLowerCase())
    if (!firstSeen || report.dateBegin < firstSeen) firstSeen = report.dateBegin
    if (!lastSeen || report.dateEnd > lastSeen) lastSeen = report.dateEnd
    for (const rec of report.records) {
      const n = rec.count || 0
      messages += n
      if (isHealthyDmarcOutcome(rec)) healthy += n
      const { outcome, category } = rolloutOutcome(rec, report.domain)
      if (outcome === 'spoof') spoof += n
      if (outcome === 'relay') {
        relay += n
        relayRecords.push(rec)
      }
      if (outcome !== 'risk' || !category) continue
      risk += n
      riskByCategory[category] = (riskByCategory[category] ?? 0) + n
      const ip = (rec.sourceIp || '').trim() || '—'
      const acc = sources.get(ip) ?? { count: 0, categories: {}, fromCounts: new Map() }
      acc.count += n
      acc.categories[category] = (acc.categories[category] ?? 0) + n
      const from = (rec.headerFrom || '').trim()
      if (from) acc.fromCounts.set(from, (acc.fromCounts.get(from) ?? 0) + n)
      sources.set(ip, acc)
    }
  }

  const riskSources: RolloutRiskSource[] = [...sources.entries()]
    .map(([sourceIp, acc]) => {
      let category: FailCategory = 'broken'
      let best = 0
      for (const [cat, count] of Object.entries(acc.categories) as Array<[FailCategory, number]>) {
        if (count > best) {
          best = count
          category = cat
        }
      }
      let headerFrom: string | null = null
      let bestFrom = 0
      for (const [from, count] of acc.fromCounts) {
        if (count > bestFrom) {
          bestFrom = count
          headerFrom = from
        }
      }
      return { sourceIp, count: acc.count, category, headerFrom }
    })
    .sort((a, b) => b.count - a.count)
  const allRelayRecipients = summarizeRecipients(relayRecords, Number.POSITIVE_INFINITY)
  // Spoofing and recipient-side hops are no mail of the domain's senders. Left in the base,
  // a wave of spoofing would shrink the share of real mail that fails.
  const legitMessages = messages - spoof - relay
  const windowStart = nowMs - windowDays * DAY_MS
  // Reports that name another published policy were measured before the last change (or
  // have not caught up with it yet); reports that name none count for the current one.
  const atPolicy = currentPolicy
    ? reports.filter((r) => !r.policyP || r.policyP.trim().toLowerCase() === currentPolicy)
    : reports
  const observed = coveredDays(reports, windowStart, nowMs)
  const sinceMs = Date.parse(stageSince ?? '')
  const underPolicy = coveredDays(
    atPolicy,
    Number.isFinite(sinceMs) ? Math.max(windowStart, sinceMs) : windowStart,
    nowMs
  )

  return {
    metrics: {
      domain,
      windowDays,
      reportCount: reports.length,
      reportingOrgs: [...orgs].filter(Boolean).length,
      messages,
      healthy,
      healthRate: messages ? Math.round((healthy / messages) * 1000) / 10 : 100,
      risk,
      riskRate: percent(risk, legitMessages),
      legitMessages,
      spoof,
      relay,
      relayRate: percent(relay, messages),
      riskByCategory,
      riskSourceCount: riskSources.length,
      daysObserved: observed.days,
      daysAtPolicy: underPolicy.days,
      spanAtPolicy: underPolicy.span,
      firstSeen,
      lastSeen
    },
    riskSources,
    relayRecipients: allRelayRecipients.slice(0, MAX_RELAY_RECIPIENTS),
    relayRecipientCount: allRelayRecipients.length,
    whatIf: buildWhatIfScenarios(domain, reports, legitMessages)
  }
}

type WhatIfSourceAcc = {
  count: number
  categories: FailCategoryCounts
  fromCounts: Map<string, number>
}

function isStrictAligned(
  authDomain: string | null | undefined,
  fromDomain: string | null
): boolean {
  const auth = normalizeHost(authDomain)
  const from = normalizeHost(fromDomain)
  return Boolean(auth && from && auth === from)
}

/** True for a name below `parent`. Needs no suffix list: the parent is the domain in question. */
function isSubdomainOf(domain: string | null | undefined, parent: string): boolean {
  const host = normalizeHost(domain)
  return Boolean(host && parent && host.endsWith(`.${parent}`))
}

function wouldFailStrictDkim(rec: SerializedRecord, policyDomain: string): boolean {
  if (!rec.passesDmarc) return false
  const from = rec.headerFrom || policyDomain
  const dkimPass = (rec.dkimResult ?? '').toLowerCase() === 'pass'
  const spfPass = (rec.spfResult ?? '').toLowerCase() === 'pass'
  const strictDkimPass = dkimPass && isStrictAligned(rec.dkimDomain, from)
  const relaxedSpfPass = spfPass && isRelaxedAligned(rec.spfDomain, from)
  return !strictDkimPass && !relaxedSpfPass
}

function wouldFailSubdomainReject(rec: SerializedRecord, domain: string): boolean {
  if (!isSubdomainOf(rec.headerFrom, domain)) return false
  return isRolloutRisk(rec, domain)
}

function addWhatIfSource(
  sources: Map<string, WhatIfSourceAcc>,
  rec: SerializedRecord,
  policyDomain: string,
  count: number
): void {
  const ip = (rec.sourceIp || '').trim() || '—'
  const acc = sources.get(ip) ?? { count: 0, categories: {}, fromCounts: new Map() }
  const category = categorizeFailure(rec, policyDomain)
  acc.count += count
  acc.categories[category] = (acc.categories[category] ?? 0) + count
  const from = (rec.headerFrom || '').trim()
  if (from) acc.fromCounts.set(from, (acc.fromCounts.get(from) ?? 0) + count)
  sources.set(ip, acc)
}

function whatIfSources(
  sources: Map<string, WhatIfSourceAcc>,
  messages: number
): RolloutWhatIfAffectedSource[] {
  return [...sources.entries()]
    .map(([sourceIp, acc]) => {
      let category: FailCategory = 'broken'
      let best = 0
      for (const [cat, count] of Object.entries(acc.categories) as Array<[FailCategory, number]>) {
        if (count > best) {
          best = count
          category = cat
        }
      }
      let headerFrom: string | null = null
      let bestFrom = 0
      for (const [from, count] of acc.fromCounts) {
        if (count > bestFrom) {
          bestFrom = count
          headerFrom = from
        }
      }
      return {
        sourceIp,
        count: acc.count,
        category,
        headerFrom,
        shareRate: percent(acc.count, messages)
      }
    })
    .sort((a, b) => b.count - a.count)
}

function buildFixPlan(
  affected: number,
  sources: RolloutWhatIfAffectedSource[],
  messages: number
): RolloutWhatIfFixPlan | null {
  if (affected <= 0 || sources.length === 0) return null
  const fixed = sources.slice(0, 3)
  const fixedMessages = fixed.reduce((sum, source) => sum + source.count, 0)
  const remaining = Math.max(0, affected - fixedMessages)
  return {
    sourceCount: fixed.length,
    messageCount: fixedMessages,
    riskRateAfter: percent(remaining, messages)
  }
}

function scenario(
  id: RolloutWhatIfScenarioId,
  affected: number,
  sources: Map<string, WhatIfSourceAcc>,
  messages: number
): RolloutWhatIfScenario {
  const affectedSources = whatIfSources(sources, messages)
  return {
    id,
    affected,
    affectedRate: percent(affected, messages),
    affectedSources: affectedSources.slice(0, 4),
    fixPlan: buildFixPlan(affected, affectedSources, messages)
  }
}

function buildWhatIfScenarios(
  domain: string,
  reports: ReportRow[],
  messages: number
): RolloutWhatIfScenario[] {
  const rejectSources = new Map<string, WhatIfSourceAcc>()
  const strictDkimSources = new Map<string, WhatIfSourceAcc>()
  const subdomainSources = new Map<string, WhatIfSourceAcc>()
  let reject = 0
  let strictDkim = 0
  let subdomainReject = 0

  for (const report of reports) {
    for (const rec of report.records) {
      const count = rec.count || 0
      if (count <= 0) continue
      if (isRolloutRisk(rec, report.domain)) {
        reject += count
        addWhatIfSource(rejectSources, rec, report.domain, count)
      }
      if (wouldFailStrictDkim(rec, report.domain)) {
        strictDkim += count
        addWhatIfSource(strictDkimSources, rec, report.domain, count)
      }
      if (wouldFailSubdomainReject(rec, domain)) {
        subdomainReject += count
        addWhatIfSource(subdomainSources, rec, report.domain, count)
      }
    }
  }

  return [
    scenario('reject', reject, rejectSources, messages),
    scenario('strictDkim', strictDkim, strictDkimSources, messages),
    scenario('subdomainReject', subdomainReject, subdomainSources, messages)
  ]
}

function simulatedRecord(
  rec: SerializedRecord,
  reportDomain: string,
  targetDomain: string,
  mode: RolloutSimulationMode
): SerializedRecord {
  if (mode === 'off') return rec
  if (mode === 'reject') {
    return isRolloutRisk(rec, reportDomain) ? { ...rec, disposition: 'reject' } : rec
  }
  if (mode === 'strictDkim') {
    if (!wouldFailStrictDkim(rec, reportDomain)) return rec
    return {
      ...rec,
      passesDmarc: false,
      disposition: 'none',
      dkimResult: 'fail',
      reasons: [
        ...(rec.reasons ?? []),
        { type: 'simulated_policy', comment: 'strict DKIM alignment' }
      ]
    }
  }
  if (mode === 'subdomainReject' && wouldFailSubdomainReject(rec, targetDomain)) {
    return { ...rec, disposition: 'reject' }
  }
  return rec
}

function reportWithSimulatedRecords(report: ReportRow, records: SerializedRecord[]): ReportRow {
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

export function simulateRolloutReports(
  reports: ReportRow[],
  domainRaw: string,
  mode: RolloutSimulationMode
): ReportRow[] {
  const domain = normalizeDomain(domainRaw)
  if (!domain || mode === 'off') return reports
  return reports.map((report) => {
    const applies = mode === 'subdomainReject' || normalizeDomain(report.domain || '') === domain
    if (!applies) return report
    let changed = false
    const records = report.records.map((rec) => {
      const next = simulatedRecord(rec, report.domain, domain, mode)
      if (next !== rec) changed = true
      return next
    })
    return changed ? reportWithSimulatedRecords(report, records) : report
  })
}

/** Reports of one domain inside the rollout window, newest window first. */
export function reportsForRollout(
  reports: ReportRow[],
  domain: string,
  options: { now?: Date; windowDays?: number } = {}
): ReportRow[] {
  const target = normalizeDomain(domain)
  const windowDays = options.windowDays ?? ROLLOUT_WINDOW_DAYS
  const cutoff = (options.now ?? new Date()).getTime() - windowDays * 86_400_000
  return reports.filter((r) => {
    if (normalizeDomain(r.domain || '') !== target) return false
    const end = new Date(r.dateEnd).getTime()
    return Number.isFinite(end) ? end >= cutoff : true
  })
}

/** Base record fields: keep the published alignment/reporting tags, only policy/testing move. */
function baseInput(
  domain: string,
  current: RolloutCurrentPolicy,
  record: string
): DmarcBuilderInput {
  return {
    ...DEFAULT_BUILDER_INPUT,
    ...(record ? parseDmarcRecord(record) : {}),
    // The parent's subdomain tags describe this domain, not the names below it.
    ...(current.inherited
      ? {
          subdomainPolicy: 'same' as const,
          nonexistentSubdomainPolicy: 'same' as const,
          psd: false
        }
      : {}),
    domain,
    // The ladder drives partial rollout via t=y now; drop any legacy pct< 100 carried over.
    pct: 100,
    rua: current.rua || defaultDmarcMailbox(domain)
  }
}

/**
 * Recommend the next DMARC rung for one domain and lay out the remaining plan.
 * The decision rests on fails from senders that still look legitimate: those are the
 * messages a stricter policy loses, whether they are delivered today or held back already.
 */
export function assessRollout(input: RolloutInput): RolloutAssessment {
  const domain = normalizeDomain(input.domain)
  const windowDays = input.windowDays ?? ROLLOUT_WINDOW_DAYS
  const now = input.now ?? new Date()
  const reports = reportsForRollout(input.reports, domain, { now, windowDays })
  const current = readCurrentPolicy(input.dns)
  const { metrics, riskSources, relayRecipients, relayRecipientCount, whatIf } = collectMetrics(
    domain,
    reports,
    windowDays,
    now.getTime(),
    // Reports of a subdomain name the parent's `p=`, not the `sp=` that applies to it.
    current.inherited ? null : current.policy,
    current.inherited ? null : input.stageSince
  )

  const stageKnown = !input.dns?.lookupFailed && !current.multipleRecords
  const currentIndex = stageKnown ? stageIndexFor(current.policy, current.testing) : -1
  const nextIndex = Math.min(currentIndex + 1, LADDER.length - 1)
  const next = stageKnown && currentIndex < LADDER.length - 1 ? LADDER[nextIndex] : null

  // Publishing p=none is always safe, so only the stricter rungs carry conditions.
  const blockers: RolloutBlocker[] = []
  if (!input.dns) {
    blockers.push({ key: 'dnsPending' })
  } else if (input.dns.lookupFailed) {
    // The resolver did not answer. "No record" would be a guess, and so would any advice.
    blockers.push({ key: 'dnsFailed' })
  } else {
    if (current.multipleRecords) blockers.push({ key: 'multipleRecords' })
    if (next && next.policy !== 'none') {
      if (!current.found) blockers.push({ key: 'noRecord' })
      else if (!current.rua) blockers.push({ key: 'noRua' })
      if (current.spfOk === false) blockers.push({ key: 'noSpf' })
      if (current.dkimOk === false) blockers.push({ key: 'dkimMissing' })
      if (current.dkimLookupFailed) blockers.push({ key: 'dkimLookupFailed' })
      // The risk is a share of the domain's own mail, so that is what has to be enough. A
      // domain that sends nothing at all is judged by the spoofing seen instead.
      const volume = metrics.legitMessages || metrics.messages
      if (metrics.messages === 0) {
        blockers.push({ key: 'noData' })
      } else if (volume < ROLLOUT_MIN_MESSAGES) {
        blockers.push({ key: 'lowVolume', actual: volume, limit: ROLLOUT_MIN_MESSAGES })
      }
      // Days under the published policy: data from before the last change says nothing
      // about how the current rung holds up.
      if (metrics.messages > 0 && metrics.spanAtPolicy < next.minDays) {
        blockers.push({ key: 'shortWindow', actual: metrics.spanAtPolicy, limit: next.minDays })
      } else if (metrics.messages > 0 && metrics.daysAtPolicy < ROLLOUT_MIN_REPORT_DAYS) {
        blockers.push({
          key: 'fewReportDays',
          actual: metrics.daysAtPolicy,
          limit: ROLLOUT_MIN_REPORT_DAYS
        })
      }
      if (metrics.messages > 0 && metrics.riskRate > next.maxRiskRate) {
        blockers.push({ key: 'highRisk', actual: metrics.riskRate, limit: next.maxRiskRate })
      }
    }
  }

  const record = publishedRecord(input.dns)
  const base = baseInput(domain, current, record)
  const plan: RolloutStep[] = LADDER.map((stage, index) => {
    const built = buildDmarcRecord({ ...base, policy: stage.policy, testing: stage.testing })
    const state: RolloutStepState =
      index < currentIndex
        ? 'done'
        : index === currentIndex
          ? 'current'
          : index === nextIndex && next
            ? 'next'
            : 'later'
    return {
      id: stage.id,
      policy: stage.policy,
      testing: stage.testing,
      minDays: stage.minDays,
      maxRiskRate: stage.maxRiskRate,
      host: built.host,
      record: built.value,
      state
    }
  })

  return {
    metrics,
    relayRecipients,
    relayRecipientCount,
    current,
    stageKnown,
    currentStage: currentIndex >= 0 ? LADDER[currentIndex].id : null,
    nextStage: next?.id ?? null,
    ready: Boolean(next) && blockers.length === 0,
    blockers,
    riskSources: riskSources.slice(0, 8),
    whatIf,
    plan
  }
}
