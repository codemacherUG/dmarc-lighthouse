import {
  DmarcParseError,
  decompressReport,
  extractReportXml,
  parseDmarcXml,
  recordPassesDmarc,
  summarize,
  type DmarcReport
} from '@koduhai/dmarc-parser'
import { analyzeFromReports } from '../shared/analyze'
import { isRelaxedAligned } from '../shared/domain'
import { markRecipientRelays } from '../shared/recipient-relay'
import type {
  AnalyzeResult,
  ForensicReportRow,
  ReportRow,
  SerializedRecord,
  TlsRptReportRow
} from '../shared/types'
import { ForensicParseError, isLikelyForensicMime, parseForensicEmail } from './forensic'
import { parseTlsRptFile, parseTlsRptMime } from './tlsrpt-report'

function toIso(date: Date | null | undefined): string | null {
  if (!date) return null
  const t = date.getTime()
  if (Number.isNaN(t)) return null
  return date.toISOString()
}

/** Aggregate report plus the per-record `<envelope_to>` the parser library drops. */
interface ParsedAggregate {
  report: DmarcReport
  /** One entry per record in document order; empty when it could not be matched up. */
  envelopeTo: Array<string | null>
}

/**
 * Recipient domain (`<envelope_to>`) of each `<record>`, in document order. Read from the
 * XML text because `@koduhai/dmarc-parser` does not expose the field.
 */
export function extractEnvelopeTo(xml: string): Array<string | null> {
  const out: Array<string | null> = []
  const body = xml.replace(/<!--[\s\S]*?-->/g, '')
  for (const record of body.matchAll(/<record(?:\s[^>]*)?>([\s\S]*?)<\/record\s*>/g)) {
    const raw = /<envelope_to(?:\s[^>]*)?>([\s\S]*?)<\/envelope_to\s*>/.exec(record[1] ?? '')?.[1]
    const domain = (raw ?? '')
      .replace(/^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/, '$1')
      .trim()
      .toLowerCase()
      .replace(/\.$/, '')
    out.push(domain.length <= 253 && /^[a-z0-9._-]+$/.test(domain) ? domain : null)
  }
  return out
}

function parseAggregateXml(xml: string): ParsedAggregate {
  const report = parseDmarcXml(xml)
  const envelopeTo = extractEnvelopeTo(xml)
  // A count mismatch means the text scan and the parser disagree on the records: drop it.
  return { report, envelopeTo: envelopeTo.length === report.records.length ? envelopeTo : [] }
}

function serializeReport({ report, envelopeTo }: ParsedAggregate): ReportRow {
  const summary = summarize(report)
  const records: SerializedRecord[] = report.records.map((rec, index) => {
    const targetDomain = rec.headerFrom || report.meta.domain
    const dkimAuth = rec.dkimAuth ?? []
    const alignedDkimAuth = dkimAuth.filter(
      (a) =>
        !a.domain ||
        isRelaxedAligned(a.domain, targetDomain) ||
        isRelaxedAligned(a.domain, report.meta.domain)
    )
    const primaryDkim =
      alignedDkimAuth.find((a) => (a.result ?? '').toLowerCase() === 'pass') ??
      alignedDkimAuth[0] ??
      dkimAuth[0]

    return {
      sourceIp: rec.sourceIp,
      count: rec.count,
      disposition: rec.disposition,
      dkimResult: rec.dkimResult,
      spfResult: rec.spfResult,
      headerFrom: rec.headerFrom,
      dkimDomain: primaryDkim?.domain ?? rec.dkimDomain,
      spfDomain: rec.spfDomain,
      dkimSelectors: [
        ...new Set(
          alignedDkimAuth.map((a) => a.selector?.trim()).filter((s): s is string => Boolean(s))
        )
      ],
      dkimPassSelectors: [
        ...new Set(
          alignedDkimAuth
            .filter((a) => (a.result ?? '').toLowerCase() === 'pass')
            .map((a) => a.selector?.trim())
            .filter((s): s is string => Boolean(s))
        )
      ],
      spfRawResult: rec.spfAuth?.[0]?.result ?? null,
      dkimRawResult: primaryDkim?.result ?? null,
      ...(envelopeTo[index] ? { envelopeTo: envelopeTo[index] } : {}),
      passesDmarc: recordPassesDmarc(rec),
      reasons: (rec.reasons ?? []).map((r) => ({ type: r.type, comment: r.comment }))
    }
  })

  return {
    reportId: report.meta.reportId,
    orgName: report.meta.orgName,
    domain: report.meta.domain,
    dateBegin: toIso(report.meta.dateBegin) ?? '',
    dateEnd: toIso(report.meta.dateEnd) ?? '',
    total: summary.total,
    passing: summary.passing,
    failing: summary.failing,
    passRate: summary.passRate,
    policyP: report.meta.policyP,
    records: markRecipientRelays(records, report.meta.domain)
  }
}

export { analyzeFromReports, applyDashboardFilter, buildDashboard } from '../shared/analyze'

type ParsedMime =
  { kind: 'aggregate'; report: ParsedAggregate } | { kind: 'forensic'; report: ForensicReportRow }

async function parseMimeBuffer(source: Buffer): Promise<ParsedMime> {
  if (isLikelyForensicMime(source)) {
    try {
      return { kind: 'forensic', report: parseForensicEmail(source) }
    } catch {
      // Fall through to aggregate parsing.
    }
  }
  try {
    const report = parseAggregateXml(await extractReportXml(source))
    return { kind: 'aggregate', report }
  } catch (aggErr) {
    try {
      return { kind: 'forensic', report: parseForensicEmail(source) }
    } catch {
      throw aggErr
    }
  }
}

export interface MimeParseBatch {
  reports: ReportRow[]
  forensicReports: ForensicReportRow[]
  tlsRptReports: TlsRptReportRow[]
  skipped: number
  errors: string[]
}

export function emptyMimeParseBatch(): MimeParseBatch {
  return { reports: [], forensicReports: [], tlsRptReports: [], skipped: 0, errors: [] }
}

function parseErrorMessage(err: unknown): string {
  return err instanceof DmarcParseError || err instanceof ForensicParseError
    ? err.message
    : err instanceof Error
      ? err.message
      : String(err)
}

/** Parse one MIME buffer into `batch` and drop the buffer afterwards. */
export async function addMimeSource(
  batch: MimeParseBatch,
  uid: number,
  source: Buffer
): Promise<void> {
  let hasTlsRpt = false
  try {
    try {
      const tlsRptReports = await parseTlsRptMime(source)
      if (tlsRptReports.length > 0) {
        batch.tlsRptReports.push(...tlsRptReports)
        hasTlsRpt = true
      }
    } catch {
      // Continue with the existing DMARC and forensic parsers.
    }
    const parsed = await parseMimeBuffer(source)
    if (parsed.kind === 'aggregate') batch.reports.push(serializeReport(parsed.report))
    else batch.forensicReports.push(parsed.report)
  } catch (err) {
    if (hasTlsRpt) return
    batch.skipped += 1
    if (batch.errors.length < 50) {
      batch.errors.push(`UID ${uid}: ${parseErrorMessage(err)}`)
    }
  }
}

export async function parseMimeSources(
  sources: Array<{ uid: number; source: Buffer }>
): Promise<AnalyzeResult> {
  const batch = emptyMimeParseBatch()
  for (const item of sources) {
    await addMimeSource(batch, item.uid, item.source)
  }
  return analyzeFromReports(batch.reports, {
    skipped: batch.skipped,
    errors: batch.errors,
    newReports: batch.reports.length,
    newForensicReports: batch.forensicReports.length,
    forensicReports: batch.forensicReports,
    newTlsRptReports: batch.tlsRptReports.length,
    tlsRptReports: batch.tlsRptReports
  })
}

export async function parseLocalBuffers(
  files: Array<{ name: string; data: Buffer }>
): Promise<AnalyzeResult> {
  const reports: ParsedAggregate[] = []
  const forensicReports: ForensicReportRow[] = []
  const tlsRptReports: TlsRptReportRow[] = []
  const errors: string[] = []
  let skipped = 0

  for (const file of files) {
    let fileTlsRptReports: TlsRptReportRow[] = []
    try {
      fileTlsRptReports = await parseTlsRptFile(file.name, file.data)
      tlsRptReports.push(...fileTlsRptReports)
      if (
        fileTlsRptReports.length > 0 &&
        !file.name.toLowerCase().endsWith('.eml') &&
        !file.name.toLowerCase().endsWith('.mime')
      ) {
        continue
      }
      const parsed = await parseLocalBuffer(file.name, file.data)
      if (parsed.kind === 'aggregate') reports.push(parsed.report)
      else forensicReports.push(parsed.report)
    } catch (err) {
      if (fileTlsRptReports.length > 0) continue
      skipped += 1
      const message = parseErrorMessage(err)
      errors.push(`${file.name}: ${message}`)
    }
  }

  const rows = reports.map(serializeReport)
  return analyzeFromReports(rows, {
    skipped,
    errors: errors.slice(0, 50),
    newReports: rows.length,
    newForensicReports: forensicReports.length,
    forensicReports,
    newTlsRptReports: tlsRptReports.length,
    tlsRptReports
  })
}

async function parseLocalBuffer(name: string, data: Buffer): Promise<ParsedMime> {
  const lower = name.toLowerCase()
  if (lower.endsWith('.eml') || lower.endsWith('.mime')) {
    return parseMimeBuffer(data)
  }
  if (lower.endsWith('.gz') || lower.endsWith('.zip')) {
    const xml = decompressReport(name, new Uint8Array(data))
    return { kind: 'aggregate', report: parseAggregateXml(xml) }
  }
  if (lower.endsWith('.xml')) {
    return { kind: 'aggregate', report: parseAggregateXml(data.toString('utf8')) }
  }
  // Heuristic for extension-less payloads.
  const head = data.subarray(0, Math.min(data.length, 256))
  if (head[0] === 0x1f && head[1] === 0x8b) {
    const xml = decompressReport(`${name}.gz`, new Uint8Array(data))
    return { kind: 'aggregate', report: parseAggregateXml(xml) }
  }
  if (head[0] === 0x50 && head[1] === 0x4b) {
    const xml = decompressReport(`${name}.zip`, new Uint8Array(data))
    return { kind: 'aggregate', report: parseAggregateXml(xml) }
  }
  const asText = data.toString('utf8', 0, Math.min(data.length, 512)).toLowerCase()
  if (asText.includes('content-type:') || asText.includes('mime-version:')) {
    return parseMimeBuffer(data)
  }
  return { kind: 'aggregate', report: parseAggregateXml(data.toString('utf8')) }
}
