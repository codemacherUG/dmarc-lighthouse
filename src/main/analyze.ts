import {
  DmarcParseError,
  decompressReport,
  parseDmarcXml,
  recordPassesDmarc,
  summarize,
  type DmarcReport
} from '@koduhai/dmarc-parser'
import { strFromU8, unzipSync } from 'fflate'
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
import { parseReportMail } from './mail-parse'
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

/** Removes XML comments. Index scan: an unclosed `<!--` must not cost a rescan per occurrence. */
function stripXmlComments(xml: string): string {
  let at = xml.indexOf('<!--')
  if (at === -1) return xml
  let out = ''
  let pos = 0
  while (at !== -1) {
    const end = xml.indexOf('-->', at + 4)
    if (end === -1) break
    out += xml.slice(pos, at)
    pos = end + 3
    at = xml.indexOf('<!--', pos)
  }
  return out + xml.slice(pos)
}

/** Next occurrence of `<name` or `</name` that ends the tag name there (not `<records`). */
function indexOfTag(text: string, tag: string, from: number): number {
  let at = text.indexOf(tag, from)
  while (at !== -1) {
    const after = text[at + tag.length]
    if (after === '>' || after === ' ' || after === '\t' || after === '\n' || after === '\r') {
      return at
    }
    at = text.indexOf(tag, at + tag.length)
  }
  return -1
}

/**
 * First `<name …>…</name>` at or after `from`. Deliberately an index scan and not a regular
 * expression: reports are untrusted mail, and a lazy pattern rescans the rest of the text
 * for every opening tag without a closing one.
 */
function findElement(
  text: string,
  name: string,
  from: number
): { inner: string; end: number } | null {
  const open = indexOfTag(text, `<${name}`, from)
  if (open === -1) return null
  const openEnd = text.indexOf('>', open)
  if (openEnd === -1) return null
  const close = indexOfTag(text, `</${name}`, openEnd + 1)
  if (close === -1) return null
  const closeEnd = text.indexOf('>', close)
  if (closeEnd === -1) return null
  return { inner: text.slice(openEnd + 1, close), end: closeEnd + 1 }
}

/** Longest `<envelope_to>` content still read: a domain plus CDATA wrapper and whitespace. */
const MAX_ENVELOPE_TO_TEXT = 512

/**
 * Recipient domain (`<envelope_to>`) of each `<record>`, in document order. Read from the
 * XML text because `@koduhai/dmarc-parser` does not expose the field.
 */
export function extractEnvelopeTo(xml: string): Array<string | null> {
  const out: Array<string | null> = []
  const body = stripXmlComments(xml)
  let pos = 0
  for (;;) {
    const record = findElement(body, 'record', pos)
    if (!record) break
    pos = record.end
    const raw = findElement(record.inner, 'envelope_to', 0)?.inner ?? ''
    const domain =
      raw.length > MAX_ENVELOPE_TO_TEXT
        ? ''
        : raw
            .replace(/^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/, '$1')
            .trim()
            .toLowerCase()
            .replace(/\.$/, '')
    out.push(domain.length <= 253 && /^[a-z0-9._-]+$/.test(domain) ? domain : null)
  }
  return out
}

/**
 * Limits for one report. Reports arrive as mail from anyone who knows the `rua` address, and
 * a few kilobytes of gzip unpack to millions of empty records: enough to stall the parser,
 * bloat the cache and exhaust memory on every later start.
 */
const MAX_REPORT_XML_CHARS = 20 * 1024 * 1024
const MAX_REPORT_RECORDS = 100_000
/** Highest message count kept for one record, so that sums stay finite numbers. */
const MAX_RECORD_COUNT = 1_000_000_000

/** Number of `<record>` elements, counted up to `limit + 1` without parsing the document. */
function countRecordTags(xml: string, limit: number): number {
  let count = 0
  let at = xml.indexOf('<record')
  while (at !== -1 && count <= limit) {
    // `<record>`, `<record/>` or `<record …>`, but not `<records>`.
    if ('>/ \t\r\n'.includes(xml[at + 7] ?? '')) count += 1
    at = xml.indexOf('<record', at + 7)
  }
  return count
}

function parseAggregateXml(xml: string): ParsedAggregate {
  if (xml.length > MAX_REPORT_XML_CHARS) {
    throw new DmarcParseError('report exceeds the size limit')
  }
  if (countRecordTags(xml, MAX_REPORT_RECORDS) > MAX_REPORT_RECORDS) {
    throw new DmarcParseError(`report holds more than ${MAX_REPORT_RECORDS} records`)
  }
  const report = parseDmarcXml(xml)
  for (const rec of report.records) {
    if (rec.count > MAX_RECORD_COUNT) rec.count = MAX_RECORD_COUNT
  }
  const envelopeTo = extractEnvelopeTo(xml)
  // A count mismatch means the text scan and the parser disagree on the records: drop it.
  return { report, envelopeTo: envelopeTo.length === report.records.length ? envelopeTo : [] }
}

/**
 * The first `.xml` entry of a zip and nothing else. The parser library inflates every
 * `.xml` entry before it picks one, so an archive whose directory lists the same data many
 * times costs the size limit once per entry.
 */
function unzipFirstXml(bytes: Uint8Array): string {
  let taken = false
  try {
    const files = unzipSync(bytes, {
      filter: (file) => {
        if (taken || !file.name.toLowerCase().endsWith('.xml')) return false
        // `size` is what a stored entry takes, `originalSize` what a deflated one unpacks to.
        if (Math.max(file.size, file.originalSize) > MAX_REPORT_XML_CHARS) {
          throw new DmarcParseError('report exceeds the size limit')
        }
        taken = true
        return true
      }
    })
    const entry = Object.values(files)[0]
    if (!entry) throw new DmarcParseError('no .xml entry inside zip')
    return strFromU8(entry)
  } catch (err) {
    if (err instanceof DmarcParseError) throw err
    throw new DmarcParseError(
      `could not decompress report: ${err instanceof Error ? err.message : String(err)}`
    )
  }
}

function isZip(name: string, bytes: Uint8Array): boolean {
  if (name.endsWith('.zip')) return true
  if (name.endsWith('.gz') || name.endsWith('.xml')) return false
  return bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04
}

/** Report XML of an attachment or file: `.xml`, `.gz` or `.zip`, else by its first bytes. */
function reportXmlFromFile(filename: string, bytes: Uint8Array): string {
  const name = filename.toLowerCase()
  return isZip(name, bytes) ? unzipFirstXml(bytes) : decompressReport(name, bytes)
}

/** Report XML of a raw report mail: its first `.gz`, `.zip` or `.xml` attachment. */
async function reportXmlFromMime(source: Buffer): Promise<string> {
  const mail = await parseReportMail(source)
  for (const attachment of mail.attachments ?? []) {
    const name = (attachment.filename ?? '').toLowerCase()
    if (name.endsWith('.gz') || name.endsWith('.zip') || name.endsWith('.xml')) {
      return reportXmlFromFile(name, new Uint8Array(attachment.content))
    }
  }
  throw new DmarcParseError('no DMARC report attachment found')
}

/** Longest text kept from a report field; real values are far shorter. */
function clip<T extends string | null | undefined>(value: T, max = 255): T {
  return (typeof value === 'string' && value.length > max ? value.slice(0, max) : value) as T
}

/** Most DKIM signatures and override reasons read from one record. */
const MAX_RECORD_DETAILS = 16

function serializeReport({ report, envelopeTo }: ParsedAggregate): ReportRow {
  const summary = summarize(report)
  const records: SerializedRecord[] = report.records.map((rec, index) => {
    const targetDomain = rec.headerFrom || report.meta.domain
    const dkimAuth = (rec.dkimAuth ?? []).slice(0, MAX_RECORD_DETAILS)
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
      sourceIp: clip(rec.sourceIp, 64),
      count: rec.count,
      disposition: clip(rec.disposition, 32),
      dkimResult: clip(rec.dkimResult, 32),
      spfResult: clip(rec.spfResult, 32),
      headerFrom: clip(rec.headerFrom),
      dkimDomain: clip(primaryDkim?.domain ?? rec.dkimDomain),
      spfDomain: clip(rec.spfDomain),
      dkimSelectors: [
        ...new Set(
          alignedDkimAuth
            .map((a) => clip(a.selector?.trim()))
            .filter((s): s is string => Boolean(s))
        )
      ],
      dkimPassSelectors: [
        ...new Set(
          alignedDkimAuth
            .filter((a) => (a.result ?? '').toLowerCase() === 'pass')
            .map((a) => clip(a.selector?.trim()))
            .filter((s): s is string => Boolean(s))
        )
      ],
      spfRawResult: clip(rec.spfAuth?.[0]?.result ?? null, 32),
      dkimRawResult: clip(primaryDkim?.result ?? null, 32),
      ...(envelopeTo[index] ? { envelopeTo: envelopeTo[index] } : {}),
      passesDmarc: recordPassesDmarc(rec),
      reasons: (rec.reasons ?? [])
        .slice(0, MAX_RECORD_DETAILS)
        .map((r) => ({ type: clip(r.type, 64), comment: clip(r.comment, 512) }))
    }
  })

  return {
    reportId: clip(report.meta.reportId),
    orgName: clip(report.meta.orgName),
    domain: clip(report.meta.domain),
    dateBegin: toIso(report.meta.dateBegin) ?? '',
    dateEnd: toIso(report.meta.dateEnd) ?? '',
    total: summary.total,
    passing: summary.passing,
    failing: summary.failing,
    passRate: summary.passRate,
    policyP: clip(report.meta.policyP, 32),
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
    const report = parseAggregateXml(await reportXmlFromMime(source))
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
    const xml = reportXmlFromFile(name, new Uint8Array(data))
    return { kind: 'aggregate', report: parseAggregateXml(xml) }
  }
  if (lower.endsWith('.xml')) {
    return { kind: 'aggregate', report: parseAggregateXml(data.toString('utf8')) }
  }
  // Heuristic for extension-less payloads.
  const head = data.subarray(0, Math.min(data.length, 256))
  if (head[0] === 0x1f && head[1] === 0x8b) {
    const xml = reportXmlFromFile(`${name}.gz`, new Uint8Array(data))
    return { kind: 'aggregate', report: parseAggregateXml(xml) }
  }
  if (head[0] === 0x50 && head[1] === 0x4b) {
    const xml = reportXmlFromFile(`${name}.zip`, new Uint8Array(data))
    return { kind: 'aggregate', report: parseAggregateXml(xml) }
  }
  const asText = data.toString('utf8', 0, Math.min(data.length, 512)).toLowerCase()
  if (asText.includes('content-type:') || asText.includes('mime-version:')) {
    return parseMimeBuffer(data)
  }
  return { kind: 'aggregate', report: parseAggregateXml(data.toString('utf8')) }
}
