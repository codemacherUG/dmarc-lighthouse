import { deflateRawSync, gzipSync } from 'zlib'
import { describe, expect, it } from 'vitest'
import { parseLocalBuffers, parseMimeSources } from '../src/main/analyze'
import { parseForensicEmail } from '../src/main/forensic'
import { reportToAggregateXml, reportZipBasename } from '../src/main/report-xml'
import { crc32 } from '../src/main/zip'
import type { ReportRow, SerializedRecord } from '../src/shared/types'

/**
 * Reports arrive as mail from anyone who knows the `rua` address. These cases are what such
 * a sender can do with a few kilobytes; none of them may stall the app or damage its cache.
 */

function record(overrides: Partial<SerializedRecord> = {}): SerializedRecord {
  return {
    sourceIp: '192.0.2.10',
    count: 2,
    disposition: 'none',
    dkimResult: 'pass',
    spfResult: 'pass',
    headerFrom: 'example.com',
    dkimDomain: 'example.com',
    spfDomain: 'example.com',
    dkimSelectors: ['s1'],
    dkimRawResult: 'pass',
    spfRawResult: 'pass',
    passesDmarc: true,
    reasons: [],
    ...overrides
  }
}

function reportXml(records: SerializedRecord[] = [record()], reportId = 'r1'): string {
  const row: ReportRow = {
    reportId,
    orgName: 'Receiver',
    domain: 'example.com',
    dateBegin: '2026-12-01T00:00:00.000Z',
    dateEnd: '2026-12-02T00:00:00.000Z',
    total: 0,
    passing: 0,
    failing: 0,
    passRate: 0,
    policyP: 'none',
    records
  }
  return reportToAggregateXml(row)
}

interface ZipEntry {
  name: string
  /** Bytes stored for the entry: a raw deflate stream, or anything else for a broken one. */
  stream: Buffer
  /** Uncompressed size the directory declares. */
  size: number
}

function zipEntry(name: string, content: string, declaredSize?: number): ZipEntry {
  const data = Buffer.from(content, 'utf8')
  return { name, stream: deflateRawSync(data), size: declaredSize ?? data.length }
}

/** A zip archive written field by field, so that its directory can say what it likes. */
function zipOf(entries: ZipEntry[]): Buffer {
  const locals: Buffer[] = []
  const directory: Buffer[] = []
  let offset = 0
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8')
    const checksum = crc32(entry.stream)
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(8, 8)
    local.writeUInt32LE(checksum, 14)
    local.writeUInt32LE(entry.stream.length, 18)
    local.writeUInt32LE(entry.size, 22)
    local.writeUInt16LE(name.length, 26)
    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(8, 10)
    central.writeUInt32LE(checksum, 16)
    central.writeUInt32LE(entry.stream.length, 20)
    central.writeUInt32LE(entry.size, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE(offset, 42)
    locals.push(local, name, entry.stream)
    directory.push(central, name)
    offset += local.length + name.length + entry.stream.length
  }
  const directoryBytes = Buffer.concat(directory)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(entries.length, 8)
  end.writeUInt16LE(entries.length, 10)
  end.writeUInt32LE(directoryBytes.length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, directoryBytes, end])
}

const LIMIT_BYTES = 20 * 1024 * 1024

describe('limits for one aggregate report', () => {
  it('reads a plain, a gzipped and a zipped report', async () => {
    const xml = reportXml()
    const result = await parseLocalBuffers([
      { name: 'a.xml', data: Buffer.from(reportXml([record()], 'plain')) },
      { name: 'b.xml.gz', data: gzipSync(Buffer.from(reportXml([record()], 'gzip'))) },
      { name: 'c.zip', data: zipOf([zipEntry('report.xml', xml)]) }
    ])
    expect(result.errors).toEqual([])
    expect(result.reports.map((r) => r.reportId).sort()).toEqual(['gzip', 'plain', 'r1'])
  })

  it('keeps sums finite when a report claims absurd message counts', async () => {
    const xml = reportXml([record({ count: 7 }), record({ count: 7, sourceIp: '192.0.2.11' })])
    const crafted = xml.replaceAll('<count>7</count>', '<count>1e308</count>')
    expect(crafted).not.toBe(xml)

    const result = await parseLocalBuffers([{ name: 'r.xml', data: Buffer.from(crafted) }])

    // Two such counts add up to Infinity, which the cache cannot store.
    expect(result.reports).toHaveLength(1)
    expect(result.reports[0].records.map((r) => r.count)).toEqual([1_000_000_000, 1_000_000_000])
    expect(result.reports[0].total).toBe(2_000_000_000)
    expect(Number.isFinite(result.aggregate.total)).toBe(true)
    expect(Number.isFinite(result.aggregate.failing)).toBe(true)
  })

  it('refuses a report with more records than any receiver sends', async () => {
    const xml = reportXml()
    // 100 001 empty records are 900 kB of text and a kilobyte of gzip.
    const crafted = xml.replace('</feedback>', `${'<record/>'.repeat(100_001)}</feedback>`)
    const result = await parseLocalBuffers([
      { name: 'bomb.xml.gz', data: gzipSync(Buffer.from(crafted)) }
    ])
    expect(result.reports).toEqual([])
    expect(result.skipped).toBe(1)
    expect(result.errors[0]).toContain('100000 records')
  })

  it('refuses a report beyond the size limit', async () => {
    const padded = `${reportXml()}<!--${'x'.repeat(LIMIT_BYTES)}-->`
    const result = await parseLocalBuffers([{ name: 'big.xml.gz', data: gzipSync(padded) }])
    expect(result.reports).toEqual([])
    expect(result.errors[0]).toContain('size limit')
  })

  it('cuts text fields to a sane length', async () => {
    const long = `${'a'.repeat(10_000)}.example.com`
    const xml = reportXml([record({ headerFrom: long, dkimDomain: long, spfDomain: long })])
    const result = await parseLocalBuffers([{ name: 'r.xml', data: Buffer.from(xml) }])
    const [rec] = result.reports[0].records
    expect(rec.headerFrom).toHaveLength(255)
    expect(rec.dkimDomain).toHaveLength(255)
    expect(rec.spfDomain).toHaveLength(255)
  })
})

describe('zipped reports', () => {
  it('unpacks the first .xml entry and none of the others', async () => {
    const broken: ZipEntry = { name: 'second.xml', stream: Buffer.from('not deflate'), size: 64 }
    const data = zipOf([
      zipEntry('readme.txt', 'no report'),
      zipEntry('report.xml', reportXml()),
      broken,
      // Claims more than the limit; never looked at once a report was found.
      { name: 'third.xml', stream: Buffer.alloc(32 * 1024), size: LIMIT_BYTES + 1 }
    ])
    const result = await parseLocalBuffers([{ name: 'r.zip', data }])
    expect(result.errors).toEqual([])
    expect(result.reports.map((r) => r.reportId)).toEqual(['r1'])
  })

  it('refuses an entry that declares more than the size limit', async () => {
    const data = zipOf([
      { name: 'report.xml', stream: Buffer.alloc(32 * 1024), size: LIMIT_BYTES + 1 }
    ])
    const result = await parseLocalBuffers([{ name: 'r.zip', data }])
    expect(result.reports).toEqual([])
    expect(result.errors[0]).toContain('size limit')
  })

  it('does not unpack beyond the size an entry declares', async () => {
    // 64 MiB of spaces deflate to 64 kB; the directory claims a kilobyte.
    const data = zipOf([zipEntry('report.xml', ' '.repeat(64 * 1024 * 1024), 1024)])
    const before = process.memoryUsage().arrayBuffers
    const result = await parseLocalBuffers([{ name: 'r.zip', data }])
    expect(result.reports).toEqual([])
    expect(result.skipped).toBe(1)
    expect(process.memoryUsage().arrayBuffers - before).toBeLessThan(32 * 1024 * 1024)
  })

  it('reads a zipped report from a mail', async () => {
    const zip = zipOf([zipEntry('report.xml', reportXml())]).toString('base64')
    const mail = [
      'From: noreply@receiver.example',
      'To: reports@example.com',
      'Subject: Report domain: example.com',
      'MIME-Version: 1.0',
      'Content-Type: application/zip; name="report.zip"',
      'Content-Disposition: attachment; filename="report.zip"',
      'Content-Transfer-Encoding: base64',
      '',
      ...(zip.match(/.{1,76}/g) ?? []),
      ''
    ].join('\r\n')
    const result = await parseMimeSources([{ uid: 1, source: Buffer.from(mail) }])
    expect(result.errors).toEqual([])
    expect(result.reports.map((r) => r.reportId)).toEqual(['r1'])
  })
})

describe('text that would stall a pattern match', () => {
  it('reads a failure report whose From is a long run of angle brackets', () => {
    const hostile = '<'.repeat(200_000)
    const mail = [
      'From: reporter@receiver.example',
      'To: dmarc@example.com',
      'Subject: DMARC Failure Report',
      'MIME-Version: 1.0',
      'Content-Type: multipart/report; report-type=feedback-report; boundary="b1"',
      '',
      '--b1',
      'Content-Type: message/feedback-report',
      '',
      'Feedback-Type: auth-failure',
      `Original-Mail-From: ${hostile}`,
      'Source-IP: 203.0.113.50',
      'Reported-Domain: example.com',
      '',
      '--b1',
      'Content-Type: text/rfc822-headers',
      '',
      `From: ${hostile}`,
      'Subject: Invoice',
      '',
      '--b1--',
      ''
    ].join('\r\n')

    const started = performance.now()
    const row = parseForensicEmail(mail)

    // The former pattern needed about half a minute for this input.
    expect(performance.now() - started).toBeLessThan(2000)
    expect(row.sourceIp).toBe('203.0.113.50')
    expect(row.headerFrom?.length ?? 0).toBeLessThanOrEqual(998)
    expect(row.envelopeFrom?.length ?? 0).toBeLessThanOrEqual(998)
  })

  it('reads the address between angle brackets', () => {
    const mail = [
      'From: Receiver <reporter@receiver.example>',
      'Content-Type: multipart/report; report-type=feedback-report; boundary="b1"',
      '',
      '--b1',
      'Content-Type: message/feedback-report',
      '',
      'Feedback-Type: auth-failure',
      'Original-Mail-From: <> <bounce@evil.example>',
      'Source-IP: 203.0.113.50',
      '',
      '--b1',
      'Content-Type: text/rfc822-headers',
      '',
      'From: "Spoofed" <spoof@evil.example>',
      '',
      '--b1--',
      ''
    ].join('\r\n')
    const row = parseForensicEmail(mail)
    expect(row.envelopeFrom).toBe('bounce@evil.example')
    expect(row.headerFrom).toBe('spoof@evil.example')
    expect(row.orgName).toBe('reporter@receiver.example')
  })

  it('builds an export file name from a report id made of separators', () => {
    const row = {
      reportId: `${'/'.repeat(100_000)}x`,
      domain: 'example.com',
      dateBegin: '2026-12-01T00:00:00.000Z',
      dateEnd: '2026-12-02T00:00:00.000Z'
    } as ReportRow
    const started = performance.now()
    const name = reportZipBasename(row)
    expect(performance.now() - started).toBeLessThan(1000)
    expect(name.startsWith('example.com!report!')).toBe(true)
  })
})
