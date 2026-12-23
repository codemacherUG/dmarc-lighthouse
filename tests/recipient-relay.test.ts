import { describe, expect, it } from 'vitest'
import { extractEnvelopeTo, parseLocalBuffers } from '../src/main/analyze'
import { reportToAggregateXml } from '../src/main/report-xml'
import {
  analyzeFromReports,
  buildProblemSources,
  categorizeFailure,
  groupProblemSources,
  isMailboxNoiseRecord
} from '../src/shared/analyze'
import { diagnoseSource } from '../src/shared/diagnosis'
import { markRecipientRelays } from '../src/shared/recipient-relay'
import { buildFindings } from '../src/shared/report-html'
import type { ReportRow, SerializedRecord } from '../src/shared/types'

/** Exchange Online egress — a mailbox provider's own IP. */
const MICROSOFT_IP = '40.93.64.92'
const SENDER_IP = '212.227.15.3'

function record(overrides: Partial<SerializedRecord> = {}): SerializedRecord {
  return {
    sourceIp: SENDER_IP,
    count: 1,
    disposition: 'none',
    dkimResult: 'pass',
    spfResult: 'pass',
    headerFrom: 'example.com',
    dkimDomain: 'example.com',
    spfDomain: 'example.com',
    dkimSelectors: ['s1'],
    dkimRawResult: 'pass',
    spfRawResult: 'pass',
    envelopeTo: 'recipient.example',
    passesDmarc: true,
    reasons: [],
    ...overrides
  }
}

/** The same mail again, handed on by the recipient's mailbox provider with a broken signature. */
function relayHop(overrides: Partial<SerializedRecord> = {}): SerializedRecord {
  return record({
    sourceIp: MICROSOFT_IP,
    dkimResult: 'fail',
    spfResult: 'fail',
    dkimRawResult: 'fail',
    spfRawResult: 'fail',
    passesDmarc: false,
    ...overrides
  })
}

function report(records: SerializedRecord[], overrides: Partial<ReportRow> = {}): ReportRow {
  let total = 0
  let passing = 0
  for (const rec of records) {
    total += rec.count
    if (rec.passesDmarc) passing += rec.count
  }
  return {
    reportId: 'r1',
    orgName: 'Enterprise Outlook',
    domain: 'example.com',
    dateBegin: new Date(Date.now() - 2 * 86_400_000).toISOString(),
    dateEnd: new Date(Date.now() - 86_400_000).toISOString(),
    total,
    passing,
    failing: total - passing,
    passRate: total ? Math.round((passing / total) * 1000) / 10 : 0,
    policyP: 'none',
    records: markRecipientRelays(records, 'example.com'),
    ...overrides
  }
}

describe('markRecipientRelays', () => {
  it('flags a failure on a mailbox-provider IP when the recipient also got the mail directly', () => {
    const [direct, hop] = markRecipientRelays([record(), relayHop()], 'example.com')
    expect(direct.recipientRelay).toBeUndefined()
    expect(hop.recipientRelay).toBe(true)
  })

  it('flags an unsigned relay hop as well', () => {
    const records = [
      record({ dkimDomain: null, dkimRawResult: null, dkimResult: 'fail', dkimSelectors: [] }),
      relayHop({ dkimDomain: null, dkimRawResult: null, dkimSelectors: [] })
    ]
    expect(markRecipientRelays(records, 'example.com')[1].recipientRelay).toBe(true)
  })

  it('needs the signature of the direct delivery, not one of another sending system', () => {
    // A second system of the sender on a provider IP, signing with its own broken selector
    // while SPF misses it: the sender's setup, even though another path passes.
    const ownTenant = relayHop({ dkimSelectors: ['selector1'] })
    expect(markRecipientRelays([record(), ownTenant], 'example.com')[1].recipientRelay).toBe(
      undefined
    )
    expect(categorizeFailure(ownTenant, 'example.com')).toBe('broken')

    // Any passing delivery with that signature is enough, in any spelling of the selector.
    const records = [
      record({ sourceIp: '212.227.15.4', dkimSelectors: [] }),
      record({ dkimSelectors: ['Selector1', 's1'] }),
      ownTenant
    ]
    expect(markRecipientRelays(records, 'example.com')[2].recipientRelay).toBe(true)
  })

  it('needs a passing delivery to the same recipient domain from another IP', () => {
    const noDirect = markRecipientRelays([relayHop()], 'example.com')
    expect(noDirect[0].recipientRelay).toBeUndefined()

    const otherRecipient = markRecipientRelays(
      [record({ envelopeTo: 'other.example' }), relayHop()],
      'example.com'
    )
    expect(otherRecipient[1].recipientRelay).toBeUndefined()

    const sameIp = markRecipientRelays(
      [record({ sourceIp: MICROSOFT_IP }), relayHop()],
      'example.com'
    )
    expect(sameIp[1].recipientRelay).toBeUndefined()

    const otherFrom = markRecipientRelays(
      [record({ headerFrom: 'news.other.example', spfDomain: 'other.example' }), relayHop()],
      'example.com'
    )
    expect(otherFrom[1].recipientRelay).toBeUndefined()
  })

  it('does not flag when the receiver reports no recipient domain', () => {
    const records = [record({ envelopeTo: undefined }), relayHop({ envelopeTo: undefined })]
    expect(markRecipientRelays(records, 'example.com')[1].recipientRelay).toBeUndefined()
  })

  it('leaves senders of their own alone: own server, rewritten envelope, foreign signature', () => {
    const ownServer = markRecipientRelays(
      [record(), relayHop({ sourceIp: '203.0.113.7' })],
      'example.com'
    )
    expect(ownServer[1].recipientRelay).toBeUndefined()

    const rewrittenEnvelope = markRecipientRelays(
      [record(), relayHop({ spfDomain: 'forwarder.example', spfRawResult: 'pass' })],
      'example.com'
    )
    expect(rewrittenEnvelope[1].recipientRelay).toBeUndefined()

    const tenantWithoutDkim = markRecipientRelays(
      [record(), relayHop({ dkimDomain: 'tenant.onmicrosoft.com', dkimRawResult: 'pass' })],
      'example.com'
    )
    expect(tenantWithoutDkim[1].recipientRelay).toBeUndefined()
  })

  it('matches the From domain against the policy domain when header_from is missing', () => {
    const records = [record({ headerFrom: null }), relayHop({ headerFrom: null })]
    expect(markRecipientRelays(records, 'example.com')[1].recipientRelay).toBe(true)
  })

  it('returns the same array when nothing changes and drops a stale flag', () => {
    const plain = [record(), record({ sourceIp: '198.51.100.9' })]
    expect(markRecipientRelays(plain, 'example.com')).toBe(plain)

    const marked = markRecipientRelays([record(), relayHop()], 'example.com')
    expect(markRecipientRelays(marked, 'example.com')).toBe(marked)

    const stale = markRecipientRelays([relayHop({ recipientRelay: true })], 'example.com')
    expect(stale[0]).not.toHaveProperty('recipientRelay')
  })
})

describe('markRecipientRelays on a large report', () => {
  it('stays linear in the number of records', () => {
    const records: SerializedRecord[] = []
    for (let i = 0; i < 10_000; i += 1) {
      const ip = `198.51.${Math.floor(i / 250)}.${i % 250}`
      records.push(record({ sourceIp: ip }), relayHop({ sourceIp: `40.93.${ip.slice(7)}` }))
    }

    const started = performance.now()
    const marked = markRecipientRelays(records, 'example.com')

    // Comparing every failure with every direct delivery took over ten seconds here,
    // and the cache load pays that for each report on every start.
    expect(performance.now() - started).toBeLessThan(1500)
    expect(marked.filter((r) => r.recipientRelay)).toHaveLength(10_000)
  })

  it('keeps telling a relay from a second system when a domain signs in many ways', () => {
    const records: SerializedRecord[] = []
    // More signature variants than the comparison keeps: the surplus is not looked at.
    for (let i = 0; i < 40; i += 1) {
      records.push(record({ sourceIp: `198.51.100.${i}`, dkimSelectors: [`sel${i}`] }))
    }
    records.push(relayHop({ dkimSelectors: ['sel3'] }), relayHop({ dkimSelectors: ['other'] }))

    const marked = markRecipientRelays(records, 'example.com')

    expect(marked.at(-2)?.recipientRelay).toBe(true)
    expect(marked.at(-1)?.recipientRelay).toBeUndefined()
  })
})

describe('recipient relays in the analysis', () => {
  it('gets its own failure category, after a forwarding reason', () => {
    const hop = relayHop({ recipientRelay: true })
    expect(categorizeFailure(hop, 'example.com')).toBe('recipientRelay')
    expect(categorizeFailure(relayHop(), 'example.com')).toBe('broken')
    expect(
      categorizeFailure({ ...hop, reasons: [{ type: 'forwarded', comment: null }] }, 'example.com')
    ).toBe('forwarder')
  })

  it('counts as mail noise while delivered, for enabled mailbox providers only', () => {
    const hop = relayHop({ recipientRelay: true })
    expect(isMailboxNoiseRecord(hop)).toBe(true)
    expect(isMailboxNoiseRecord(relayHop())).toBe(false)
    expect(isMailboxNoiseRecord({ ...hop, disposition: 'quarantine' })).toBe(false)
    expect(isMailboxNoiseRecord(hop, undefined, undefined, new Set(['google']))).toBe(false)
  })

  it('lists recipient domains per problem source and merges them across grouped IPs', () => {
    const reports = [
      report([
        record({ count: 9 }),
        relayHop({ count: 5 }),
        relayHop({ sourceIp: '40.93.64.68', count: 2 }),
        record({ envelopeTo: 'second.example' }),
        relayHop({ sourceIp: '40.93.64.68', count: 3, envelopeTo: 'second.example' })
      ])
    ]
    const rows = buildProblemSources(reports)
    expect(rows.map((r) => [r.sourceIp, r.count, r.category, r.recipients])).toEqual([
      [MICROSOFT_IP, 5, 'recipientRelay', [{ domain: 'recipient.example', count: 5 }]],
      [
        '40.93.64.68',
        5,
        'recipientRelay',
        [
          { domain: 'second.example', count: 3 },
          { domain: 'recipient.example', count: 2 }
        ]
      ]
    ])

    const grouped = groupProblemSources(rows, () => ({
      asn: 8075,
      provider: 'Microsoft 365',
      cloudProvider: null
    }))
    expect(grouped).toHaveLength(1)
    expect(grouped[0].count).toBe(10)
    expect(grouped[0].recipients).toEqual([
      { domain: 'recipient.example', count: 7 },
      { domain: 'second.example', count: 3 }
    ])
  })

  it('omits recipients when the receiver does not report them', () => {
    const rows = buildProblemSources([
      report([relayHop({ envelopeTo: undefined, sourceIp: '203.0.113.7' })])
    ])
    expect(rows[0]).not.toHaveProperty('recipients')
  })

  it('diagnoses a relay at the recipient and names the recipients', () => {
    const [, hop] = markRecipientRelays([record(), relayHop({ count: 4 })], 'example.com')
    const diag = diagnoseSource([hop], 'example.com', { name: 'Microsoft 365', kind: 'mailbox' })
    expect(diag?.category).toBe('recipientRelay')
    expect(diag?.verdict).toBe('recipientRelay')
    expect(diag?.action).toBe('clarifyWithRecipient')
    expect(diag?.recipients).toEqual([{ domain: 'recipient.example', count: 4 }])
  })

  it('reports relays as their own finding, not as broken own sources', () => {
    const result = analyzeFromReports([report([record({ count: 20 }), relayHop({ count: 6 })])])
    const findings = buildFindings({ result })
    expect(findings.map((f) => f.key)).not.toContain('pdf.finding.broken')
    expect(findings.find((f) => f.key === 'pdf.finding.recipientRelay')?.params).toEqual({
      count: 6,
      recipients: 'recipient.example'
    })
  })

  it('counts only the relay messages of a source that also fails for other reasons', () => {
    // Same provider IP: 3 relay hops, and 10 failures to a recipient with no direct delivery.
    const result = analyzeFromReports([
      report([
        record({ count: 20 }),
        relayHop({ count: 3 }),
        relayHop({ count: 10, envelopeTo: 'elsewhere.example' })
      ])
    ])
    expect(result.dashboard.problemSources.map((s) => [s.category, s.count])).toEqual([
      ['broken', 13]
    ])
    expect(
      buildFindings({ result }).find((f) => f.key === 'pdf.finding.recipientRelay')?.params
    ).toMatchObject({ count: 3 })
  })
})

function recordXml(input: {
  ip: string
  count: number
  dkim: string
  spf: string
  envelopeTo?: string
}): string {
  const envelopeTo = input.envelopeTo ? `<envelope_to>${input.envelopeTo}</envelope_to>` : ''
  return `<record>
    <row>
      <source_ip>${input.ip}</source_ip>
      <count>${input.count}</count>
      <policy_evaluated><disposition>none</disposition><dkim>${input.dkim}</dkim><spf>${input.spf}</spf></policy_evaluated>
    </row>
    <identifiers>${envelopeTo}<envelope_from>example.com</envelope_from><header_from>example.com</header_from></identifiers>
    <auth_results>
      <dkim><domain>example.com</domain><selector>s1</selector><result>${input.dkim}</result></dkim>
      <spf><domain>example.com</domain><scope>mfrom</scope><result>${input.spf}</result></spf>
    </auth_results>
  </record>`
}

function feedbackXml(records: string[]): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>Enterprise Outlook</org_name>
    <report_id>relay-1</report_id>
    <date_range><begin>1700000000</begin><end>1700086400</end></date_range>
  </report_metadata>
  <policy_published><domain>example.com</domain><p>none</p></policy_published>
  ${records.join('\n  ')}
</feedback>`
}

describe('envelope_to in aggregate reports', () => {
  it('reads the recipient domain of each record in document order', () => {
    const xml = feedbackXml([
      recordXml({
        ip: SENDER_IP,
        count: 2,
        dkim: 'pass',
        spf: 'pass',
        envelopeTo: 'Recipient.Example.'
      }),
      recordXml({ ip: MICROSOFT_IP, count: 1, dkim: 'fail', spf: 'fail' }),
      '<!-- <record><identifiers><envelope_to>comment.example</envelope_to></identifiers></record> -->',
      recordXml({
        ip: MICROSOFT_IP,
        count: 1,
        dkim: 'fail',
        spf: 'fail',
        envelopeTo: 'not a domain'
      })
    ])
    expect(extractEnvelopeTo(xml)).toEqual(['recipient.example', null, null])
  })

  it('reads CDATA values and tags with attributes, and ignores look-alike tag names', () => {
    const xml = `<feedback><records>
      <record id="1"><identifiers><envelope_to xml:space="preserve"><![CDATA[ Recipient.Example ]]></envelope_to></identifiers></record >
      <record><identifiers><envelope_tox>other.example</envelope_tox></identifiers></record>
    </records></feedback>`
    expect(extractEnvelopeTo(xml)).toEqual(['recipient.example', null])
  })

  it('stays fast on opening tags that never close', () => {
    // Well-formed for an XML parser (the tags are CDATA text), but each one made a lazy
    // regular expression rescan the rest of the report.
    const hostile = [
      `<record>${'<envelope_to>'.repeat(100_000)}</record>`,
      `<extra><![CDATA[${'<record>'.repeat(200_000)}]]></extra>`,
      `<extra><![CDATA[${'<!-- '.repeat(200_000)}]]></extra>`,
      `<record><identifiers><envelope_to>${'a'.repeat(2_000_000)}</envelope_to></identifiers></record>`
    ]
    for (const tail of hostile) {
      const xml = feedbackXml([
        recordXml({ ip: SENDER_IP, count: 1, dkim: 'pass', spf: 'pass', envelopeTo: 'a.example' }),
        tail
      ])
      const started = performance.now()
      expect(extractEnvelopeTo(xml)[0]).toBe('a.example')
      expect(performance.now() - started).toBeLessThan(1000)
    }
  })

  it('stores it on the parsed records and recognizes the relay hop', async () => {
    const xml = feedbackXml([
      recordXml({
        ip: SENDER_IP,
        count: 2,
        dkim: 'pass',
        spf: 'pass',
        envelopeTo: 'recipient.example'
      }),
      recordXml({
        ip: MICROSOFT_IP,
        count: 3,
        dkim: 'fail',
        spf: 'fail',
        envelopeTo: 'recipient.example'
      }),
      recordXml({ ip: '203.0.113.7', count: 1, dkim: 'fail', spf: 'fail' })
    ])
    const result = await parseLocalBuffers([{ name: 'report.xml', data: Buffer.from(xml) }])
    const records = result.reports[0].records
    expect(records.map((r) => [r.envelopeTo, r.recipientRelay])).toEqual([
      ['recipient.example', undefined],
      ['recipient.example', true],
      [undefined, undefined]
    ])
    expect(result.dashboard.problemSources.map((r) => [r.sourceIp, r.category])).toEqual([
      [MICROSOFT_IP, 'recipientRelay'],
      ['203.0.113.7', 'broken']
    ])
  })

  it('survives the XML export and re-import', async () => {
    const original = report([record({ count: 2 }), relayHop({ count: 3 })])
    const xml = reportToAggregateXml(original)
    expect(extractEnvelopeTo(xml)).toEqual(['recipient.example', 'recipient.example'])
    const result = await parseLocalBuffers([{ name: 'export.xml', data: Buffer.from(xml) }])
    expect(result.reports[0].records.map((r) => r.recipientRelay)).toEqual([undefined, true])
  })
})
