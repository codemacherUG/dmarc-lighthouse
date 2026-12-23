import { describe, expect, it } from 'vitest'
import {
  assessRollout,
  readCurrentPolicy,
  reportsForRollout,
  rolloutStageSince,
  simulateRolloutReports
} from '../src/shared/rollout'
import type {
  DnsCheckResult,
  DnsDriftEvent,
  ReportRow,
  SerializedRecord
} from '../src/shared/types'

const NOW = new Date('2026-08-01T00:00:00.000Z')

function rec(overrides: Partial<SerializedRecord> = {}): SerializedRecord {
  return {
    sourceIp: '192.0.2.1',
    count: 1,
    disposition: 'none',
    dkimResult: 'pass',
    spfResult: 'pass',
    headerFrom: 'example.com',
    dkimDomain: 'example.com',
    spfDomain: 'example.com',
    dkimSelectors: ['sel1'],
    passesDmarc: true,
    reasons: [],
    ...overrides
  }
}

function report(overrides: Partial<ReportRow> = {}): ReportRow {
  const records = overrides.records ?? [rec()]
  let total = 0
  let passing = 0
  for (const r of records) {
    total += r.count
    if (r.passesDmarc) passing += r.count
  }
  return {
    reportId: 'r-1',
    orgName: 'google.com',
    domain: 'example.com',
    dateBegin: '2026-07-01T00:00:00.000Z',
    dateEnd: '2026-07-02T00:00:00.000Z',
    total,
    passing,
    failing: total - passing,
    passRate: total ? Math.round((passing / total) * 1000) / 10 : 0,
    policyP: 'none',
    ...overrides,
    records
  }
}

function dns(
  overrides: {
    record?: string | null
    /** Every TXT value at the name, when the check found more than the one record. */
    records?: string[]
    spf?: boolean
    dkim?: boolean
    treeWalked?: boolean
    lookupFailed?: boolean
  } = {}
): DnsCheckResult {
  const record =
    overrides.record === undefined
      ? 'v=DMARC1; p=none; rua=mailto:dmarc@example.com'
      : overrides.record
  const records = overrides.records ?? (record ? [record] : [])
  return {
    domain: 'example.com',
    dmarc: {
      found: records.length > 0,
      records,
      policy: record ? (/p=(\w+)/.exec(record)?.[1] ?? null) : null,
      rua: null,
      ruf: null,
      ...(overrides.treeWalked ? { treeWalked: true } : {})
    },
    spf: { found: overrides.spf ?? true, records: ['v=spf1 -all'] },
    dkim: { selectors: [{ selector: 'sel1', found: overrides.dkim ?? true, record: null }] },
    checkedAt: NOW.toISOString(),
    ...(overrides.lookupFailed ? { lookupFailed: true } : {})
  }
}

/** Healthy traffic plus a controlled share of legit-looking fails. */
function traffic(input: {
  pass: number
  risk?: number
  spoof?: number
  days?: number
  /** `p=` the reports name as published, and the disposition their fails got. */
  policy?: 'none' | 'quarantine' | 'reject'
}): ReportRow[] {
  const days = input.days ?? 20
  const start = new Date(NOW.getTime() - days * 86_400_000)
  const policy = input.policy ?? 'none'
  const records = [rec({ count: input.pass })]
  if (input.risk) {
    records.push(
      rec({
        sourceIp: '203.0.113.7',
        count: input.risk,
        disposition: policy,
        passesDmarc: false,
        dkimResult: 'fail',
        spfResult: 'fail',
        dkimDomain: 'sendgrid.net',
        spfDomain: 'sendgrid.net'
      })
    )
  }
  if (input.spoof) {
    records.push(
      rec({
        sourceIp: '198.51.100.9',
        count: input.spoof,
        passesDmarc: false,
        dkimResult: 'fail',
        spfResult: 'fail',
        dkimDomain: null,
        spfDomain: null
      })
    )
  }
  return [
    report({
      reportId: 'r-window',
      dateBegin: start.toISOString(),
      dateEnd: new Date(NOW.getTime() - 86_400_000).toISOString(),
      policyP: policy,
      records
    })
  ]
}

describe('readCurrentPolicy', () => {
  it('reads policy, legacy pct and rua from the published record', () => {
    const current = readCurrentPolicy(
      dns({ record: 'v=DMARC1; p=quarantine; pct=25; rua=mailto:d@example.com' })
    )
    expect(current).toMatchObject({
      found: true,
      policy: 'quarantine',
      pct: 25,
      testing: true,
      rua: 'd@example.com'
    })
  })

  it('reads t=y as testing on a full-pct record', () => {
    const current = readCurrentPolicy(
      dns({ record: 'v=DMARC1; p=quarantine; t=y; rua=mailto:d@example.com' })
    )
    expect(current).toMatchObject({ policy: 'quarantine', pct: 100, testing: true })
  })

  it('reads keyword values in any case', () => {
    const current = readCurrentPolicy(
      dns({ record: 'V=DMARC1; P=Reject; T=Y; ADKIM=S; rua=mailto:d@example.com' })
    )
    expect(current).toMatchObject({ found: true, policy: 'reject', testing: true })
  })

  it('reads the DMARC record and not another TXT value at the name', () => {
    const current = readCurrentPolicy(
      dns({
        records: [
          'v=spf1 include:_spf.example.net -all',
          'v=DMARC1; p=quarantine; rua=mailto:d@example.com'
        ]
      })
    )
    expect(current).toMatchObject({ policy: 'quarantine', rua: 'd@example.com' })
    expect(current.multipleRecords).toBe(false)
  })

  it('applies sp= of a record inherited from the parent domain', () => {
    const inherited = readCurrentPolicy(
      dns({ record: 'v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com', treeWalked: true })
    )
    expect(inherited).toMatchObject({ policy: 'none', inherited: true })

    const own = readCurrentPolicy(
      dns({ record: 'v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com' })
    )
    expect(own).toMatchObject({ policy: 'reject', inherited: false })

    const withoutSp = readCurrentPolicy(
      dns({ record: 'v=DMARC1; p=quarantine; rua=mailto:d@example.com', treeWalked: true })
    )
    expect(withoutSp.policy).toBe('quarantine')
  })

  it('reports a missing record and unknown DNS', () => {
    expect(readCurrentPolicy(dns({ record: null }))).toMatchObject({ found: false, policy: null })
    expect(readCurrentPolicy(null)).toMatchObject({ found: false, spfOk: null, dkimOk: null })
  })
})

describe('reportsForRollout', () => {
  it('keeps only the domain inside the window', () => {
    const rows = [
      report({ reportId: 'in', dateEnd: '2026-07-28T00:00:00.000Z' }),
      report({ reportId: 'old', dateEnd: '2026-06-01T00:00:00.000Z' }),
      report({ reportId: 'other', domain: 'other.example', dateEnd: '2026-07-28T00:00:00.000Z' })
    ]
    const out = reportsForRollout(rows, 'EXAMPLE.com', { now: NOW, windowDays: 30 })
    expect(out.map((r) => r.reportId)).toEqual(['in'])
  })
})

describe('assessRollout', () => {
  it('recommends publishing p=none when no record exists', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: [],
      dns: dns({ record: null }),
      now: NOW
    })
    expect(out.currentStage).toBeNull()
    expect(out.nextStage).toBe('monitor')
    expect(out.ready).toBe(true)
    expect(out.plan[0]).toMatchObject({
      state: 'next',
      record: 'v=DMARC1; p=none; rua=mailto:dmarc@example.com; adkim=r; aspf=r'
    })
  })

  it('waits for DNS before recommending anything', () => {
    const out = assessRollout({ domain: 'example.com', reports: [], dns: null, now: NOW })
    expect(out.ready).toBe(false)
    expect(out.blockers.map((b) => b.key)).toEqual(['dnsPending'])
  })

  it('advances from monitoring once the risky share is small enough', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 990, risk: 10 }),
      dns: dns(),
      now: NOW
    })
    expect(out.currentStage).toBe('monitor')
    expect(out.nextStage).toBe('quarantinePartial')
    expect(out.metrics.riskRate).toBe(1)
    expect(out.ready).toBe(true)
    expect(out.plan.map((s) => s.state)).toEqual(['current', 'next', 'later', 'later', 'later'])
  })

  it('gives no advice when the DNS lookup failed', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 1000 }),
      // The resolver did not answer: no record is known, which is not "no record".
      dns: dns({ record: null, lookupFailed: true }),
      now: NOW
    })
    expect(out.ready).toBe(false)
    expect(out.blockers).toEqual([{ key: 'dnsFailed' }])
  })

  it('blocks every step while several DMARC records are published', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 1000 }),
      dns: dns({
        records: [
          'v=DMARC1; p=none; rua=mailto:dmarc@example.com',
          'v=DMARC1; p=reject; rua=mailto:dmarc@example.com'
        ]
      }),
      now: NOW
    })
    expect(out.current.multipleRecords).toBe(true)
    expect(out.ready).toBe(false)
    expect(out.blockers).toEqual([{ key: 'multipleRecords' }])
  })

  it('blocks the step while too many legitimate senders still fail', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 900, risk: 100, policy: 'quarantine' }),
      dns: dns({ record: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com' }),
      now: NOW
    })
    expect(out.currentStage).toBe('quarantineFull')
    expect(out.nextStage).toBe('rejectPartial')
    expect(out.ready).toBe(false)
    // The fails are quarantined already. They still count: p=reject loses them for good.
    expect(out.metrics.risk).toBe(100)
    expect(out.blockers).toEqual([{ key: 'highRisk', actual: 10, limit: 1 }])
  })

  it('measures the risky share against the real mail, not against spoofing', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 970, risk: 30, spoof: 9000 }),
      dns: dns(),
      now: NOW
    })
    // 30 of 1000 real messages fail. Measured against all 10 000 it would be 0.3 %.
    expect(out.metrics).toMatchObject({ messages: 10_000, legitMessages: 1000, riskRate: 3 })
    expect(out.whatIf.find((s) => s.id === 'reject')).toMatchObject({ affectedRate: 3 })
  })

  it('takes mail that fails under a foreign domain as well for spoofing', () => {
    const outcome = (over: Partial<SerializedRecord>): { risk: number; spoof: number } => {
      const fail = rec({
        count: 40,
        sourceIp: '203.0.113.9',
        passesDmarc: false,
        dkimResult: 'fail',
        spfResult: 'fail',
        dkimDomain: null,
        spfDomain: 'mailer.example.net',
        dkimSelectors: [],
        ...over
      })
      const { risk, spoof } = assessRollout({
        domain: 'example.com',
        reports: [...traffic({ pass: 900 }), report({ reportId: 'x', records: [fail] })],
        dns: dns(),
        now: NOW
      }).metrics
      return { risk, spoof }
    }
    // The foreign domain itself does not authorise the host.
    expect(outcome({ spfRawResult: 'fail', dkimRawResult: 'none' })).toEqual({ risk: 0, spoof: 40 })
    // A service that authenticates as itself lacks alignment only: this is lost mail.
    expect(outcome({ spfRawResult: 'pass', dkimRawResult: 'none' })).toEqual({ risk: 40, spoof: 0 })
    // Neither an own web server without SPF nor an unknown result counts as forged.
    expect(outcome({ spfRawResult: 'none', dkimRawResult: 'none' })).toEqual({ risk: 40, spoof: 0 })
    expect(outcome({ spfRawResult: undefined })).toEqual({ risk: 40, spoof: 0 })
    // The domain's own envelope: a broken setup, whatever the raw result.
    expect(outcome({ spfDomain: 'example.com', spfRawResult: 'fail' })).toEqual({
      risk: 40,
      spoof: 0
    })
  })

  it('needs enough mail of the domain itself, not of forgers', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 60, spoof: 5000 }),
      dns: dns(),
      now: NOW
    })
    expect(out.blockers).toContainEqual({ key: 'lowVolume', actual: 60, limit: 100 })
  })

  it('counts days after the last change of policy or testing flag', () => {
    const change = (checkedAt: string, before: string | null, after: string): DnsDriftEvent => ({
      id: 1,
      domain: 'example.com',
      kind: 'dmarc-changed',
      checkedAt,
      title: '',
      detail: '',
      before,
      after
    })
    const since = rolloutStageSince([
      change('2026-07-28T00:00:00.000Z', 'v=DMARC1; p=quarantine; t=y', 'v=DMARC1; p=quarantine'),
      // Only the report address changed: the observation goes on.
      change(
        '2026-07-30T00:00:00.000Z',
        'v=DMARC1; p=quarantine',
        'v=DMARC1; p=quarantine; rua=mailto:d@example.com'
      )
    ])
    expect(since).toBe('2026-07-28T00:00:00.000Z')
    expect(rolloutStageSince([])).toBeNull()
    // Checks without a network, as earlier versions stored them.
    const record = 'v=DMARC1; p=quarantine'
    expect(
      rolloutStageSince([
        { ...change('2026-07-30T00:00:00.000Z', record, ''), after: null },
        change('2026-07-31T00:00:00.000Z', null, record)
      ])
    ).toBeNull()

    const daily = Array.from({ length: 25 }, (_, i) =>
      report({
        reportId: `d-${i}`,
        dateBegin: new Date(NOW.getTime() - (i + 1) * 86_400_000).toISOString(),
        dateEnd: new Date(NOW.getTime() - i * 86_400_000).toISOString(),
        policyP: 'quarantine',
        records: [rec({ count: 50 })]
      })
    )
    const input = {
      domain: 'example.com',
      reports: daily,
      dns: dns({ record: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com' }),
      now: NOW
    }
    expect(assessRollout(input).ready).toBe(true)
    expect(assessRollout({ ...input, stageSince: since }).blockers).toEqual([
      { key: 'shortWindow', actual: 4, limit: 14 }
    ])
  })

  it('names no stage while the published policy is unknown', () => {
    for (const unclear of [
      dns({ record: null, lookupFailed: true }),
      dns({ records: ['v=DMARC1; p=reject', 'v=DMARC1; p=none'] })
    ]) {
      const out = assessRollout({
        domain: 'example.com',
        reports: traffic({ pass: 900 }),
        dns: unclear,
        now: NOW
      })
      expect(out).toMatchObject({
        stageKnown: false,
        currentStage: null,
        nextStage: null,
        ready: false
      })
    }
  })

  it('does not call DKIM fine when no selector could be looked up', () => {
    const check = dns()
    check.dkim.selectors = [
      { selector: 'sel1', found: false, record: null, error: 'queryTxt ETIMEOUT' }
    ]
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 900 }),
      dns: check,
      now: NOW
    })
    expect(out.current.dkimOk).toBeNull()
    expect(out.blockers).toEqual([{ key: 'dkimLookupFailed' }])
  })

  it('counts the observation time from the reports under the published policy', () => {
    const day = (offset: number): string =>
      new Date(NOW.getTime() - offset * 86_400_000).toISOString()
    const daily = (offset: number, policyP: string): ReportRow =>
      report({
        reportId: `d-${offset}`,
        dateBegin: day(offset),
        dateEnd: day(offset - 1),
        policyP,
        records: [rec({ count: 50 })]
      })
    // 20 days at p=none, then 5 days at p=quarantine.
    const reports = [
      ...Array.from({ length: 20 }, (_, i) => daily(25 - i, 'none')),
      ...Array.from({ length: 5 }, (_, i) => daily(5 - i, 'quarantine'))
    ]
    const out = assessRollout({
      domain: 'example.com',
      reports,
      dns: dns({ record: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com' }),
      now: NOW
    })
    expect(out.metrics).toMatchObject({ daysObserved: 25, daysAtPolicy: 5 })
    expect(out.blockers).toEqual([{ key: 'shortWindow', actual: 5, limit: 14 }])
  })

  it('asks for a time span and for several days with reports in it', () => {
    const at = (offset: number): string =>
      new Date(NOW.getTime() - offset * 86_400_000).toISOString()
    const on = (offset: number): ReportRow =>
      report({
        reportId: `r-${offset}`,
        dateBegin: at(offset),
        dateEnd: at(offset - 1),
        records: [rec({ count: 500 })]
      })
    // A window that claims to end next year covers nothing beyond today.
    const future = report({
      reportId: 'future',
      dateBegin: at(1),
      dateEnd: '2027-08-01T00:00:00.000Z',
      records: [rec({ count: 500 })]
    })
    const assess = (reports: ReportRow[]): ReturnType<typeof assessRollout> =>
      assessRollout({ domain: 'example.com', reports, dns: dns(), now: NOW })

    const sparse = assess([on(28), on(2), future])
    expect(sparse.metrics).toMatchObject({ daysObserved: 3, daysAtPolicy: 3, spanAtPolicy: 28 })
    expect(sparse.blockers).toEqual([{ key: 'fewReportDays', actual: 3, limit: 4 }])

    // A weekly newsletter never has 14 days with reports, but it can be judged.
    expect(assess([on(28), on(21), on(14), on(7)]).ready).toBe(true)
    expect(assess([on(4), on(3), on(2), on(1)]).blockers).toEqual([
      { key: 'shortWindow', actual: 4, limit: 14 }
    ])
  })

  it('does not count spoofing as a risk for the next step', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 800, spoof: 200 }),
      dns: dns(),
      now: NOW
    })
    expect(out.metrics.spoof).toBe(200)
    expect(out.metrics.risk).toBe(0)
    expect(out.ready).toBe(true)
  })

  it('keeps recipient-side relays out of the risk and names the recipients instead', () => {
    const [window] = traffic({ pass: 880, risk: 20 })
    const relayHop = (envelopeTo: string, count: number): SerializedRecord =>
      rec({
        sourceIp: '40.93.64.92',
        count,
        passesDmarc: false,
        dkimResult: 'fail',
        spfResult: 'fail',
        dkimRawResult: 'fail',
        spfRawResult: 'fail',
        envelopeTo,
        recipientRelay: true
      })
    window.records.push(relayHop('recipient.example', 90), relayHop('other.example', 10))

    const out = assessRollout({ domain: 'example.com', reports: [window], dns: dns(), now: NOW })

    // 10 % relays alone would exceed the 5 % limit of the next step. The hops are a second
    // count of mail that arrived directly, so they are no part of the base either.
    expect(out.metrics).toMatchObject({
      messages: 1000,
      legitMessages: 900,
      risk: 20,
      riskRate: 2.22,
      relay: 100
    })
    expect(out.metrics.relayRate).toBe(10)
    expect(out.metrics.riskByCategory).toEqual({ thirdParty: 20 })
    expect(out.relayRecipients).toEqual([
      { domain: 'recipient.example', count: 90 },
      { domain: 'other.example', count: 10 }
    ])
    expect(out.relayRecipientCount).toBe(2)
    expect(out.riskSources.map((s) => s.sourceIp)).toEqual(['203.0.113.7'])
    expect(out.blockers).toEqual([])
    expect(out.ready).toBe(true)
    expect(out.whatIf.find((s) => s.id === 'reject')).toMatchObject({ affected: 20 })

    const [simulated] = simulateRolloutReports([window], 'example.com', 'reject')
    expect(simulated.records.filter((r) => r.recipientRelay).map((r) => r.disposition)).toEqual([
      'none',
      'none'
    ])
  })

  it('lists the most frequent relay recipients and counts the rest', () => {
    const [window] = traffic({ pass: 900, risk: 0 })
    for (let i = 1; i <= 25; i += 1) {
      window.records.push(
        rec({
          sourceIp: '40.93.64.92',
          count: i,
          passesDmarc: false,
          dkimResult: 'fail',
          spfResult: 'fail',
          envelopeTo: `recipient-${i}.example`,
          recipientRelay: true
        })
      )
    }
    const out = assessRollout({ domain: 'example.com', reports: [window], dns: dns(), now: NOW })
    expect(out.relayRecipientCount).toBe(25)
    expect(out.relayRecipients).toHaveLength(20)
    expect(out.relayRecipients[0]).toEqual({ domain: 'recipient-25.example', count: 25 })
    expect(out.relayRecipients.at(-1)).toEqual({ domain: 'recipient-6.example', count: 6 })
  })

  it('requires enough volume and observation time', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 20, days: 3 }),
      dns: dns(),
      now: NOW
    })
    expect(out.blockers.map((b) => b.key)).toEqual(['lowVolume', 'shortWindow'])
    expect(out.ready).toBe(false)
  })

  it('flags a broken SPF or DKIM setup as a blocker', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 1000 }),
      dns: dns({ spf: false, dkim: false }),
      now: NOW
    })
    expect(out.blockers.map((b) => b.key)).toEqual(['noSpf', 'dkimMissing'])
  })

  it('keeps the published reporting and alignment tags in every planned step', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 1000 }),
      dns: dns({ record: 'v=DMARC1; p=none; rua=mailto:a@example.com,mailto:b@x.test; adkim=s' }),
      now: NOW
    })
    const rejectFull = out.plan.at(-1)
    expect(rejectFull).toMatchObject({
      id: 'rejectFull',
      host: '_dmarc.example.com',
      record: 'v=DMARC1; p=reject; rua=mailto:a@example.com,mailto:b@x.test; adkim=s; aspf=r'
    })
    expect(out.plan[3]?.record).toContain('t=y')
  })

  it('has nothing left to recommend at p=reject with full coverage', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 1000 }),
      dns: dns({ record: 'v=DMARC1; p=reject; rua=mailto:dmarc@example.com' }),
      now: NOW
    })
    expect(out.currentStage).toBe('rejectFull')
    expect(out.nextStage).toBeNull()
    expect(out.ready).toBe(false)
    expect(out.plan.map((s) => s.state)).toEqual(['done', 'done', 'done', 'done', 'current'])
  })

  it('lists the riskiest senders with their dominant category', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: traffic({ pass: 900, risk: 40, spoof: 60 }),
      dns: dns(),
      now: NOW
    })
    expect(out.riskSources).toEqual([
      { sourceIp: '203.0.113.7', count: 40, category: 'thirdParty', headerFrom: 'example.com' }
    ])
  })

  it('simulates p=reject and the effect of fixing the top risky senders first', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: [
        report({
          records: [
            rec({ count: 960 }),
            rec({
              sourceIp: '203.0.113.10',
              count: 30,
              passesDmarc: false,
              dkimResult: 'fail',
              spfResult: 'fail',
              dkimDomain: 'esp.example',
              spfDomain: 'esp.example'
            }),
            rec({
              sourceIp: '203.0.113.11',
              count: 8,
              passesDmarc: false,
              dkimResult: 'fail',
              spfResult: 'fail',
              dkimDomain: 'mail.example.com',
              spfDomain: 'example.com'
            }),
            rec({
              sourceIp: '198.51.100.1',
              count: 2,
              passesDmarc: false,
              dkimResult: 'fail',
              spfResult: 'fail',
              dkimDomain: null,
              spfDomain: null
            })
          ]
        })
      ],
      dns: dns(),
      now: NOW
    })

    const reject = out.whatIf.find((s) => s.id === 'reject')
    // 38 of the 998 messages that are no spoofing.
    expect(reject).toMatchObject({
      affected: 38,
      affectedRate: 3.81,
      fixPlan: { sourceCount: 2, messageCount: 38, riskRateAfter: 0 }
    })
    expect(reject?.affectedSources.map((s) => s.sourceIp)).toEqual(['203.0.113.10', '203.0.113.11'])
  })

  it('simulates strict DKIM alignment and sp=reject for otherwise passing traffic', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: [
        report({
          records: [
            rec({
              sourceIp: '203.0.113.20',
              count: 12,
              headerFrom: 'example.com',
              dkimDomain: 'mail.example.com',
              spfResult: 'fail',
              spfDomain: null
            }),
            rec({
              sourceIp: '203.0.113.21',
              count: 7,
              headerFrom: 'news.example.com',
              passesDmarc: false,
              dkimResult: 'fail',
              dkimDomain: null,
              spfResult: 'fail',
              spfDomain: 'mail.example.net'
            }),
            rec({ count: 981 })
          ]
        })
      ],
      dns: dns(),
      now: NOW
    })

    expect(out.whatIf.find((s) => s.id === 'strictDkim')).toMatchObject({ affected: 12 })
    expect(out.whatIf.find((s) => s.id === 'subdomainReject')).toMatchObject({
      affected: 7,
      affectedRate: 0.7
    })
  })

  it('finds failing subdomains of a domain that is a subdomain itself', () => {
    const out = assessRollout({
      domain: 'shop.example.com',
      reports: [
        report({
          domain: 'shop.example.com',
          records: [
            rec({ count: 990, headerFrom: 'shop.example.com', dkimDomain: 'shop.example.com' }),
            rec({
              sourceIp: '203.0.113.21',
              count: 10,
              headerFrom: 'news.shop.example.com',
              passesDmarc: false,
              dkimResult: 'fail',
              dkimDomain: null,
              spfResult: 'fail',
              spfDomain: 'mail.example.net'
            })
          ]
        })
      ],
      dns: dns(),
      now: NOW
    })
    expect(out.whatIf.find((s) => s.id === 'subdomainReject')).toMatchObject({ affected: 10 })
  })

  it('plans an own record for a subdomain without the tags of the inherited one', () => {
    const out = assessRollout({
      domain: 'example.com',
      reports: [],
      dns: dns({
        record: 'v=DMARC1; p=reject; sp=quarantine; np=reject; rua=mailto:d@example.com',
        treeWalked: true
      }),
      now: NOW
    })
    expect(out.currentStage).toBe('quarantineFull')
    expect(out.plan.at(-1)?.record).toBe(
      'v=DMARC1; p=reject; rua=mailto:d@example.com; adkim=r; aspf=r'
    )
  })

  it('rewrites reports for dashboard p=reject simulation', () => {
    const [simulated] = simulateRolloutReports(
      traffic({ pass: 960, risk: 40, spoof: 10 }),
      'example.com',
      'reject'
    )
    const rejected = simulated.records.find((r) => r.sourceIp === '203.0.113.7')
    const spoof = simulated.records.find((r) => r.sourceIp === '198.51.100.9')

    expect(rejected).toMatchObject({ passesDmarc: false, disposition: 'reject' })
    expect(spoof).toMatchObject({ passesDmarc: false, disposition: 'none' })
    expect(simulated.total).toBe(1010)
    expect(simulated.failing).toBe(50)
  })

  it('rewrites reports for dashboard strict DKIM simulation', () => {
    const rows = [
      report({
        records: [
          rec({
            count: 12,
            dkimDomain: 'mail.example.com',
            spfResult: 'fail',
            spfDomain: null
          }),
          rec({ count: 88 })
        ]
      })
    ]

    const [simulated] = simulateRolloutReports(rows, 'example.com', 'strictDkim')

    expect(simulated.passing).toBe(88)
    expect(simulated.failing).toBe(12)
    expect(simulated.records[0]).toMatchObject({ passesDmarc: false, dkimResult: 'fail' })
  })

  it('rewrites subdomain failures for dashboard sp=reject simulation', () => {
    const rows = [
      report({
        records: [
          rec({
            sourceIp: '203.0.113.21',
            count: 7,
            headerFrom: 'news.example.com',
            passesDmarc: false,
            dkimResult: 'fail',
            dkimDomain: null,
            spfResult: 'fail',
            spfDomain: 'mail.example.net'
          }),
          rec({ count: 93 })
        ]
      })
    ]

    const [simulated] = simulateRolloutReports(rows, 'example.com', 'subdomainReject')

    expect(simulated.records[0]).toMatchObject({ passesDmarc: false, disposition: 'reject' })
    expect(simulated.failing).toBe(7)
  })
})
