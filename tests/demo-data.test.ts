import { describe, expect, it } from 'vitest'
import * as demo from '../src/shared/demo-data'

/** Everything the screenshot mode can show, as one text. */
function allDemoText(): string {
  return JSON.stringify([
    demo.buildDemoReports(),
    demo.buildDemoForensic(),
    demo.buildDemoAnalyzeResult(),
    demo.buildDemoSettings('de'),
    demo.buildDemoSettings('en'),
    demo.DEMO_TRANSPORT,
    demo.DEMO_ROLLOUT_DNS,
    demo.buildDemoEmailInspect(),
    demo.DEMO_MX_PROBE
  ])
}

const DOCUMENTATION_OR_PRIVATE = [
  /^192\.0\.2\./,
  /^198\.51\.100\./,
  /^203\.0\.113\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^127\./
]

describe('demo data for README screenshots', () => {
  it('uses only documentation or private IPv4 addresses', () => {
    const ips = new Set(allDemoText().match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? [])
    expect(ips.size).toBeGreaterThan(0)
    const real = [...ips].filter((ip) => !DOCUMENTATION_OR_PRIVATE.some((re) => re.test(ip)))
    expect(real).toEqual([])
  })

  it('uses only IPv6 documentation addresses', () => {
    // At least three colons or a "::" — times such as 17:00:00 have two.
    const ips = (allDemoText().match(/\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b/gi) ?? []).filter(
      (ip) => ip.includes('::') || ip.split(':').length > 3
    )
    expect(ips.filter((ip) => !/^2001:db8:/i.test(ip))).toEqual([])
  })

  it('uses only example domains in email addresses', () => {
    const domains = new Set(
      (allDemoText().match(/[\w.+-]+@([\w-]+(?:\.[\w-]+)+)/g) ?? []).map((a) =>
        a.split('@')[1].toLowerCase()
      )
    )
    const real = [...domains].filter((d) => !/(^|\.)example(\.(com|net|org))?$/.test(d))
    expect(real).toEqual([])
  })
})
