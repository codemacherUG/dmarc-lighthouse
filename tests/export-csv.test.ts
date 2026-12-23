import { describe, expect, it } from 'vitest'
import { parseLocalBuffers } from '../src/main/analyze'
import { csvEscape, exportReportsCsv } from '../src/main/export'

describe('CSV export', () => {
  it('writes text that would run as a formula as plain text', () => {
    expect(csvEscape('=HYPERLINK("http://evil.example","x")')).toBe(
      '"\'=HYPERLINK(""http://evil.example"",""x"")"'
    )
    expect(csvEscape('+1+1')).toBe("'+1+1")
    expect(csvEscape('-2+3')).toBe("'-2+3")
    expect(csvEscape('@SUM(A1)')).toBe("'@SUM(A1)")
    expect(csvEscape('\t=1')).toBe("'\t=1")
  })

  it('leaves numbers and ordinary text as they are', () => {
    expect(csvEscape(-5)).toBe('-5')
    expect(csvEscape(12.5)).toBe('12.5')
    expect(csvEscape('example.com')).toBe('example.com')
    expect(csvEscape('a, b')).toBe('"a, b"')
    expect(csvEscape(null)).toBe('')
  })

  it('applies it to what a report brings along', async () => {
    const xml = `<?xml version="1.0"?>
<feedback>
  <report_metadata>
    <org_name>=cmd|' /C calc'!A0</org_name>
    <email>noreply@reporter.example</email>
    <report_id>@id-1</report_id>
    <date_range><begin>1700000000</begin><end>1700086400</end></date_range>
  </report_metadata>
  <policy_published><domain>example.com</domain><p>none</p></policy_published>
  <record>
    <row>
      <source_ip>192.0.2.1</source_ip>
      <count>3</count>
      <policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results><spf><domain>example.com</domain><result>fail</result></spf></auth_results>
  </record>
</feedback>`
    const result = await parseLocalBuffers([{ name: 'a.xml', data: Buffer.from(xml) }])
    expect(result.reports).toHaveLength(1)
    const csv = exportReportsCsv(result)
    const row = csv.split('\n')[1]!
    expect(row.split(',example.com,')[0]).toBe("'@id-1,'=cmd|' /C calc'!A0")
  })
})
