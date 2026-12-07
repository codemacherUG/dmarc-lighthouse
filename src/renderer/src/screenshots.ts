import {
  buildDemoAnalyzeResult,
  buildDemoEmailInspect,
  buildDemoSettings,
  DEMO_ROLLOUT_DNS,
  DEMO_MX_PROBE,
  DEMO_TRANSPORT
} from '../../shared/demo-data'
import { t, type AppLocale } from '../../shared/i18n'
import type { AppTheme } from '../../shared/theme'
import {
  DEFAULT_DATE_RANGE,
  type DnsHistoryResult,
  type IpInfo,
  type NewSendingSourceGroup
} from '../../shared/types'
import { applyUiLocale } from './chrome'
import { DEFAULT_DASHBOARD_UI_STATE, writeDashboardUiState } from './dashboard-ui-state'
import { escapeHtml } from './format'
import {
  dnsHistoryBody,
  dnsHistoryDialog,
  dnsHistoryTitle,
  dnsDialog,
  dnsDomainEl,
  dnsResultEl,
  dnsTransportEl,
  diagnosisDialog,
  domainDkimDialog,
  emailInspectDialog,
  filterRangeEl,
  filterDomainEl,
  simulationModeEl,
  rolloutDialog,
  settingsDialog,
  tlsRptDetailDialog
} from './dom'
import { renderDnsHistory } from './dns-history-view'
import { openEmailInspect, seedEmailInspect } from './email-inspect-ui'
import { openRollout, seedRolloutDns } from './rollout-ui'
import { mxProbeResultHtml, renderTransportSecurity } from './transport-view'
import { applySettings, fillGlobalForm, openSettings, showSettingsTab } from './settings-ui'
import { clearDrill, state } from './state'
import { applyTheme } from './theme'
import {
  applyView,
  openDiagnosis,
  openDomainSettingsScreenshotDemo,
  renderDetail,
  renderDomainAmpel,
  renderReports,
  showResult
} from './view'

function fillDnsDemo(): void {
  dnsDomainEl.value = 'example.com'
  const resolverLine = t('dns.resolverAuth', {
    ns: 'ns1.example.net, ns2.example.net',
    zone: 'example.com'
  })
  const dmarcLine = t('dns.dmarcFound', {
    policy: 'reject',
    rua: 'mailto:dmarc@example.com',
    ruf: 'mailto:dmarc@example.com'
  })
  const spfLine = t('dns.spfFound', { record: 'v=spf1 include:_spf.example.net -all' })
  const mxLine = t('dns.mxFound', { records: '10 mx1.example.net, 20 mx2.example.net' })
  const mxBlacklistLine = t('dns.mxBlacklistClean', { count: 2 })
  const dkimHtml = t('dns.dkimLine', {
    selector: '<span class="mono">selector1</span>',
    state: `<span class="pass">${escapeHtml(t('dns.dkimFound'))} (RSA 2048-bit)</span>`
  })
  const bimiHtml = `<span class="pass">${escapeHtml(
    `${t('dns.bimiFound', {
      selector: 'default',
      location: 'https://example.com/logo.svg',
      authority: 'https://example.com/vmc.pem'
    })} · SVG Tiny PS OK · VMC OK (2027-06-01)`
  )}</span>`
  const dnssecHtml = `<span class="pass">${escapeHtml(
    t('dns.dnssecValidated', { resolver: 'cloudflare-dns.com' })
  )}</span>`
  dnsResultEl.innerHTML = `<strong>example.com</strong><br /><span class="muted">${escapeHtml(resolverLine)}</span><br />${escapeHtml(dmarcLine)}<br /><span class="mono">${escapeHtml(spfLine)}</span><br /><span class="mono">${escapeHtml(mxLine)}</span><br />${escapeHtml(mxBlacklistLine)}<br />${dkimHtml}<br />${bimiHtml}<br />${dnssecHtml}`
  dnsResultEl.className = 'dns-result ok'
}

/** Helpers used by `npm run screenshots` (Electron capture script). */
export function installScreenshotApi(): void {
  window.__dmarcScreenshot = {
    async prepareDemo(locale: AppLocale = 'de'): Promise<void> {
      if (settingsDialog.open) settingsDialog.close()
      if (dnsDialog.open) dnsDialog.close()
      if (dnsHistoryDialog.open) dnsHistoryDialog.close()
      if (rolloutDialog.open) rolloutDialog.close()
      if (emailInspectDialog.open) emailInspectDialog.close()
      if (diagnosisDialog.open) diagnosisDialog.close()
      if (domainDkimDialog.open) domainDkimDialog.close()
      document.documentElement.classList.remove('screenshot-full', 'screenshot-dialog')
      document.body.classList.remove('screenshot-full')
      window.scrollTo({ top: 0, left: 0, behavior: 'instant' })
      applyUiLocale(locale)
      applySettings(buildDemoSettings(locale))
      fillGlobalForm(state.settings!.global)
      applyTheme('light')
      state.selectedReportId = null
      clearDrill()
      writeDashboardUiState(window.localStorage, DEFAULT_DASHBOARD_UI_STATE)
      filterRangeEl.value = DEFAULT_DATE_RANGE
      filterDomainEl.value = ''
      const demoResult = buildDemoAnalyzeResult()
      // Shows the "new sending sources" banner: one recognized service to accept,
      // one previously retired service reappearing, and one unrecognized provider.
      demoResult.newSourceIps = ['40.92.4.10', '40.92.4.11', '203.0.113.90', '198.51.100.77']
      demoResult.newSendingSources = [
        {
          provider: 'Microsoft 365',
          domain: 'example.com',
          ips: ['40.92.4.10', '40.92.4.11'],
          status: 'unknown',
          asn: 8075
        },
        {
          provider: 'Old ESP',
          domain: 'example.com',
          ips: ['203.0.113.90'],
          status: 'retired',
          asn: null
        },
        {
          provider: null,
          domain: 'contoso.example',
          ips: ['198.51.100.77'],
          status: 'unknown',
          asn: null
        }
      ] satisfies NewSendingSourceGroup[]
      showResult(demoResult, t('status.cached', { count: 12 }))
      fillDnsDemo()
      // Seed PTR / Geo labels without calling the network.
      const seedDemoIps = (): void => {
        const demoIp = (
          ip: string,
          ptr: string | null,
          provider: string | null,
          extra: Partial<IpInfo> = {}
        ): void => {
          state.ipLabelCache.set(ip, {
            ip,
            ptr,
            provider,
            senderKind: extra.senderKind ?? null,
            country: extra.country ?? null,
            countryCode: extra.countryCode ?? null,
            city: extra.city ?? null,
            lat: extra.lat ?? null,
            lon: extra.lon ?? null,
            asn: extra.asn ?? null,
            asOrg: extra.asOrg ?? null,
            cloudProvider: extra.cloudProvider ?? null,
            dnsblHits: extra.dnsblHits ?? [],
            geoSource: extra.geoSource ?? 'none'
          })
        }
        demoIp('192.0.2.10', 'mail-a.example.net', 'Example Net', {
          countryCode: 'DE',
          city: 'Berlin',
          lat: 52.52,
          lon: 13.405,
          asn: 64496,
          cloudProvider: null
        })
        demoIp('192.0.2.40', 'smtp.example.net', 'Example Net', {
          countryCode: 'DE',
          city: 'Frankfurt',
          lat: 50.11,
          lon: 8.68,
          asn: 64496
        })
        demoIp('192.0.2.41', 'smtp-b.example.net', 'Example Net', {
          countryCode: 'DE',
          city: 'München',
          lat: 48.137,
          lon: 11.575,
          asn: 64496
        })
        demoIp('192.0.2.80', 'mx.gmx.example', 'GMX', {
          countryCode: 'DE',
          city: 'Karlsruhe',
          lat: 49.0069,
          lon: 8.4037,
          asn: 6805
        })
        demoIp('198.51.100.20', null, null, {
          countryCode: 'US',
          city: 'Mountain View',
          lat: 37.386,
          lon: -122.084,
          asn: 15169,
          cloudProvider: 'Google',
          dnsblHits: []
        })
        demoIp('198.51.100.55', 'mta.yahoo.example', 'Yahoo', {
          countryCode: 'US',
          city: 'Sunnyvale',
          lat: 37.3688,
          lon: -122.0363,
          asn: 10310
        })
        demoIp('203.0.113.15', null, null, {
          countryCode: 'NL',
          city: 'Amsterdam',
          lat: 52.3676,
          lon: 4.9041,
          dnsblHits: ['spamhaus-zen']
        })
        demoIp('203.0.113.80', 'o1.em1234.sendgrid.net', 'SendGrid', {
          senderKind: 'esp',
          countryCode: 'FR',
          city: 'Paris',
          lat: 48.8566,
          lon: 2.3522
        })
        demoIp('2001:db8:1::10', 'ipv6.example.net', 'Example Net', {
          countryCode: 'DE',
          city: 'Berlin',
          lat: 52.52,
          lon: 13.405,
          asn: 64496
        })
        demoIp('2001:db8:2::22', 'ipv6-b.example.net', 'Example Net', {
          countryCode: 'AT',
          city: 'Wien',
          lat: 48.2082,
          lon: 16.3738,
          asn: 64496
        })
      }
      const seedDemoDomainHealth = (): void => {
        state.domainHealthCache = [
          {
            domain: 'contoso.example',
            total: 42,
            passing: 40,
            failing: 2,
            passRate: 95.2,
            dkimSelectors: ['selector1'],
            dkimVerifiedSelectors: ['selector1'],
            dmarcPolicy: 'none',
            spfOk: true,
            dkimOk: true,
            dkimMissingSelectors: [],
            status: 'warn',
            reasons: ['health.reason.policyNone', 'health.reason.passRateWarn']
          },
          {
            domain: 'example.com',
            total: 100,
            passing: 98,
            failing: 2,
            passRate: 98,
            dkimSelectors: ['selector1'],
            dkimVerifiedSelectors: ['selector1'],
            dmarcPolicy: 'reject',
            spfOk: true,
            dkimOk: true,
            dkimMissingSelectors: [],
            status: 'ok',
            reasons: ['health.reason.ok']
          }
        ]
        renderDomainAmpel(state.domainHealthCache)
      }
      seedDemoIps()
      seedDemoDomainHealth()
      applyView()
      settingsDialog.close()
      // Async IP enrichment / DNS batch can overwrite demo state — re-seed afterwards.
      await new Promise((r) => setTimeout(r, 900))
      seedDemoIps()
      seedDemoDomainHealth()
      applyView()
      renderDomainAmpel(state.domainHealthCache)
      await new Promise((r) => setTimeout(r, 50))
    },
    openSettingsDemo(): void {
      openSettings()
      applyTheme('light')
      showSettingsTab('account')
    },
    closeSettings(): void {
      settingsDialog.close()
    },
    openDomainSettingsDemo(): Promise<void> {
      return openDomainSettingsScreenshotDemo()
    },
    openDomainDkimDemo(): Promise<void> {
      // Show a "missing in DNS" row without turning the dashboard tile yellow.
      const health = state.domainHealthCache.find((h) => h.domain === 'example.com')
      if (health) health.dkimMissingSelectors = ['selector2']
      return openDomainSettingsScreenshotDemo('dkim')
    },
    closeDomainSettingsDemo(): void {
      if (domainDkimDialog.open) domainDkimDialog.close()
      const health = state.domainHealthCache.find((h) => h.domain === 'example.com')
      if (health) health.dkimMissingSelectors = []
    },
    openDnsDemo(): void {
      fillDnsDemo()
      dnsResultEl.classList.remove('hidden')
      renderTransportSecurity(DEMO_TRANSPORT)
      const probeEl = dnsTransportEl.querySelector<HTMLElement>('[data-mx-probe-result]')
      if (probeEl) probeEl.innerHTML = mxProbeResultHtml(DEMO_MX_PROBE)
      dnsDialog.showModal()
    },
    closeDns(): void {
      dnsDialog.close()
    },
    openDnsHistoryDemo(): void {
      const history: DnsHistoryResult = {
        domain: 'example.com',
        snapshots: [
          {
            id: 2,
            domain: 'example.com',
            kind: 'dns',
            checkedAt: '2026-10-06T09:15:00.000Z',
            dns: null,
            transport: null
          },
          {
            id: 1,
            domain: 'example.com',
            kind: 'dns',
            checkedAt: '2026-10-01T09:15:00.000Z',
            dns: null,
            transport: null
          }
        ],
        drifts: [
          {
            id: 2,
            domain: 'example.com',
            kind: 'dkim-key-changed',
            checkedAt: '2026-10-06T09:15:00.000Z',
            title: 'DKIM-Key geändert',
            detail: 'Selector: selector1',
            before: 'v=DKIM1; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAoldKeyExample',
            after: 'v=DKIM1; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnewKeyExample',
            selector: 'selector1'
          },
          {
            id: 1,
            domain: 'example.com',
            kind: 'spf-include-removed',
            checkedAt: '2026-10-01T09:15:00.000Z',
            title: 'SPF include entfernt',
            detail: 'Entfernt: _spf.old-provider.example',
            before: 'v=spf1 include:_spf.old-provider.example include:_spf.example.net -all',
            after: 'v=spf1 include:_spf.example.net -all'
          }
        ],
        correlations: []
      }
      dnsHistoryTitle.textContent = t('dns.historyDomainTitle', { domain: history.domain })
      dnsHistoryBody.innerHTML = renderDnsHistory(history, { changesOpen: true })
      dnsHistoryDialog.showModal()
    },
    closeDnsHistory(): void {
      if (dnsHistoryDialog.open) dnsHistoryDialog.close()
    },
    openDiagnosisDemo(): void {
      openDiagnosis(['203.0.113.80'])
    },
    closeDiagnosis(): void {
      diagnosisDialog.close()
    },
    async prepareTlsRptDemo(): Promise<void> {
      filterDomainEl.value = 'example.com'
      applyView()
      const widget = document.querySelector<HTMLElement>('[data-widget="tlsrpt"]')
      widget?.classList.remove('is-collapsed')
      const toggle = widget?.querySelector<HTMLButtonElement>('.widget-collapse-toggle')
      if (toggle) {
        toggle.textContent = '▴'
        toggle.setAttribute('aria-expanded', 'true')
      }
      await new Promise((resolve) => setTimeout(resolve, 50))
      if (widget) {
        const top = widget.getBoundingClientRect().top + window.scrollY - 72
        window.scrollTo({ top: Math.max(0, top), behavior: 'instant' })
      }
    },
    openTlsRptDetailDemo(): void {
      const row = document.querySelector<HTMLTableRowElement>('#tlsrpt-body tr[data-report-index]')
      if (!row) throw new Error('No TLS-RPT demo row found')
      row.click()
    },
    closeTlsRptDetailDemo(): void {
      if (tlsRptDetailDialog.open) tlsRptDetailDialog.close()
      filterDomainEl.value = ''
      applyView()
      window.scrollTo({ top: 0, left: 0, behavior: 'instant' })
    },
    openSimulationDemo(): void {
      if (settingsDialog.open) settingsDialog.close()
      if (dnsDialog.open) dnsDialog.close()
      if (rolloutDialog.open) rolloutDialog.close()
      filterDomainEl.value = 'example.com'
      simulationModeEl.value = 'reject'
      applyView()
      window.scrollTo({ top: 0, left: 0, behavior: 'instant' })
    },
    closeSimulationDemo(): void {
      simulationModeEl.value = 'off'
      applyView()
    },
    openRolloutDemo(): void {
      seedRolloutDns('example.com', DEMO_ROLLOUT_DNS)
      openRollout()
    },
    closeRollout(): void {
      rolloutDialog.close()
    },
    openEmailInspectDemo(): { width: number; height: number } {
      document.getElementById('email-inspect-paste')?.removeAttribute('open')
      document.documentElement.classList.add('screenshot-dialog')
      seedEmailInspect(buildDemoEmailInspect())
      openEmailInspect()
      return {
        width: Math.ceil(emailInspectDialog.scrollWidth),
        height: Math.ceil(emailInspectDialog.scrollHeight)
      }
    },
    closeEmailInspect(): void {
      emailInspectDialog.close()
      document.documentElement.classList.remove('screenshot-dialog')
    },
    setTheme(theme: AppTheme): void {
      applyTheme(theme)
    },
    async scrollTo(selector: string): Promise<void> {
      const el = document.querySelector(selector)
      if (el) el.scrollIntoView({ block: 'start' })
      await new Promise((r) => setTimeout(r, 200))
    },
    async selectFirstReport(): Promise<void> {
      const first = state.fullResult?.reports[0]
      if (!first) return
      state.selectedReportId = first.reportId
      renderReports(state.viewResult)
      renderDetail(first)
      await new Promise((r) => setTimeout(r, 100))
    },
    async prepareFullPage(): Promise<{ width: number; height: number }> {
      settingsDialog.close()
      window.scrollTo({ top: 0, left: 0, behavior: 'instant' })
      document.documentElement.classList.add('screenshot-full')
      document.body.classList.add('screenshot-full')
      await new Promise((r) => setTimeout(r, 50))
      const app = document.getElementById('app')
      const width = Math.ceil(
        Math.max(document.documentElement.scrollWidth, app?.scrollWidth ?? 0, 1400)
      )
      const height = Math.ceil(
        Math.max(
          document.documentElement.scrollHeight,
          document.body.scrollHeight,
          app?.scrollHeight ?? 0
        )
      )
      return { width, height }
    }
  }
}
