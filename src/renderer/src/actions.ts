import { ALL_ACCOUNTS_ID, isAllAccountsId } from '../../shared/account'
import { buildDomainStats } from '../../shared/analyze'
import { isRelaxedAligned } from '../../shared/domain'
import { t } from '../../shared/i18n'
import { selectorsForDnsCheck } from '../../shared/dkim-selector'
import type { AnalyzeResult } from '../../shared/types'
import { applyProgress, setBusy, setStatus, setTopProgress } from './chrome'
import {
  accountSelectEl,
  btnCancelImportTarget,
  btnCloseExport,
  btnCloseImportTarget,
  btnConfirmImportTarget,
  btnDns,
  btnExport,
  btnExportCsv,
  btnExportJson,
  btnExportPdf,
  btnFetch,
  btnOpenFiles,
  dnsDomainEl,
  dnsForm,
  dnsResultEl,
  dnsSelectorsEl,
  dropOverlay,
  exportDialog,
  filterDomainEl,
  importTargetDialog,
  importTargetSelectEl,
  progressLabelEl,
  settingsStatusEl
} from './dom'
import { inspectDroppedFile, isEmailInspectOpen } from './email-inspect-ui'
import { escapeHtml } from './format'
import { renderDnsHistory } from './dns-history-view'
import { bindReportAuthCopyButtons, reportAuthHtml } from './report-auth-view'
import {
  accountHasAuth,
  activeAccount,
  anyAccountHasAuth,
  applySettings,
  openSettings,
  setSwitchActiveAccount
} from './settings-ui'
import { clearDrill, state } from './state'
import { runTransportCheck } from './transport-view'
import { applyView, clearSpfMarks, refreshDomainHealth, showResult } from './view'
import { bindDomainToolActionButtons, domainToolActionButtonHtml } from './wizard-common'

/** Show an import result and report how much of it was written to the cache. */
function showImportResult(result: AnalyzeResult): void {
  state.selectedReportId = null
  const summary = result.imported
  if (!summary?.persisted) {
    const count = result.reports.length + result.tlsRptReports.length
    showResult(result, t('status.importNotStored', { count }))
    setStatus(t('status.importNotStored', { count }), 'error')
    return
  }
  const added = summary.added + summary.addedTlsRpt
  const updated = summary.updated + summary.updatedTlsRpt
  const replacedNote = updated ? t('status.importReplacedPart', { count: updated }) : ''
  showResult(
    result,
    t('status.imported', {
      count: added,
      total: result.aggregate.reportCount + result.tlsRptReports.length,
      replacedNote
    })
  )
}

/** Copy the active domain filter into the DNS-check field after an account switch. */
function syncDnsDomainFromAccount(): void {
  const domains = state.fullResult?.aggregate.domains ?? []
  const selected = filterDomainEl.value.trim()
  dnsDomainEl.value = selected && domains.includes(selected) ? selected : ''
}

async function switchActiveAccount(id: string): Promise<void> {
  applySettings(await window.api.setActiveAccount(id))
  state.selectedReportId = null
  clearDrill()
  state.fullResult = null
  clearSpfMarks()
  const cached = await window.api.loadCache(id)
  if (
    cached &&
    (cached.reports.length > 0 ||
      cached.forensicReports.length > 0 ||
      cached.tlsRptReports.length > 0)
  ) {
    showResult(cached, t('status.cached', { count: cached.aggregate.reportCount }))
  } else {
    applyView()
    setStatus(t('status.noCache'))
  }
  syncDnsDomainFromAccount()
}

/** Collect DKIM selectors for a domain from the loaded reports. */
function collectDkimSelectors(domain: string): string[] {
  if (!state.fullResult) return []
  const d = domain.toLowerCase()
  const selectors = new Set<string>()
  for (const report of state.fullResult.reports) {
    for (const rec of report.records) {
      if (
        report.domain.toLowerCase() === d ||
        rec.dkimDomain?.toLowerCase() === d ||
        rec.headerFrom?.toLowerCase() === d
      ) {
        if (!rec.dkimDomain || isRelaxedAligned(rec.dkimDomain, d)) {
          for (const sel of rec.dkimSelectors ?? []) selectors.add(sel)
        }
      }
    }
  }
  return [...selectors].sort()
}

async function doExport(format: 'json' | 'csv'): Promise<void> {
  if (!state.viewResult) return
  try {
    const res = await window.api.exportSave(state.viewResult, format)
    setStatus(res.message, res.ok ? 'ok' : '')
    if (res.ok) exportDialog.close()
  } catch (err) {
    setStatus(err instanceof Error ? err.message : String(err), 'error')
  }
}

/** Management PDF of the current view; rendering happens in the main process. */
async function doPdfExport(): Promise<void> {
  if (!state.viewResult) return
  setStatus(t('status.pdfBuilding'))
  btnExportPdf.disabled = true
  try {
    const domain = filterDomainEl.value.trim() || null
    const domainStats = buildDomainStats(state.viewResult.reports)
    const slimResult: AnalyzeResult = {
      ...state.viewResult,
      reports: [],
      forensicReports: [],
      tlsRptReports: []
    }
    const res = await window.api.exportPdfReport(slimResult, { domain, domainStats })
    setStatus(res.message, res.ok ? 'ok' : '')
    if (res.ok) exportDialog.close()
  } catch (err) {
    setStatus(err instanceof Error ? err.message : String(err), 'error')
  } finally {
    btnExportPdf.disabled = false
  }
}

const LOCAL_IMPORT_OPTION_VALUE = '__local__'

let importTargetResolver: ((accountId: string | null | false) => void) | null = null

function finishImportTargetChoice(choice: string | null | false): void {
  const resolve = importTargetResolver
  importTargetResolver = null
  if (importTargetDialog?.open) importTargetDialog.close()
  resolve?.(choice)
}

/**
 * When viewing "All accounts" with multiple configured accounts, let the user choose
 * which account (or the shared local import store) receives the imported files.
 */
function resolveImportTargetAccountId(): Promise<string | null | false> {
  const accounts = state.settings?.accounts ?? []
  const activeId = state.settings?.activeAccountId ?? null
  if (!isAllAccountsId(activeId) || accounts.length <= 1 || !importTargetDialog) {
    return Promise.resolve(activeId)
  }

  const options = accounts.map(
    (a, idx) =>
      `<option value="${escapeHtml(a.id)}"${idx === 0 ? ' selected' : ''}>${escapeHtml(a.label)}</option>`
  )
  options.push(
    `<option value="${LOCAL_IMPORT_OPTION_VALUE}">${escapeHtml(t('import.targetLocal'))}</option>`
  )
  importTargetSelectEl.innerHTML = options.join('')

  return new Promise<string | null | false>((resolve) => {
    importTargetResolver = resolve
    importTargetDialog.showModal()
    queueMicrotask(() => importTargetSelectEl.focus())
  })
}

export function initActions(): void {
  setSwitchActiveAccount(switchActiveAccount)
  bindDomainToolActionButtons(dnsResultEl)

  btnCloseImportTarget?.addEventListener('click', () => finishImportTargetChoice(false))
  btnCancelImportTarget?.addEventListener('click', () => finishImportTargetChoice(false))
  btnConfirmImportTarget?.addEventListener('click', () => {
    const val = importTargetSelectEl.value
    finishImportTargetChoice(val === LOCAL_IMPORT_OPTION_VALUE ? LOCAL_IMPORT_OPTION_VALUE : val)
  })
  importTargetDialog?.addEventListener('cancel', () => {
    const resolve = importTargetResolver
    importTargetResolver = null
    resolve?.(false)
  })

  accountSelectEl.addEventListener('change', () => {
    if (state.busy) return
    void switchActiveAccount(accountSelectEl.value)
  })

  btnExport.addEventListener('click', () => exportDialog.showModal())
  btnCloseExport.addEventListener('click', () => exportDialog.close())
  btnExportCsv.addEventListener('click', () => void doExport('csv'))
  btnExportJson.addEventListener('click', () => void doExport('json'))
  btnExportPdf.addEventListener('click', () => void doPdfExport())

  btnFetch.addEventListener('click', async () => {
    if (state.busy) return
    const activeId = state.settings?.activeAccountId ?? null
    if (isAllAccountsId(activeId)) {
      if (!anyAccountHasAuth()) {
        openSettings()
        settingsStatusEl.textContent = t('settings.needCredentials')
        return
      }
      setBusy(true)
      setStatus(t('status.fetchStart'))
      progressLabelEl.textContent = ''
      setTopProgress(null, true)
      try {
        const result = await window.api.fetchSaved(ALL_ACCOUNTS_ID)
        state.selectedReportId = null
        showResult(result)
      } catch (err) {
        setStatus(err instanceof Error ? err.message : String(err), 'error')
      } finally {
        setBusy(false)
        setTopProgress(0, false)
        progressLabelEl.textContent = ''
      }
      return
    }

    const account = activeAccount()
    if (!account || !accountHasAuth(account)) {
      openSettings()
      settingsStatusEl.textContent = t('settings.needCredentials')
      return
    }

    setBusy(true)
    setStatus(t('status.fetchStart'))
    progressLabelEl.textContent = ''
    setTopProgress(null, true)
    try {
      const result = await window.api.fetchSaved(account.id)
      state.selectedReportId = null
      showResult(result)
    } catch (err) {
      setStatus(err instanceof Error ? err.message : String(err), 'error')
    } finally {
      setBusy(false)
      setTopProgress(0, false)
      progressLabelEl.textContent = ''
    }
  })

  btnOpenFiles.addEventListener('click', async () => {
    if (state.busy) return
    const targetAccountId = await resolveImportTargetAccountId()
    if (targetAccountId === false) return
    setBusy(true)
    try {
      const result = await window.api.openFiles(targetAccountId)
      if (!result) return
      showImportResult(result)
    } catch (err) {
      setStatus(err instanceof Error ? err.message : String(err), 'error')
    } finally {
      setBusy(false)
    }
  })

  const runDnsCheck = async (): Promise<void> => {
    const domain = dnsDomainEl.value.trim() || filterDomainEl.value
    if (!domain) {
      dnsResultEl.textContent = t('dns.needDomain')
      dnsResultEl.className = 'dns-result error'
      return
    }
    const manualSelectors = dnsSelectorsEl.value
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean)

    btnDns.disabled = true
    dnsResultEl.textContent = t('dns.checking', { domain })
    dnsResultEl.className = 'dns-result'
    const transport = runTransportCheck(domain)
    try {
      const configuredSelectors =
        manualSelectors.length === 0 ? await window.api.getDomainDkimSelectors(domain) : []
      const selectors = selectorsForDnsCheck(
        manualSelectors,
        configuredSelectors,
        collectDkimSelectors(domain)
      )
      const result = await window.api.checkDns(domain, selectors)
      const history = await window.api.dnsHistory(result.domain)
      const dmarcLine = result.dmarc.found
        ? t('dns.dmarcFound', {
            policy: result.dmarc.policy ?? '?',
            rua: result.dmarc.rua ?? '—',
            ruf: result.dmarc.ruf ?? '—'
          })
        : `${t('dns.dmarcMissing')}${result.dmarc.error ? ` (${result.dmarc.error})` : ''}`
      const dmarcPolicy = result.dmarc.policy?.toLowerCase() ?? ''
      const dmarcActionHtml = !result.dmarc.found
        ? ` ${domainToolActionButtonHtml('dmarc', result.domain, 'health.action.dmarcWizard')}`
        : dmarcPolicy !== 'reject' || result.dmarc.testing
          ? ` ${domainToolActionButtonHtml('rollout', result.domain, 'health.action.rollout')}`
          : ''
      const dmarcReportAuthHtml = reportAuthHtml(result.dmarc.reportAuth)
      const spfLine = result.spf.found
        ? t('dns.spfFound', { record: result.spf.records[0] })
        : `${t('dns.spfMissing')}${result.spf.error ? ` (${result.spf.error})` : ''}`
      const spfErrorLines: string[] = []
      if (result.spf.multipleRecords || result.spf.records.length > 1) {
        spfErrorLines.push(t('dns.spfMultipleError', { count: result.spf.records.length }))
      }
      if (result.spf.syntaxErrors?.length) {
        spfErrorLines.push(t('dns.spfSyntaxError', { tokens: result.spf.syntaxErrors.join(', ') }))
      }
      const spfActionHtml =
        !result.spf.found || spfErrorLines.length > 0
          ? ` ${domainToolActionButtonHtml('spf', result.domain, 'health.action.spfWizard')}`
          : ''
      const spfErrorHtml = spfErrorLines.length
        ? `<br /><span class="fail">${spfErrorLines.map((l) => escapeHtml(l)).join('<br />')}</span>`
        : ''
      const mxLine = result.mx?.records.length
        ? t('dns.mxFound', {
            records: result.mx.records
              .map(({ priority, exchange }) => `${priority} ${exchange}`)
              .join(', ')
          })
        : `${t('dns.mxMissing')}${result.mx?.error ? ` (${result.mx.error})` : ''}`
      const mxBlacklistLine = result.mx?.blacklist
        ? (() => {
            const addresses = result.mx.blacklist.flatMap(({ exchange, addresses }) =>
              addresses.map((address) => ({ exchange, ...address }))
            )
            const listed = addresses.filter(({ lists }) => lists.length > 0)
            if (listed.length) {
              return t('dns.mxBlacklistHit', {
                entries: listed
                  .map(({ exchange, ip, lists }) => `${exchange} (${ip}: ${lists.join(', ')})`)
                  .join('; ')
              })
            }
            return addresses.length
              ? t('dns.mxBlacklistClean', { count: addresses.length })
              : t('dns.mxBlacklistNoAddresses')
          })()
        : ''

      let dkimHtml = ''
      if (result.dkim.selectors.length > 0) {
        const hasMissingDkim = result.dkim.selectors.some((s) => !s.found)
        dkimHtml =
          result.dkim.selectors
            .map((s) => {
              const metaParts: string[] = []
              if (s.keyType && s.keyBits)
                metaParts.push(`${s.keyType.toUpperCase()} ${s.keyBits}-bit`)
              else if (s.keyType && s.found) metaParts.push(s.keyType.toUpperCase())
              if (s.weakKey) metaParts.push(t('dns.dkimWeakKey'))
              if (s.testing) metaParts.push('t=y')
              const metaSuffix = metaParts.length ? ` (${escapeHtml(metaParts.join(', '))})` : ''
              const stateHtml = s.revoked
                ? `<span class="fail">${escapeHtml(t('dns.dkimRevoked'))}</span>`
                : s.invalidKey
                  ? `<span class="fail">${escapeHtml(t('dns.dkimInvalidKey'))}</span>`
                  : s.found
                    ? `<span class="${s.weakKey ? 'warn' : 'pass'}">${escapeHtml(t('dns.dkimFound'))}${metaSuffix}</span>`
                    : `<span class="fail">${escapeHtml(t('dns.dkimMissing'))}</span>`
              return t('dns.dkimLine', {
                selector: `<span class="mono">${escapeHtml(s.selector)}</span>`,
                state: stateHtml
              })
            })
            .join('<br />') +
          (hasMissingDkim
            ? ` ${domainToolActionButtonHtml('dkim', result.domain, 'health.action.dkim')}`
            : '')
      } else {
        dkimHtml = escapeHtml(t('dns.dkimNone'))
      }

      const bimi = result.bimi
      let bimiHtml = ''
      if (!bimi || !bimi.found) {
        const detail = bimi?.error ? ` (${bimi.error})` : ''
        bimiHtml = `<span class="fail">${escapeHtml(t('dns.bimiMissing'))}${escapeHtml(detail)}</span> ${domainToolActionButtonHtml('bimi', result.domain, 'health.action.bimiWizard')}`
      } else {
        const svgNote = bimi.svgValidation
          ? bimi.svgValidation.ok
            ? ` · SVG Tiny PS OK`
            : ` · SVG: ${bimi.svgValidation.error ?? t('bimi.error.invalid')}`
          : ''
        const authNote = bimi.authorityValidation
          ? bimi.authorityValidation.ok
            ? ` · VMC OK (${(bimi.authorityValidation.validTo ?? '').slice(0, 10)})`
            : ` · VMC: ${bimi.authorityValidation.error ?? t('bimi.error.invalid')}`
          : ''
        const bimiWarn =
          (bimi.svgValidation && !bimi.svgValidation.ok) ||
          (bimi.authorityValidation && !bimi.authorityValidation.ok)
        bimiHtml =
          `<span class="${bimiWarn ? 'warn' : 'pass'}">${escapeHtml(
            t('dns.bimiFound', {
              selector: bimi.selector,
              location: bimi.location || '—',
              authority: bimi.authority || '—'
            }) +
              svgNote +
              authNote
          )}</span>` +
          (bimiWarn
            ? ` ${domainToolActionButtonHtml('bimi', result.domain, 'health.action.bimiWizard')}`
            : '')
      }

      const resolverLine =
        result.resolver?.mode === 'authoritative'
          ? t('dns.resolverAuth', {
              ns: (result.resolver.nameservers ?? []).slice(0, 2).join(', ') || '—',
              zone: result.resolver.zone ?? result.domain
            })
          : t('dns.resolverRecursive')
      const dnssecLine = result.dnssec
        ? result.dnssec.status === 'validated'
          ? `<span class="pass">${escapeHtml(t('dns.dnssecValidated', { resolver: result.dnssec.resolver }))}</span>`
          : result.dnssec.status === 'unsigned'
            ? `<span class="fail">${escapeHtml(t('dns.dnssecUnsigned', { resolver: result.dnssec.resolver }))}</span>`
            : `<span class="muted">${escapeHtml(t('dns.dnssecError', { message: result.dnssec.error ?? '—' }))}</span>`
        : ''
      dnsResultEl.innerHTML = `<strong>${escapeHtml(result.domain)}</strong><br /><span class="muted">${escapeHtml(resolverLine)}</span><br />${escapeHtml(dmarcLine)}${dmarcActionHtml}${dmarcReportAuthHtml}<br /><span class="mono">${escapeHtml(spfLine)}</span>${spfActionHtml}${spfErrorHtml}<br /><span class="mono">${escapeHtml(mxLine)}</span>${mxBlacklistLine ? `<br />${escapeHtml(mxBlacklistLine)}` : ''}<br />${dkimHtml}<br />${bimiHtml}${dnssecLine ? `<br />${dnssecLine}` : ''}${renderDnsHistory(history)}`
      dnsResultEl.className = 'dns-result ok'
      bindReportAuthCopyButtons(dnsResultEl)
      void refreshDomainHealth(state.fullResult, { force: true })
    } catch (err) {
      dnsResultEl.textContent = err instanceof Error ? err.message : String(err)
      dnsResultEl.className = 'dns-result error'
    } finally {
      await transport
      btnDns.disabled = false
    }
  }

  dnsForm.addEventListener('submit', (event) => {
    event.preventDefault()
    void runDnsCheck()
  })

  // Drag & Drop
  let dragDepth = 0
  window.addEventListener('dragenter', (e) => {
    e.preventDefault()
    if (isEmailInspectOpen()) return
    dragDepth += 1
    dropOverlay.classList.remove('hidden')
  })
  window.addEventListener('dragleave', (e) => {
    e.preventDefault()
    dragDepth = Math.max(0, dragDepth - 1)
    if (dragDepth === 0) dropOverlay.classList.add('hidden')
  })
  window.addEventListener('dragover', (e) => {
    e.preventDefault()
  })
  window.addEventListener('drop', (e) => {
    e.preventDefault()
    dragDepth = 0
    dropOverlay.classList.add('hidden')
    const files = [...(e.dataTransfer?.files ?? [])]
    if (!files.length || state.busy) return
    if (isEmailInspectOpen()) {
      const file = files[0]
      if (file) void inspectDroppedFile(file)
      return
    }
    void (async () => {
      const targetAccountId = await resolveImportTargetAccountId()
      if (targetAccountId === false) return
      setBusy(true)
      try {
        const buffers = await Promise.all(
          files.map(async (f) => ({
            name: f.name,
            data: await f.arrayBuffer()
          }))
        )
        const result = await window.api.parseBuffers(buffers, targetAccountId)
        showImportResult(result)
      } catch (err) {
        setStatus(err instanceof Error ? err.message : String(err), 'error')
      } finally {
        setBusy(false)
      }
    })()
  })

  window.api.onProgress(applyProgress)
  window.api.onResult((result) => {
    // Do not lay results of other accounts (auto fetch) over the active view.
    if (
      result.accountId &&
      state.settings?.activeAccountId &&
      result.accountId !== state.settings.activeAccountId
    ) {
      return
    }
    state.selectedReportId = null
    showResult(result)
  })
}
