import { t, type MessageKey } from '../../shared/i18n'
import { MIN_MAX_AGE_SECONDS, mxMatchesPattern } from '../../shared/transport'
import type {
  MxTlsProbe,
  MxTlsProbeResult,
  TransportReason,
  TransportSecurityResult
} from '../../shared/types'
import { dnsTransportEl } from './dom'
import { escapeHtml } from './format'
import { bindDomainToolActionButtons, domainToolActionButtonHtml } from './wizard-common'

const STATUS_BADGE: Record<TransportSecurityResult['status'], string> = {
  ok: 'badge',
  warn: 'badge warn',
  bad: 'badge bad',
  unknown: 'badge cloud'
}

function tlsRptLine(result: TransportSecurityResult): string {
  const { tlsrpt } = result
  if (!tlsrpt.found) {
    const detail = tlsrpt.error ? ` (${tlsrpt.error})` : ''
    const action = domainToolActionButtonHtml('tlsrpt', result.domain, 'health.action.tlsrptWizard')
    return `<span class="fail">${escapeHtml(t('transport.tlsrptMissing'))}${escapeHtml(detail)}</span> ${action}`
  }
  const action =
    tlsrpt.rua.length === 0
      ? ` ${domainToolActionButtonHtml('tlsrpt', result.domain, 'health.action.tlsrptWizard')}`
      : ''
  return `<span class="pass">${escapeHtml(
    t('transport.tlsrptFound', { rua: tlsrpt.rua.join(', ') || '—' })
  )}</span>${action}`
}

function mark(value: string, level: 'warn' | 'bad' | null): string {
  const text = escapeHtml(value)
  if (!level) return text
  return `<span class="${level === 'bad' ? 'fail' : 'warn'}">${text}</span>`
}

function mtaStsLines(result: TransportSecurityResult): string[] {
  const { mtaSts, dane } = result
  const wizardBtn = domainToolActionButtonHtml(
    'mtaSts',
    result.domain,
    'health.action.mtaStsWizard'
  )
  if (!mtaSts.found) {
    const detail = mtaSts.error ? ` (${mtaSts.error})` : ''
    return [
      `<span class="fail">${escapeHtml(t('transport.mtaStsMissing'))}${escapeHtml(detail)}</span> ${wizardBtn}`
    ]
  }
  const lines: string[] = []
  if (mtaSts.policy) {
    const mode = mtaSts.policy.mode
    const maxAge = mtaSts.policy.maxAgeSeconds
    const modeLevel = mode === 'testing' || mode === 'none' ? 'warn' : null
    const ageLevel = maxAge != null && maxAge < MIN_MAX_AGE_SECONDS ? 'warn' : null
    const needsAction = modeLevel != null || ageLevel != null
    lines.push(
      t('transport.mtaStsFound', {
        mode: mark(mode ?? '—', modeLevel),
        id: escapeHtml(mtaSts.id ?? '—'),
        maxAge: mark(maxAge == null ? '—' : String(maxAge), ageLevel)
      }) + (needsAction ? ` ${wizardBtn}` : '')
    )
    if (mtaSts.policy.mx.length > 0) {
      const hosts = dane.mx.map((m) => m.host)
      const uncovered =
        hosts.length > 0 &&
        hosts.some((host) => !mtaSts.policy!.mx.some((pattern) => mxMatchesPattern(host, pattern)))
      const mxLevel = uncovered ? (mode === 'enforce' ? 'bad' : 'warn') : null
      const mxText = t('transport.mtaStsMx', { mx: mtaSts.policy.mx.join(', ') })
      lines.push(`<span class="mono">${mark(mxText, mxLevel)}</span>`)
    }
  } else {
    lines.push(
      `<span class="fail">${escapeHtml(
        t('transport.mtaStsPolicyError', { message: mtaSts.policyError ?? '—' })
      )}</span> ${wizardBtn}`
    )
  }
  return lines
}

function daneLines(result: TransportSecurityResult): string[] {
  const { dane } = result
  if (dane.mx.length === 0) {
    const detail = dane.error ? ` (${dane.error})` : ''
    return [`${escapeHtml(t('transport.mxNone'))}${escapeHtml(detail)}`]
  }
  return dane.mx.map((mx) => {
    const state = mx.found
      ? mx.dnssecValidated === false
        ? `<span class="warn">${escapeHtml(t('transport.daneUnsigned', { count: mx.tlsa.length }))}</span>`
        : `<span class="pass">${escapeHtml(t('transport.daneFound', { count: mx.tlsa.length }))}</span>`
      : `<span class="muted">${escapeHtml(mx.error ? t('transport.daneError') : t('transport.daneMissing'))}</span>`
    return t('transport.daneLine', {
      host: `<span class="mono">${escapeHtml(mx.host)}</span>`,
      state
    })
  })
}

function reasonClass(reason: TransportReason): string {
  if (reason.level === 'ok') return 'transport-reason'
  return `transport-reason ${reason.level}`
}

function reasonListHtml(reasons: TransportReason[]): string {
  return reasons
    .map(
      (reason) =>
        `<li class="${reasonClass(reason)}">${escapeHtml(t(reason.key as MessageKey))}</li>`
    )
    .join('')
}

function mxProbeHostHtml(probe: MxTlsProbe): string {
  const facts: string[] = []
  if (probe.tlsVersion) facts.push(probe.tlsVersion)
  if (probe.cert) {
    facts.push(
      t('transport.mxProbeCert', {
        subject: probe.cert.subject,
        issuer: probe.cert.issuer,
        date: probe.cert.validTo.slice(0, 10),
        days: probe.cert.daysLeft
      })
    )
  }
  if (probe.error) facts.push(probe.error)
  const detail = facts.length ? ` <span class="muted">${escapeHtml(facts.join(' · '))}</span>` : ''
  return `<div class="mx-probe-host">
      <span class="mono">${escapeHtml(probe.host)}</span>
      <span class="${STATUS_BADGE[probe.status]}">${escapeHtml(t(`transport.status.${probe.status}` as MessageKey))}</span>${detail}
      <ul class="transport-reasons">${reasonListHtml(probe.reasons)}</ul>
    </div>`
}

export function mxProbeResultHtml(result: MxTlsProbeResult): string {
  if (result.hosts.length === 0) {
    const detail = result.error ? ` (${result.error})` : ''
    return `<span class="muted">${escapeHtml(t('transport.mxNone'))}${escapeHtml(detail)}</span>`
  }
  const blocked = result.unreachable
    ? `<p class="warn">${escapeHtml(t('transport.mxProbeUnreachable'))}</p>`
    : ''
  return blocked + result.hosts.map(mxProbeHostHtml).join('')
}

async function runMxProbe(button: HTMLButtonElement): Promise<void> {
  const domain = button.dataset.mxProbe?.trim() ?? ''
  const target = dnsTransportEl.querySelector<HTMLElement>('[data-mx-probe-result]')
  if (!domain || !target) return
  button.disabled = true
  target.innerHTML = `<span class="muted">${escapeHtml(t('transport.mxProbeRunning', { domain }))}</span>`
  try {
    const html = mxProbeResultHtml(await window.api.probeMxTls(domain))
    // A newer transport check may have replaced the block while the sessions ran.
    if (target.isConnected) target.innerHTML = html
  } catch (err) {
    if (target.isConnected) {
      target.innerHTML = `<span class="fail">${escapeHtml(
        t('transport.mxProbeError', { message: err instanceof Error ? err.message : String(err) })
      )}</span>`
    }
  } finally {
    button.disabled = false
  }
}

function bindMxProbeButton(): void {
  if (dnsTransportEl.dataset.mxProbeBound === 'true') return
  dnsTransportEl.dataset.mxProbeBound = 'true'
  dnsTransportEl.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target : null
    const button = target?.closest<HTMLButtonElement>('[data-mx-probe]')
    if (button && !button.disabled) void runMxProbe(button)
  })
}

function mxProbeBlockHtml(result: TransportSecurityResult): string {
  if (result.dane.mx.length === 0) return ''
  return `
    <div class="transport-block">
      <span class="transport-label">${escapeHtml(t('transport.mxProbe'))}</span>
      <div>
        <span class="muted">${escapeHtml(t('transport.mxProbeIntro'))}</span>
        <button type="button" class="dns-quick-action" data-mx-probe="${escapeHtml(result.domain)}">${escapeHtml(t('transport.mxProbeRun'))}</button>
        <div class="mx-probe-result" data-mx-probe-result></div>
      </div>
    </div>`
}

export function renderTransportSecurity(result: TransportSecurityResult): void {
  bindDomainToolActionButtons(dnsTransportEl)
  bindMxProbeButton()
  const reasons = reasonListHtml(result.reasons)
  dnsTransportEl.innerHTML = `
    <div class="transport-head">
      <strong>${escapeHtml(t('transport.title'))}</strong>
      <span class="${STATUS_BADGE[result.status]}">${escapeHtml(t(`transport.status.${result.status}` as MessageKey))}</span>
    </div>
    <div class="transport-block">
      <span class="transport-label">${escapeHtml(t('transport.tlsrpt'))}</span>
      <div>${tlsRptLine(result)}</div>
    </div>
    <div class="transport-block">
      <span class="transport-label">${escapeHtml(t('transport.mtaSts'))}</span>
      <div>${mtaStsLines(result).join('<br />')}</div>
    </div>
    <div class="transport-block">
      <span class="transport-label">${escapeHtml(t('transport.dane'))}</span>
      <div>${daneLines(result).join('<br />')}</div>
    </div>${mxProbeBlockHtml(result)}
    <ul class="transport-reasons">${reasons}</ul>`
  dnsTransportEl.classList.remove('hidden')
}

/** Runs alongside the DNS check; failures stay contained in this block. */
export async function runTransportCheck(domain: string): Promise<void> {
  dnsTransportEl.classList.remove('hidden')
  dnsTransportEl.innerHTML = `<p class="muted">${escapeHtml(t('transport.checking', { domain }))}</p>`
  try {
    renderTransportSecurity(await window.api.checkTransport(domain))
  } catch (err) {
    dnsTransportEl.innerHTML = `<p class="fail">${escapeHtml(
      t('transport.error', { message: err instanceof Error ? err.message : String(err) })
    )}</p>`
  }
}
