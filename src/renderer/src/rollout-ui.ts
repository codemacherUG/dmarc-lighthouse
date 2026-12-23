import { buildDomainStats } from '../../shared/analyze'
import { normalizeDomain } from '../../shared/dmarc-builder'
import { t, type MessageKey } from '../../shared/i18n'
import {
  assessRollout,
  reportsForRollout,
  rolloutStageSince,
  ROLLOUT_WINDOW_DAYS,
  type RolloutAssessment,
  type RolloutBlocker,
  type RolloutStep,
  type RolloutWhatIfScenario
} from '../../shared/rollout'
import type { DnsCheckResult } from '../../shared/types'
import {
  btnCloseRollout,
  btnRollout,
  btnRolloutRefresh,
  filterDomainEl,
  rolloutDialog,
  rolloutDomainEl,
  rolloutResultEl
} from './dom'
import { escapeHtml } from './format'
import { state } from './state'
import { refreshDomainHealth } from './view'
import { registerDomainToolAction } from './wizard-common'

const dnsByDomain = new Map<string, DnsCheckResult>()
let copyResetTimer: ReturnType<typeof setTimeout> | null = null
let lastAssessment: RolloutAssessment | null = null

function domainOptions(extraDomain?: string): string[] {
  const result = state.fullResult
  const domains = [
    ...(result?.aggregate.domains ?? []),
    ...(result?.forensicReports ?? []).map((r) => r.reportedDomain ?? ''),
    ...(result?.tlsRptReports ?? []).flatMap((r) => r.policies.map((p) => p.policyDomain)),
    filterDomainEl.value,
    extraDomain ?? ''
  ]
  return [...new Set(domains.map((d) => normalizeDomain(d)).filter(Boolean))].sort()
}

/**
 * Selectors that verified in the reports the assessment rests on. Taken from the rollout
 * window only: a key retired long ago is rightly gone from DNS and must not hold up the step.
 */
function selectorsFor(domain: string): string[] {
  const reports = reportsForRollout(state.fullResult?.reports ?? [], domain)
  const stats = buildDomainStats(reports).find((s) => s.domain === domain)
  return stats?.dkimVerifiedSelectors ?? []
}

function stageLabel(id: string): string {
  return t(`rollout.stage.${id}` as MessageKey)
}

function metricTile(labelKey: MessageKey, value: string, hintKey?: MessageKey): string {
  const title = hintKey ? ` title="${escapeHtml(t(hintKey))}"` : ''
  return `<div class="rollout-metric"${title}>
    <span class="rollout-metric-label">${escapeHtml(t(labelKey))}</span>
    <span class="rollout-metric-value">${escapeHtml(value)}</span>
  </div>`
}

function blockerText(blocker: RolloutBlocker): string {
  return t(`rollout.blocker.${blocker.key}` as MessageKey, {
    actual: blocker.actual ?? 0,
    limit: blocker.limit ?? 0
  })
}

function copyButton(value: string): string {
  return `<button type="button" class="btn secondary btn-copy" data-copy="${escapeHtml(value)}">${escapeHtml(t('rollout.copy'))}</button>`
}

function stepHtml(step: RolloutStep): string {
  const condition =
    step.minDays > 0
      ? t('rollout.stepCondition', { days: step.minDays, limit: step.maxRiskRate })
      : t('rollout.stepConditionStart')
  return `<li class="rollout-step ${step.state}">
    <div class="rollout-step-head">
      <span class="rollout-step-name">${escapeHtml(stageLabel(step.id))}</span>
      <span class="badge rollout-step-state">${escapeHtml(t(`rollout.state.${step.state}` as MessageKey))}</span>
    </div>
    <p class="hint">${escapeHtml(condition)}</p>
    <div class="rollout-step-record">
      <code class="mono">${escapeHtml(step.record)}</code>
      ${copyButton(step.record)}
    </div>
  </li>`
}

function verdictHtml(assessment: RolloutAssessment): string {
  const current = !assessment.stageKnown
    ? t('rollout.currentUnknown')
    : assessment.currentStage
      ? stageLabel(assessment.currentStage)
      : t('rollout.currentNone')
  let tone = 'blocked'
  let headline = ''
  let body = ''
  if (!assessment.stageKnown) {
    headline = t('rollout.verdict.unknown')
    body = t('rollout.verdict.unknownBody')
  } else if (!assessment.nextStage) {
    tone = 'done'
    headline = t('rollout.verdict.done')
    body = t('rollout.verdict.doneBody')
  } else if (assessment.ready) {
    tone = 'ready'
    headline = t('rollout.verdict.ready', { stage: stageLabel(assessment.nextStage) })
    body = t(
      assessment.metrics.relay > 0 ? 'rollout.verdict.readyRelayBody' : 'rollout.verdict.readyBody'
    )
  } else {
    headline = t('rollout.verdict.blocked', { stage: stageLabel(assessment.nextStage) })
    body = t('rollout.verdict.blockedBody')
  }
  return `<section class="rollout-verdict ${tone}">
    <span class="rollout-verdict-current">${escapeHtml(t('rollout.current', { stage: current }))}</span>
    <h3>${escapeHtml(headline)}</h3>
    <p>${escapeHtml(body)}</p>
  </section>`
}

/**
 * `relay`: messages on recipient-side relays, which the reject scenario leaves out because
 * their fate depends on the recipient. Named on that card so the figure is not read as all.
 */
function whatIfHtml(scenario: RolloutWhatIfScenario, relay: number): string {
  const tone = scenario.affectedRate >= 1 ? 'bad' : scenario.affectedRate > 0 ? 'warn' : 'ok'
  const sources = scenario.affectedSources.length
    ? `<ul class="rollout-whatif-sources">
        ${scenario.affectedSources
          .map(
            (s) => `<li>
              <code class="mono">${escapeHtml(s.sourceIp)}</code>
              <span>${escapeHtml(t('rollout.whatIf.source', { count: s.count, rate: s.shareRate.toFixed(2), from: s.headerFrom ?? '—' }))}</span>
            </li>`
          )
          .join('')}
      </ul>`
    : `<p class="hint">${escapeHtml(t('rollout.whatIf.none'))}</p>`
  const fixPlan = scenario.fixPlan
  const fix = fixPlan
    ? `<p class="rollout-whatif-fix">${escapeHtml(
        t('rollout.whatIf.fix', {
          sources: fixPlan.sourceCount,
          count: fixPlan.messageCount,
          before: scenario.affectedRate.toFixed(2),
          after: fixPlan.riskRateAfter.toFixed(2)
        })
      )}</p>`
    : ''
  const relayNote =
    scenario.id === 'reject' && relay > 0
      ? `<p class="hint">${escapeHtml(t('rollout.whatIf.relayNote', { count: relay }))}</p>`
      : ''
  return `<article class="rollout-whatif-card ${tone}">
    <div class="rollout-whatif-head">
      <h5>${escapeHtml(t(`rollout.whatIf.${scenario.id}` as MessageKey))}</h5>
      <span class="badge ${tone === 'bad' ? 'bad' : tone === 'warn' ? 'warn' : ''}">${escapeHtml(
        t('rollout.whatIf.affected', {
          count: scenario.affected,
          rate: scenario.affectedRate.toFixed(2)
        })
      )}</span>
    </div>
    <p class="hint">${escapeHtml(t(`rollout.whatIf.${scenario.id}.hint` as MessageKey))}</p>
    ${sources}
    ${fix}
    ${relayNote}
  </article>`
}

function whatIfSection(assessment: RolloutAssessment): string {
  return `<section class="rollout-section">
    <h4>${escapeHtml(t('rollout.whatIf.title'))}</h4>
    <p class="hint">${escapeHtml(t('rollout.whatIf.hint'))}</p>
    <div class="rollout-whatif-grid">${assessment.whatIf
      .map((scenario) => whatIfHtml(scenario, assessment.metrics.relay))
      .join('')}</div>
  </section>`
}

/** Recipient-side relays: no blocker, but to be clarified with the recipients before the step. */
function relaySection(assessment: RolloutAssessment): string {
  const m = assessment.metrics
  if (m.relay <= 0) return ''
  const unlisted = assessment.relayRecipientCount - assessment.relayRecipients.length
  const more =
    unlisted > 0
      ? `<p class="hint">${escapeHtml(t('rollout.relay.more', { count: unlisted }))}</p>`
      : ''
  return `<section class="rollout-section">
    <h4>${escapeHtml(t('rollout.relay.title'))}</h4>
    <p class="hint">${escapeHtml(
      t('rollout.relay.body', { count: m.relay, rate: m.relayRate.toFixed(2) })
    )}</p>
    <ul class="rollout-list rollout-sources">
      ${assessment.relayRecipients
        .map(
          (r) => `<li>
            <code class="mono">${escapeHtml(r.domain)}</code>
            <span class="muted">${escapeHtml(t('rollout.relay.recipientMeta', { count: r.count }))}</span>
          </li>`
        )
        .join('')}
    </ul>
    ${more}
  </section>`
}

function render(assessment: RolloutAssessment): void {
  lastAssessment = assessment
  const m = assessment.metrics
  const blockers = assessment.blockers.length
    ? `<section class="rollout-section">
        <h4>${escapeHtml(t('rollout.blockers'))}</h4>
        <ul class="rollout-list">
          ${assessment.blockers.map((b) => `<li>${escapeHtml(blockerText(b))}</li>`).join('')}
        </ul>
      </section>`
    : ''
  const sources = assessment.riskSources.length
    ? `<section class="rollout-section">
        <h4>${escapeHtml(t('rollout.sources'))}</h4>
        <ul class="rollout-list rollout-sources">
          ${assessment.riskSources
            .map(
              (s) => `<li>
                <code class="mono">${escapeHtml(s.sourceIp)}</code>
                <span class="badge">${escapeHtml(t(`problems.cat.${s.category}` as MessageKey))}</span>
                <span class="muted">${escapeHtml(t('rollout.sourceMeta', { count: s.count, from: s.headerFrom ?? '—' }))}</span>
              </li>`
            )
            .join('')}
        </ul>
      </section>`
    : ''

  rolloutResultEl.innerHTML = `
    ${verdictHtml(assessment)}
    <div class="rollout-metrics">
      ${metricTile('rollout.metric.messages', String(m.messages))}
      ${metricTile('rollout.metric.healthRate', `${m.healthRate}%`)}
      ${metricTile('rollout.metric.riskRate', `${m.riskRate}%`, 'rollout.metricHint.riskRate')}
      ${m.relay > 0 ? metricTile('rollout.metric.relay', `${m.relayRate}%`, 'rollout.metricHint.relay') : ''}
      ${metricTile('rollout.metric.spoof', String(m.spoof), 'rollout.metricHint.spoof')}
      ${metricTile('rollout.metric.days', String(m.daysObserved))}
      ${metricTile('rollout.metric.orgs', String(m.reportingOrgs))}
    </div>
    ${whatIfSection(assessment)}
    ${blockers}
    ${relaySection(assessment)}
    ${sources}
    <section class="rollout-section">
      <h4>${escapeHtml(t('rollout.plan'))}</h4>
      <ol class="rollout-plan">${assessment.plan.map(stepHtml).join('')}</ol>
    </section>`
}

function setMessage(text: string, tone: 'muted' | 'error' = 'muted'): void {
  lastAssessment = null
  rolloutResultEl.innerHTML = `<p class="${tone}">${escapeHtml(text)}</p>`
}

async function evaluate(domain: string, forceDns = false): Promise<void> {
  const reports = state.fullResult?.reports ?? []
  if (!domain) {
    setMessage(t('rollout.empty'))
    return
  }
  let dns = dnsByDomain.get(domain) ?? null
  if (!dns || forceDns) {
    setMessage(t('rollout.loading', { domain }))
    try {
      dns = await window.api.checkDns(domain, selectorsFor(domain))
      // A check the resolver did not answer is shown, but not kept for the next opening.
      if (dns.lookupFailed) dnsByDomain.delete(domain)
      else dnsByDomain.set(domain, dns)
      void refreshDomainHealth(state.fullResult, { force: true })
    } catch (err) {
      setMessage(
        t('rollout.error', { message: err instanceof Error ? err.message : String(err) }),
        'error'
      )
      return
    }
    // A slow DNS answer must not overwrite a domain the user switched to meanwhile.
    if (normalizeDomain(rolloutDomainEl.value) !== domain) return
  }
  let stageSince: string | null = null
  try {
    stageSince = rolloutStageSince((await window.api.dnsHistory(domain)).drifts)
  } catch {
    // Without the history only `p=` tells the stages apart.
  }
  if (normalizeDomain(rolloutDomainEl.value) !== domain) return
  render(
    assessRollout({
      domain,
      reports,
      dns,
      windowDays: ROLLOUT_WINDOW_DAYS,
      stageSince
    })
  )
}

function fillDomains(initialDomain?: string): string {
  const domains = domainOptions(initialDomain)
  const preferred = normalizeDomain(initialDomain || filterDomainEl.value || '') || domains[0] || ''
  rolloutDomainEl.innerHTML = domains
    .map((d) => `<option value="${escapeHtml(d)}">${escapeHtml(d)}</option>`)
    .join('')
  const selected = domains.includes(preferred) ? preferred : (domains[0] ?? '')
  if (selected) rolloutDomainEl.value = selected
  rolloutDomainEl.disabled = domains.length === 0
  return selected
}

/** Pre-fill the DNS answer for a domain (screenshot capture runs without network). */
export function seedRolloutDns(domain: string, dns: DnsCheckResult): void {
  dnsByDomain.set(normalizeDomain(domain), dns)
}

export function openRollout(initialDomain?: string): void {
  const domain = fillDomains(initialDomain)
  rolloutDialog.showModal()
  void evaluate(domain)
}

export function refreshRolloutLocale(): void {
  if (!rolloutDialog.open) return
  if (lastAssessment) render(lastAssessment)
  else void evaluate(normalizeDomain(rolloutDomainEl.value))
}

export function initRolloutUi(): void {
  registerDomainToolAction('rollout', (domain) => openRollout(domain))
  btnRollout.addEventListener('click', () => openRollout())
  btnCloseRollout.addEventListener('click', () => rolloutDialog.close())
  rolloutDomainEl.addEventListener('change', () => {
    void evaluate(normalizeDomain(rolloutDomainEl.value))
  })
  btnRolloutRefresh.addEventListener('click', () => {
    void evaluate(normalizeDomain(rolloutDomainEl.value), true)
  })
  rolloutResultEl.addEventListener('click', (event) => {
    const target = event.target as HTMLElement | null
    const btn = target?.closest?.('.btn-copy') as HTMLButtonElement | null
    if (!btn) return
    void navigator.clipboard.writeText(btn.getAttribute('data-copy') ?? '').then(() => {
      btn.textContent = t('rollout.copied')
      if (copyResetTimer) clearTimeout(copyResetTimer)
      copyResetTimer = setTimeout(() => {
        btn.textContent = t('rollout.copy')
      }, 1500)
    })
  })
}
