import { REPORT_AUTH_RECORD_VALUE, reportAuthWildcardName } from '../../shared/dmarc-report-auth'
import { t, type MessageKey } from '../../shared/i18n'
import type { DmarcReportAuthCheck } from '../../shared/types'
import { escapeHtml } from './format'
import { bindWizardCopyButtons } from './wizard-common'

function copyRow(labelKey: MessageKey, value: string): string {
  return `<div class="report-auth-row">
      <span class="muted">${escapeHtml(t(labelKey))}</span>
      <code class="mono">${escapeHtml(value)}</code>
      <button type="button" class="dns-quick-action btn-copy" data-copy="${escapeHtml(value)}">${escapeHtml(t('rollout.copy'))}</button>
    </div>`
}

/** Copy-ready TXT record that the report destination has to publish. */
function fixHtml(check: DmarcReportAuthCheck): string {
  return `<div class="report-auth-fix">
      <span>${escapeHtml(t('dns.reportAuthFix', { host: check.host }))}</span>
      ${copyRow('dns.reportAuthFixName', check.queryName)}
      ${copyRow('dns.reportAuthFixWildcard', reportAuthWildcardName(check.host))}
      ${copyRow('dns.reportAuthFixValue', REPORT_AUTH_RECORD_VALUE)}
    </div>`
}

/** One line per external `rua=`/`ruf=` destination; unauthorized ones come with the fix. */
export function reportAuthHtml(checks: DmarcReportAuthCheck[] | undefined): string {
  return (checks ?? [])
    .map((check) => {
      const params = {
        host: check.host,
        tags: check.tags.join('/'),
        name: check.queryName,
        message: check.error ?? '—'
      }
      const [cls, key] =
        check.authorized === true
          ? (['pass', 'dns.reportAuthOk'] as const)
          : check.authorized === false
            ? (['fail', 'dns.reportAuthMissing'] as const)
            : (['muted', 'dns.reportAuthError'] as const)
      const line = `<br /><span class="${cls}">${escapeHtml(t(key, params))}</span>`
      return check.authorized === false ? line + fixHtml(check) : line
    })
    .join('')
}

/** Copy buttons live in the DNS result, which is re-rendered on every check: bind once. */
export function bindReportAuthCopyButtons(container: HTMLElement): void {
  if (container.dataset.reportAuthBound === 'true') return
  container.dataset.reportAuthBound = 'true'
  bindWizardCopyButtons(container, 'rollout.copy', 'rollout.copied')
}
