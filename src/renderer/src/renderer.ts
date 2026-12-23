import { t } from '../../shared/i18n'
import { initActions } from './actions'
import { initChrome, setAfterLocaleChange, setStatus } from './chrome'
import { initTheme } from './theme'
import { aboutVersionEl } from './dom'
import { initRereadOffer, showRereadOfferIfOpen } from './reread-offer'
import { installScreenshotApi } from './screenshots'
import { initSettingsUi, loadSettings, refreshSettingsLocale } from './settings-ui'
import { state } from './state'
import {
  applyView,
  initView,
  refreshWidgetToggleLocale,
  renderDomainAmpel,
  showResult
} from './view'
import { initRolloutUi, refreshRolloutLocale } from './rollout-ui'
import { initEmailInspectUi, refreshEmailInspectLocale } from './email-inspect-ui'
import { initBimiWizardUi, refreshBimiBuilderLocale } from './bimi-wizard-ui'
import { initSpfWizardUi, refreshSpfBuilderLocale } from './spf-wizard-ui'
import { initTlsrptWizardUi, refreshTlsrptBuilderLocale } from './tlsrpt-wizard-ui'
import { initMtaStsWizardUi, refreshMtaStsBuilderLocale } from './mta-sts-wizard-ui'
import { initWizardUi, refreshBuilderLocale } from './wizard-ui'

setAfterLocaleChange(() => {
  refreshSettingsLocale()
  refreshBuilderLocale()
  refreshSpfBuilderLocale()
  refreshTlsrptBuilderLocale()
  refreshMtaStsBuilderLocale()
  refreshBimiBuilderLocale()
  refreshRolloutLocale()
  refreshEmailInspectLocale()
  refreshWidgetToggleLocale()
  renderDomainAmpel(state.domainHealthCache)
  if (state.fullResult) {
    showResult(state.fullResult)
  } else {
    applyView()
  }
})

initChrome()
initTheme()
initView()
initSettingsUi()
initWizardUi()
initSpfWizardUi()
initTlsrptWizardUi()
initMtaStsWizardUi()
initBimiWizardUi()
initRolloutUi()
initEmailInspectUi()
initActions()
initRereadOffer()
installScreenshotApi()

void (async () => {
  try {
    aboutVersionEl.textContent = await window.api.getAppVersion()
    await loadSettings()
    const cached = await window.api.loadCache()
    if (
      cached &&
      (cached.reports.length > 0 ||
        cached.forensicReports.length > 0 ||
        cached.tlsRptReports.length > 0)
    ) {
      showResult(cached, t('status.cached', { count: cached.aggregate.reportCount }))
    }
    await showRereadOfferIfOpen()
  } catch (err) {
    setStatus(err instanceof Error ? err.message : String(err), 'error')
  }
})()
