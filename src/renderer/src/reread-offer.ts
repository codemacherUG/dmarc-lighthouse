import { t } from '../../shared/i18n'
import { isAllAccountsId } from '../../shared/account'
import { setStatus } from './chrome'
import {
  btnAcceptRereadOffer,
  btnCloseRereadOffer,
  btnDeclineRereadOffer,
  btnFetch,
  rereadOfferDialog,
  rereadOfferOthersEl
} from './dom'
import { state } from './state'

/**
 * One-time offer after an upgrade whose new fields are missing in the cached reports:
 * read the report mails again, or keep the cache as it is. Closing the dialog without
 * a choice leaves the offer open for the next start.
 */
export function initRereadOffer(): void {
  const answer = async (accept: boolean): Promise<void> => {
    rereadOfferDialog.close()
    try {
      await window.api.answerRereadOffer(accept)
    } catch (err) {
      setStatus(err instanceof Error ? err.message : String(err), 'error')
      return
    }
    if (!accept) return
    // A running fetch started with the old position; the request waits for the next one.
    if (state.busy) setStatus(t('reread.queued'), 'ok')
    else btnFetch.click()
  }
  btnAcceptRereadOffer.addEventListener('click', () => void answer(true))
  btnDeclineRereadOffer.addEventListener('click', () => void answer(false))
  btnCloseRereadOffer.addEventListener('click', () => rereadOfferDialog.close())
}

export async function showRereadOfferIfOpen(): Promise<void> {
  if (!(await window.api.rereadOfferOpen())) return
  const accounts = state.settings?.accounts ?? []
  const allActive = isAllAccountsId(state.settings?.activeAccountId ?? null)
  rereadOfferOthersEl.classList.toggle('hidden', accounts.length <= 1 || allActive)
  rereadOfferDialog.showModal()
}
