import type { WebContents } from 'electron'
import { openExternalSafe } from './open-external'

/**
 * Whether a navigation stays inside the app page. The renderer has the preload API, so it must
 * never load another site (for example after a click on a plain link such as the map
 * attribution); a reload of the app itself, or the dev server, stays allowed.
 */
export function isAppNavigation(targetUrl: string, currentUrl: string): boolean {
  let target: URL
  let current: URL
  try {
    target = new URL(targetUrl)
    current = new URL(currentUrl)
  } catch {
    return false
  }
  if (target.protocol === 'file:' && current.protocol === 'file:') {
    return target.pathname === current.pathname
  }
  if (target.protocol === 'http:' || target.protocol === 'https:') {
    return target.origin === current.origin
  }
  return false
}

/** Keep a window on its own page and hand every other link to the system browser. */
export function guardNavigation(contents: WebContents): void {
  contents.on('will-navigate', (event, url) => {
    if (isAppNavigation(url, contents.getURL())) return
    event.preventDefault()
    void openExternalSafe(url).catch((err) => {
      console.error(err)
    })
  })
}
