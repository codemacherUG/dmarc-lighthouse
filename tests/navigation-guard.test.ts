import { describe, expect, it, vi } from 'vitest'

const openExternalSafe = vi.hoisted(() => vi.fn(async () => undefined))
vi.mock('../src/main/open-external', () => ({ openExternalSafe }))

import { guardNavigation, isAppNavigation } from '../src/main/navigation-guard'

const APP = 'file:///opt/app/resources/app.asar/out/renderer/index.html'

describe('isAppNavigation', () => {
  it('allows reloading the app page, also with a hash or query', () => {
    expect(isAppNavigation(APP, APP)).toBe(true)
    expect(isAppNavigation(`${APP}#settings`, APP)).toBe(true)
    expect(isAppNavigation(`${APP}?x=1`, `${APP}#a`)).toBe(true)
  })

  it('allows the dev server origin', () => {
    expect(isAppNavigation('http://localhost:5173/', 'http://localhost:5173/index.html')).toBe(true)
  })

  it('blocks other sites, other local files and other schemes', () => {
    expect(isAppNavigation('https://www.openstreetmap.org/copyright', APP)).toBe(false)
    expect(isAppNavigation('file:///etc/passwd', APP)).toBe(false)
    expect(isAppNavigation('https://evil.example/', 'http://localhost:5173/')).toBe(false)
    expect(isAppNavigation('javascript:alert(1)', APP)).toBe(false)
    expect(isAppNavigation('mailto:mail@example.com', APP)).toBe(false)
    expect(isAppNavigation('not a url', APP)).toBe(false)
  })
})

describe('guardNavigation', () => {
  function contents(): {
    on: (event: string, fn: (e: { preventDefault: () => void }, url: string) => void) => void
    getURL: () => string
    navigate: (url: string) => boolean
  } {
    let listener: ((e: { preventDefault: () => void }, url: string) => void) | null = null
    return {
      on: (_event, fn) => {
        listener = fn
      },
      getURL: () => APP,
      navigate: (url) => {
        let prevented = false
        listener?.({ preventDefault: () => (prevented = true) }, url)
        return prevented
      }
    }
  }

  it('opens foreign links in the system browser instead of the app window', () => {
    const wc = contents()
    guardNavigation(wc as never)

    expect(wc.navigate('https://www.openstreetmap.org/copyright')).toBe(true)
    expect(openExternalSafe).toHaveBeenCalledWith('https://www.openstreetmap.org/copyright')
    openExternalSafe.mockClear()
    expect(wc.navigate(`${APP}#reload`)).toBe(false)
    expect(openExternalSafe).not.toHaveBeenCalled()
  })
})
