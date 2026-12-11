import { EventEmitter } from 'events'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { UpdateStatusPayload } from '../src/shared/types'

type Handler = (...args: unknown[]) => unknown

const env = vi.hoisted(() => ({ dev: false }))
const handlers = vi.hoisted(() => new Map<string, (...args: unknown[]) => unknown>())
const verifyDownloadedUpdate = vi.hoisted(() => vi.fn())

class FakeUpdater extends EventEmitter {
  autoDownload = true
  autoInstallOnAppQuit = true
  autoRunAppAfterInstall = false
  allowDowngrade = true
  disableWebInstaller = false
  checkForUpdates = vi.fn()
  downloadUpdate = vi.fn()
  quitAndInstall = vi.fn()
}

const updaterRef = vi.hoisted(() => ({ current: null as unknown }))

vi.mock('electron', () => ({
  BrowserWindow: class {},
  ipcMain: {
    handle: (channel: string, fn: Handler) => handlers.set(channel, fn)
  }
}))
vi.mock('@electron-toolkit/utils', () => ({
  is: {
    get dev() {
      return env.dev
    }
  }
}))
vi.mock('electron-updater', () => ({
  default: {
    get autoUpdater() {
      return updaterRef.current
    }
  }
}))
vi.mock('../src/main/update-manifest', () => ({ verifyDownloadedUpdate }))

let updater: FakeUpdater
let sent: UpdateStatusPayload[]

async function start(): Promise<void> {
  vi.resetModules()
  const { setupAutoUpdater } = await import('../src/main/updater')
  const win = {
    webContents: { send: (_channel: string, payload: UpdateStatusPayload) => sent.push(payload) }
  }
  setupAutoUpdater(() => win as never)
}

function invoke(channel: string): Promise<{ ok: boolean; message: string }> {
  const handler = handlers.get(channel)
  if (!handler) throw new Error(`no handler for ${channel}`)
  return Promise.resolve(handler()) as Promise<{ ok: boolean; message: string }>
}

async function downloadAndVerify(ok: boolean): Promise<void> {
  verifyDownloadedUpdate.mockResolvedValue(ok ? { ok: true } : { ok: false, reason: 'bad hash' })
  updater.emit('update-downloaded', { version: '2.0.0' })
  await vi.waitFor(() => expect(sent.at(-1)?.status).not.toBe('verifying'))
}

describe('setupAutoUpdater', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    env.dev = false
    handlers.clear()
    verifyDownloadedUpdate.mockReset()
    updater = new FakeUpdater()
    updater.checkForUpdates.mockResolvedValue({ updateInfo: { version: '2.0.0' } })
    updater.downloadUpdate.mockResolvedValue([])
    updaterRef.current = updater
    sent = []
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('configures the updater conservatively', async () => {
    await start()

    expect(updater.autoDownload).toBe(false)
    expect(updater.autoInstallOnAppQuit).toBe(false)
    expect(updater.allowDowngrade).toBe(false)
    expect(updater.disableWebInstaller).toBe(true)
    expect(updater.autoRunAppAfterInstall).toBe(true)
  })

  it('registers only once', async () => {
    const { setupAutoUpdater } = await (async () => {
      vi.resetModules()
      return import('../src/main/updater')
    })()
    setupAutoUpdater(() => null)
    const listeners = updater.listenerCount('error')
    setupAutoUpdater(() => null)
    expect(updater.listenerCount('error')).toBe(listeners)
  })

  it('refuses to install before the download was verified', async () => {
    await start()

    const result = await invoke('update:install')

    expect(result.ok).toBe(false)
    expect(updater.quitAndInstall).not.toHaveBeenCalled()
  })

  it('installs after a successful verification and enables install on quit', async () => {
    await start()
    await downloadAndVerify(true)

    expect(sent.map((p) => p.status)).toEqual(['verifying', 'downloaded'])
    expect(updater.autoInstallOnAppQuit).toBe(true)
    const result = await invoke('update:install')
    expect(result.ok).toBe(true)
    expect(updater.quitAndInstall).toHaveBeenCalledWith(false, true)
  })

  it('blocks the install when the verification fails', async () => {
    await start()
    await downloadAndVerify(false)

    const last = sent.at(-1)
    expect(last?.status).toBe('error')
    expect(updater.autoInstallOnAppQuit).toBe(false)
    expect((await invoke('update:install')).ok).toBe(false)
    expect(updater.quitAndInstall).not.toHaveBeenCalled()
  })

  it('withdraws a verified update when a newer one shows up', async () => {
    await start()
    await downloadAndVerify(true)

    updater.emit('update-available', { version: '2.0.1' })

    expect(sent.at(-1)).toEqual({ status: 'available', version: '2.0.1' })
    expect(updater.autoInstallOnAppQuit).toBe(false)
    expect((await invoke('update:install')).ok).toBe(false)
  })

  it('withdraws a verified update after an updater error', async () => {
    await start()
    await downloadAndVerify(true)

    updater.emit('error', new Error('boom'))

    expect(sent.at(-1)).toMatchObject({ status: 'error', message: 'boom' })
    expect(updater.autoInstallOnAppQuit).toBe(false)
    expect((await invoke('update:install')).ok).toBe(false)
  })

  it('starts only one download at a time', async () => {
    await start()
    let finish: () => void = () => {}
    updater.downloadUpdate.mockReturnValue(new Promise<void>((resolve) => (finish = resolve)))

    const first = invoke('update:download')
    const second = await invoke('update:download')
    finish()
    await first

    expect(second.ok).toBe(true)
    expect(updater.downloadUpdate).toHaveBeenCalledTimes(1)
  })

  it('allows a new download after a failed one', async () => {
    await start()
    updater.downloadUpdate.mockRejectedValueOnce(new Error('disk full'))

    const failed = await invoke('update:download')
    await invoke('update:download')

    expect(failed).toEqual({ ok: false, message: 'disk full' })
    expect(updater.downloadUpdate).toHaveBeenCalledTimes(2)
  })

  it('forwards progress events to the window', async () => {
    await start()

    updater.emit('checking-for-update')
    updater.emit('download-progress', { percent: 42, transferred: 420, total: 1000 })
    updater.emit('update-not-available', { version: '1.0.0' })

    expect(sent).toEqual([
      { status: 'checking' },
      { status: 'downloading', percent: 42, transferred: 420, total: 1000 },
      { status: 'not-available', version: '1.0.0' }
    ])
  })

  it('updates the AppImage path when the updater renames it', async () => {
    const previous = process.env.APPIMAGE
    await start()

    updater.emit('appimage-filename-updated', '/opt/app-2.0.0.AppImage')
    expect(process.env.APPIMAGE).toBe('/opt/app-2.0.0.AppImage')
    updater.emit('appimage-filename-updated', '  ')
    expect(process.env.APPIMAGE).toBe('/opt/app-2.0.0.AppImage')

    if (previous === undefined) delete process.env.APPIMAGE
    else process.env.APPIMAGE = previous
  })

  it('keeps connectivity errors of the automatic check out of the banner and retries', async () => {
    const offline = new Error('net::ERR_INTERNET_DISCONNECTED')
    updater.checkForUpdates.mockImplementation(async () => {
      updater.emit('error', offline)
      throw offline
    })
    await start()

    await vi.advanceTimersByTimeAsync(4_000)
    expect(updater.checkForUpdates).toHaveBeenCalledTimes(1)
    expect(sent.at(-1)).toMatchObject({ status: 'error', silent: true })

    await vi.advanceTimersByTimeAsync(30_000)
    expect(updater.checkForUpdates).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(120_000)
    expect(updater.checkForUpdates).toHaveBeenCalledTimes(3)
    await vi.advanceTimersByTimeAsync(600_000)
    expect(updater.checkForUpdates).toHaveBeenCalledTimes(4)
    await vi.advanceTimersByTimeAsync(3_600_000)
    expect(updater.checkForUpdates).toHaveBeenCalledTimes(4)
  })

  it('shows real errors of the automatic check and does not retry', async () => {
    const broken = new Error('Cannot parse releases feed')
    updater.checkForUpdates.mockImplementation(async () => {
      updater.emit('error', broken)
      throw broken
    })
    await start()

    await vi.advanceTimersByTimeAsync(4_000)
    expect(sent.at(-1)).toEqual({ status: 'error', message: 'Cannot parse releases feed' })
    await vi.advanceTimersByTimeAsync(3_600_000)
    expect(updater.checkForUpdates).toHaveBeenCalledTimes(1)
  })

  it('shows connectivity errors of a manual check in the banner', async () => {
    await start()
    updater.checkForUpdates.mockRejectedValueOnce(new Error('net::ERR_INTERNET_DISCONNECTED'))

    const result = await invoke('update:check')

    expect(result.ok).toBe(false)
    const last = sent.at(-1)
    expect(last?.status).toBe('error')
    expect(last && 'silent' in last ? last.silent : undefined).toBeUndefined()
  })

  describe('in development', () => {
    beforeEach(() => {
      env.dev = true
    })

    it('disables check, download and install and never schedules a check', async () => {
      await start()

      expect((await invoke('update:check')).ok).toBe(false)
      expect(sent).toEqual([{ status: 'not-available', version: '' }])
      expect((await invoke('update:download')).ok).toBe(false)
      expect((await invoke('update:install')).ok).toBe(false)
      await vi.advanceTimersByTimeAsync(60_000)
      expect(updater.checkForUpdates).not.toHaveBeenCalled()
      expect(updater.downloadUpdate).not.toHaveBeenCalled()
      expect(updater.listenerCount('error')).toBe(0)
    })
  })
})
