import { describe, expect, it, vi } from 'vitest'

vi.mock('electron', () => ({ app: { getPath: () => '/tmp', isReady: () => false } }))

vi.mock('imapflow', async () => {
  const { EventEmitter } = await import('events')
  class FakeImapFlow extends EventEmitter {
    connect(): Promise<void> {
      return Promise.resolve()
    }
    logout(): Promise<void> {
      return Promise.resolve()
    }
    close(): void {
      this.removeAllListeners('close')
    }
    list(): Promise<never> {
      // Like a socket reset mid-command: the event fires outside any promise,
      // then the pending command rejects.
      return new Promise((_, reject) => {
        setImmediate(() => {
          this.emit('error', new Error('read ECONNRESET'))
          reject(new Error('Connection not available'))
        })
      })
    }
  }
  return { ImapFlow: FakeImapFlow }
})

import { listMailboxes } from '../src/main/imap'

describe('IMAP client errors', () => {
  it('turns a connection error event into a failed result instead of crashing', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    const result = await listMailboxes({
      host: 'imap.example.com',
      port: 993,
      secure: true,
      user: 'user@example.com',
      password: 'secret'
    } as Parameters<typeof listMailboxes>[0])

    expect(result).toMatchObject({ ok: false, message: 'Connection not available' })
    expect(warn).toHaveBeenCalledWith('[imap] Connection error:', 'read ECONNRESET')
    warn.mockRestore()
  })
})
