import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { AccountSettingsInput } from '../src/shared/types'

const state = vi.hoisted(() => ({ userData: '' }))

vi.mock('electron', () => ({
  app: {
    getPath: () => state.userData,
    getLocale: () => 'en-US',
    setLoginItemSettings: () => undefined
  },
  nativeTheme: { themeSource: 'system' },
  safeStorage: {
    isEncryptionAvailable: () => true,
    encryptString: (value: string) => Buffer.from(`enc:${value}`, 'utf8'),
    decryptString: (buf: Buffer) => {
      const text = buf.toString('utf8')
      // Like a foreign OS key ring: data not encrypted here cannot be read.
      if (!text.startsWith('enc:')) throw new Error('cannot decrypt')
      return text.slice(4)
    }
  }
}))

type Settings = typeof import('../src/main/settings')
let settings: Settings

function accountInput(overrides: Partial<AccountSettingsInput> = {}): AccountSettingsInput {
  return {
    name: 'Work',
    provider: 'custom',
    authMode: 'password',
    host: 'imap.example.com',
    port: 993,
    secure: true,
    user: 'dmarc@example.com',
    password: 'secret-password',
    mailbox: 'INBOX',
    archiveMailbox: '',
    subjectFilter: 'Report Domain',
    markSeenAfterFetch: false,
    ...overrides
  } as AccountSettingsInput
}

function storedFile(): string {
  return readFileSync(join(state.userData, 'settings.json'), 'utf8')
}

function storedAccounts(): Array<Record<string, unknown>> {
  return JSON.parse(storedFile()).accounts
}

beforeEach(async () => {
  state.userData = mkdtempSync(join(tmpdir(), 'dmarc-settings-'))
  vi.resetModules()
  settings = await import('../src/main/settings')
})

afterEach(() => {
  rmSync(state.userData, { recursive: true, force: true })
})

describe('exportSettingsForBackup', () => {
  it('contains no passwords, tokens or license keys', () => {
    const saved = settings.saveAccount(accountInput())
    settings.saveGlobalSettings({
      ...saved.global,
      maxmindLicenseKey: 'maxmind-secret',
      oauthGoogleClientSecret: 'google-secret'
    })

    const backup = settings.exportSettingsForBackup()
    const json = JSON.stringify(backup)

    const encrypted = Buffer.from('enc:secret-password').toString('base64')
    expect(storedFile()).toContain(encrypted)
    for (const secret of ['secret-password', 'maxmind-secret', 'google-secret', encrypted]) {
      expect(json).not.toContain(secret)
    }
    expect(backup.accounts).toEqual([
      expect.objectContaining({ user: 'dmarc@example.com', host: 'imap.example.com' })
    ])
    expect(backup.global).not.toHaveProperty('pdfMonthlyLastRun')
  })

  it('stores the settings file readable only by the owner', () => {
    settings.saveAccount(accountInput())
    if (process.platform === 'win32') return
    expect(statSync(join(state.userData, 'settings.json')).mode & 0o777).toBe(0o600)
  })

  it('moves an unreadable settings file aside instead of overwriting it', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined)
    writeFileSync(join(state.userData, 'settings.json'), '{"version":2,"accounts":[{"id":', 'utf8')

    expect(settings.loadSettings().accounts).toEqual([])
    settings.saveAccount(accountInput())

    const aside = readdirSync(state.userData).filter((f) => f.includes('.unreadable-'))
    expect(aside).toHaveLength(1)
    expect(readFileSync(join(state.userData, aside[0]!), 'utf8')).toBe(
      '{"version":2,"accounts":[{"id":'
    )
    warn.mockRestore()
  })

  it('replaces the settings file without leaving a temporary file behind', () => {
    settings.saveAccount(accountInput())
    settings.saveAccount(accountInput())
    expect(readdirSync(state.userData).filter((f) => f.startsWith('settings'))).toEqual([
      'settings.json'
    ])
    expect(JSON.parse(readFileSync(join(state.userData, 'settings.json'), 'utf8'))).toMatchObject({
      version: 2
    })
  })
})

describe('importSettingsFromBackup', () => {
  it('keeps the stored password when the same login is imported again', () => {
    const saved = settings.saveAccount(accountInput())
    const id = saved.accounts[0]!.id

    settings.importSettingsFromBackup({
      accounts: [{ ...settings.exportSettingsForBackup().accounts[0]!, name: 'Renamed' }]
    })

    expect(storedAccounts()).toEqual([
      expect.objectContaining({ id, name: 'Renamed', passwordEncrypted: expect.any(String) })
    ])
    expect(settings.loadSettings().accounts[0]).toMatchObject({ hasPassword: true })
  })

  it('matches by login when the backup comes from another installation', () => {
    settings.saveAccount(accountInput())

    settings.importSettingsFromBackup({
      accounts: [
        {
          ...settings.exportSettingsForBackup().accounts[0]!,
          id: 'other-installation',
          user: 'DMARC@example.com',
          host: 'IMAP.example.com'
        }
      ]
    })

    expect(storedAccounts()).toHaveLength(1)
    expect(settings.loadSettings().accounts[0]).toMatchObject({ hasPassword: true })
  })

  it('drops the stored password when a backup moves the account to another server', () => {
    const saved = settings.saveAccount(accountInput())
    const exported = settings.exportSettingsForBackup().accounts[0]!

    settings.importSettingsFromBackup({
      accounts: [{ ...exported, id: saved.accounts[0]!.id, host: 'imap.attacker.example' }]
    })

    expect(storedAccounts()).toHaveLength(1)
    expect(storedAccounts()[0]).toMatchObject({ host: 'imap.attacker.example' })
    expect(storedAccounts()[0]).not.toHaveProperty('passwordEncrypted')
    expect(storedFile()).not.toContain(Buffer.from('enc:secret-password').toString('base64'))
    expect(settings.loadSettings().accounts[0]).toMatchObject({ hasPassword: false })
  })

  it('drops the stored password when a backup changes the user name', () => {
    const saved = settings.saveAccount(accountInput())
    const exported = settings.exportSettingsForBackup().accounts[0]!

    settings.importSettingsFromBackup({
      accounts: [{ ...exported, id: saved.accounts[0]!.id, user: 'someone-else@example.com' }]
    })

    expect(settings.loadSettings().accounts[0]).toMatchObject({
      user: 'someone-else@example.com',
      hasPassword: false
    })
  })

  it('adds new accounts without credentials and skips incomplete entries', () => {
    settings.importSettingsFromBackup({
      accounts: [
        { user: 'new@example.org', host: 'imap.example.org' } as never,
        { user: '', host: 'imap.example.org' } as never,
        null as never
      ],
      activeAccountId: 'missing'
    })

    const pub = settings.loadSettings()
    expect(pub.accounts).toEqual([
      expect.objectContaining({
        user: 'new@example.org',
        mailbox: 'INBOX',
        port: 993,
        provider: 'custom',
        hasPassword: false
      })
    ])
    expect(pub.activeAccountId).toBe(pub.accounts[0]!.id)
  })

  it('normalizes imported global settings', () => {
    settings.importSettingsFromBackup({
      global: {
        autoFetchMinutes: -5,
        pdfMonthlyDir: '  /reports  ',
        oauthGoogleClientId: '  client-id  ',
        notifyNewSource: true
      } as never
    })

    expect(settings.loadSettings().global).toMatchObject({
      autoFetchMinutes: 0,
      pdfMonthlyDir: '/reports',
      oauthGoogleClientId: 'client-id',
      notifyNewSource: true
    })
  })

  it('caps the fetch interval at one day and accepts only HTTPS resolver URLs', () => {
    const current = settings.loadSettings().global
    settings.saveGlobalSettings({
      ...current,
      autoFetchMinutes: 100_000,
      dnssecResolver: 'custom',
      dnssecResolverUrl: 'http://resolver.example/dns-query'
    })
    expect(settings.loadSettings().global).toMatchObject({
      autoFetchMinutes: 1440,
      dnssecResolverUrl: ''
    })

    settings.saveGlobalSettings({
      ...current,
      dnssecResolverUrl: ' https://resolver.example/dns-query '
    })
    expect(settings.loadSettings().global.dnssecResolverUrl).toBe(
      'https://resolver.example/dns-query'
    )
  })
})

describe('secrets migration', () => {
  it('moves passwords and global keys between installations by account ID', async () => {
    const saved = settings.saveAccount(accountInput())
    settings.saveGlobalSettings({
      ...saved.global,
      maxmindLicenseKey: 'maxmind-secret',
      oauthGoogleClientSecret: 'google-secret'
    })
    const id = saved.accounts[0]!.id
    const secrets = settings.exportSecretsForMigration()

    expect(secrets).toEqual([
      { accountId: id, password: 'secret-password' },
      {
        accountId: '__global__',
        maxmindLicenseKey: 'maxmind-secret',
        oauthGoogleClientSecret: 'google-secret'
      }
    ])

    // New installation with the same account (settings copied without secrets).
    const exported = JSON.parse(storedFile())
    for (const account of exported.accounts) delete account.passwordEncrypted
    delete exported.global.maxmindLicenseKeyEncrypted
    delete exported.global.oauthGoogleClientSecretEncrypted
    state.userData = mkdtempSync(join(tmpdir(), 'dmarc-settings-'))
    writeFileSync(join(state.userData, 'settings.json'), JSON.stringify(exported))
    vi.resetModules()
    settings = await import('../src/main/settings')
    expect(settings.hasEncryptedSecrets()).toBe(false)

    settings.importSecretsFromMigration([...secrets, { accountId: 'unknown', password: 'x' }])

    expect(settings.hasEncryptedSecrets()).toBe(true)
    expect(settings.secretsDecryptable()).toBe(true)
    expect(settings.getMaxmindLicenseKey()).toBe('maxmind-secret')
    expect(settings.loadSettings().accounts[0]).toMatchObject({ id, hasPassword: true })
    expect(settings.exportSecretsForMigration()).toEqual(secrets)
  })

  it('reports secrets that this machine cannot decrypt', () => {
    settings.saveAccount(accountInput())
    const stored = JSON.parse(storedFile())
    stored.accounts[0].passwordEncrypted = Buffer.from('garbage').toString('base64')
    writeFileSync(join(state.userData, 'settings.json'), JSON.stringify(stored))

    expect(settings.hasEncryptedSecrets()).toBe(true)
    expect(settings.secretsDecryptable()).toBe(false)
    expect(settings.exportSecretsForMigration()).toEqual([])
  })
})
