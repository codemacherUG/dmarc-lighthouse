import { ImapFlow } from 'imapflow'
import type {
  AnalyzeProgress,
  AnalyzeResult,
  CreateMailboxResult,
  ForensicReportRow,
  ImapConnectionInput,
  ListMailboxesResult,
  MailboxListEntry,
  NewSendingSourceGroup,
  ReportRow,
  TlsRptReportRow,
  TestConnectionResult
} from '../shared/types'
import {
  addMimeSource,
  analyzeFromReports,
  emptyMimeParseBatch,
  type MimeParseBatch
} from './analyze'
import {
  accountKeyFor,
  addPendingSourceIps,
  clearFullRereadPending,
  clearKnownIpsResetPending,
  getIpEnrichment,
  listSendingServices,
  loadCachedReports,
  mergeForensicReports,
  mergeReports,
  mergeTlsRptReports,
  reportKeyFor,
  reseedKnownIps,
  saveCache,
  touchLastFetch
} from './cache'
import { t } from '../shared/i18n'
import { resolveIps } from './ipinfo'
import { groupNewSendingSources } from '../shared/sending-services'

type ProgressCallback = (progress: AnalyzeProgress) => void

interface MailboxFetchResult {
  reports: ReportRow[]
  forensicReports: ForensicReportRow[]
  tlsRptReports: TlsRptReportRow[]
  skipped: number
  errors: string[]
  uidList: number[]
  maxUid: number
  uidValidity: number | null
}

function emptyMailboxFetch(maxUid: number, uidValidity: number | null = null): MailboxFetchResult {
  return {
    reports: [],
    forensicReports: [],
    tlsRptReports: [],
    skipped: 0,
    errors: [],
    uidList: [],
    maxUid,
    uidValidity
  }
}

function normalizeUidValidity(raw: unknown): number | null {
  if (typeof raw === 'bigint') {
    const n = Number(raw)
    return Number.isSafeInteger(n) && n > 0 ? n : null
  }
  if (typeof raw === 'number' && Number.isSafeInteger(raw) && raw > 0) return raw
  return null
}

/** Build IMAP search query matching configured subject filter plus standard DMARC/TLS-RPT subjects. */
export function buildReportSearchQuery(
  subjectFilter: string,
  effectiveLastUid: number
): Record<string, unknown> {
  const filter = subjectFilter.trim()
  const searchQuery: Record<string, unknown> = filter
    ? {
        or: [
          { subject: filter },
          { subject: 'Report domain:' },
          { subject: 'TLS-RPT' },
          { subject: 'TLS Report' }
        ]
      }
    : { all: true as const }
  if (effectiveLastUid > 0) {
    searchQuery.uid = `${effectiveLastUid + 1}:*`
  }
  return searchQuery
}

/**
 * Names new source IPs by recognized service + From domain (e.g. "Microsoft 365" for
 * "example.de") instead of the raw, often ephemeral cloud IP, and resolves each group
 * against the persistent sending-service inventory.
 */
async function resolveNewSendingSources(
  newSourceIps: string[],
  freshReports: ReportRow[]
): Promise<NewSendingSourceGroup[]> {
  if (newSourceIps.length === 0) return []
  const domainByIp = new Map<string, string | null>()
  for (const report of freshReports) {
    for (const rec of report.records) {
      if (!domainByIp.has(rec.sourceIp)) {
        domainByIp.set(rec.sourceIp, rec.headerFrom ?? report.domain ?? null)
      }
    }
  }
  const infoByIp = getIpEnrichment(newSourceIps)
  try {
    for (const info of await resolveIps(newSourceIps)) infoByIp.set(info.ip, info)
  } catch {
    // Persisted enrichment or the raw IP/domain still yields a reviewable group.
  }
  const entries = newSourceIps.map((ip) => {
    const info = infoByIp.get(ip)
    return {
      ip,
      provider: info?.provider ?? null,
      domain: domainByIp.get(ip) ?? null,
      asn: info?.asn ?? null
    }
  })
  return groupNewSendingSources(entries, listSendingServices())
}

/** Loopback hosts never leave the machine, so a plaintext session there exposes nothing. */
function isLoopbackHost(host: string): boolean {
  const h = host
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
  return h === 'localhost' || h === '::1' || /^127\./.test(h)
}

/**
 * STARTTLS setting for imapflow: without direct TLS the upgrade is required, so a
 * server (or an attacker stripping the STARTTLS capability) cannot make the client
 * send the password in clear text. Loopback hosts keep the opportunistic default.
 */
export function startTlsOption(settings: Pick<ImapConnectionInput, 'host' | 'secure'>): {
  doSTARTTLS?: boolean
} {
  if (settings.secure || isLoopbackHost(settings.host)) return {}
  return { doSTARTTLS: true }
}

function createClient(settings: ImapConnectionInput): ImapFlow {
  const auth =
    settings.authMode === 'oauth' && settings.accessToken
      ? { user: settings.user, accessToken: settings.accessToken }
      : { user: settings.user, pass: settings.password ?? '' }

  const client = new ImapFlow({
    host: settings.host,
    port: settings.port,
    secure: settings.secure,
    ...startTlsOption(settings),
    auth,
    logger: false,
    connectionTimeout: 30_000,
    greetingTimeout: 30_000
  })
  // After connect, imapflow reports socket failures (reset, timeout) as an 'error'
  // event; without a listener Node throws it and the main process crashes. The
  // command in flight still rejects, so the caller sees the failure.
  client.on('error', (err: unknown) => {
    console.warn('[imap] Connection error:', formatImapError(err))
  })
  return client
}

function normalizeMailbox(path: string): string {
  return path.trim()
}

export function formatImapError(err: unknown): string {
  if (!(err instanceof Error)) return String(err)
  if (
    (err as Error & { tlsFailed?: boolean }).tlsFailed &&
    /does not support STARTTLS/.test(err.message)
  ) {
    return t('imap.starttlsRequired', { detail: err.message })
  }
  const e = err as Error & {
    responseText?: string
    responseStatus?: string
    serverResponseCode?: string
    response?: unknown
  }
  const detail =
    (typeof e.responseText === 'string' && e.responseText) ||
    (typeof e.response === 'string' && e.response) ||
    ''
  const code = e.serverResponseCode || e.responseStatus || ''
  if (detail && code) return `${code}: ${detail}`
  if (detail) return detail
  if (code && e.message === 'Command failed') return `${code}: ${e.message}`
  return e.message
}

/** Split a user-entered folder path into hierarchy segments for imapflow. */
function mailboxSegments(path: string): string[] {
  return path
    .split(/[/.]/)
    .map((p) => p.trim())
    .filter(Boolean)
    .filter((p, i) => !(i === 0 && p.toUpperCase() === 'INBOX'))
}

/** Destination folder for moves; empty / same as source → disabled. */
function resolvedArchiveMailbox(settings: ImapConnectionInput): string {
  const archive = normalizeMailbox(settings.archiveMailbox ?? '')
  const source = normalizeMailbox(settings.mailbox) || 'INBOX'
  if (!archive || archive.toLowerCase() === source.toLowerCase()) return ''
  return archive
}

function segmentKey(path: string): string {
  return path
    .split(/[/.]/)
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => p.toLowerCase())
    .join('/')
}

/**
 * Map a user/settings path to the exact server LIST path (delimiter + namespace).
 * Falls back to the requested path if nothing matches.
 */
async function resolveServerMailboxPath(client: ImapFlow, wanted: string): Promise<string> {
  const target = normalizeMailbox(wanted)
  if (!target) return target
  const listed = await client.list()
  const wantedKey = segmentKey(target)
  const wantedWithoutInbox = wantedKey.replace(/^inbox\//, '')

  for (const entry of listed) {
    const flags = entry.flags ?? new Set<string>()
    if (flags.has('\\Noselect') || flags.has('\\NonExistent')) continue
    const key = segmentKey(entry.path)
    if (key === wantedKey) return entry.path
    if (key.replace(/^inbox\//, '') === wantedWithoutInbox) return entry.path
  }
  return target
}

async function withClient<T>(
  settings: ImapConnectionInput,
  fn: (client: ImapFlow) => Promise<T>
): Promise<T> {
  const client = createClient(settings)
  try {
    await client.connect()
    return await fn(client)
  } finally {
    try {
      await client.logout()
    } catch {
      client.close()
    }
  }
}

export async function testConnection(settings: ImapConnectionInput): Promise<TestConnectionResult> {
  try {
    return await withClient(settings, async (client) => {
      // Same path resolution as the fetch, so the test does not fail on folders
      // the fetch can open (e.g. Gmail labels with a different delimiter/case).
      const path = await resolveServerMailboxPath(client, settings.mailbox || 'INBOX')
      const lock = await client.getMailboxLock(path)
      try {
        const exists =
          client.mailbox && typeof client.mailbox === 'object' ? client.mailbox.exists : 0
        return {
          ok: true,
          message: t('imap.connectOk', { mailbox: path, count: exists }),
          mailboxExists: exists
        }
      } finally {
        lock.release()
      }
    })
  } catch (err) {
    return {
      ok: false,
      message: formatImapError(err)
    }
  }
}

export async function listMailboxes(settings: ImapConnectionInput): Promise<ListMailboxesResult> {
  try {
    return await withClient(settings, async (client) => {
      const listed = await client.list()
      const mailboxes: MailboxListEntry[] = []
      for (const entry of listed) {
        const flags = entry.flags ?? new Set<string>()
        if (flags.has('\\Noselect') || flags.has('\\NonExistent')) continue
        mailboxes.push({
          path: entry.path,
          name: entry.name,
          specialUse: entry.specialUse
        })
      }
      mailboxes.sort((a, b) => a.path.localeCompare(b.path, undefined, { sensitivity: 'base' }))
      return {
        ok: true,
        message: t('imap.listOk', { count: mailboxes.length }),
        mailboxes
      }
    })
  } catch (err) {
    return {
      ok: false,
      message: formatImapError(err),
      mailboxes: []
    }
  }
}

export async function createMailbox(
  settings: ImapConnectionInput,
  path: string
): Promise<CreateMailboxResult> {
  const mailbox = normalizeMailbox(path)
  if (!mailbox) {
    return { ok: false, message: t('imap.createMailboxEmpty'), path: '', created: false }
  }
  const segments = mailboxSegments(mailbox)
  if (segments.length === 0) {
    return { ok: false, message: t('imap.createMailboxEmpty'), path: '', created: false }
  }
  try {
    return await withClient(settings, async (client) => {
      // Array form: imapflow joins with the server delimiter and applies the namespace prefix.
      const result = await client.mailboxCreate(segments)
      if (!result?.path) {
        return {
          ok: false,
          message: t('imap.createMailboxFailed', { detail: 'Command failed' }),
          path: mailbox,
          created: false
        }
      }
      return {
        ok: true,
        message: result.created
          ? t('imap.createMailboxOk', { mailbox: result.path })
          : t('imap.createMailboxExists', { mailbox: result.path }),
        path: result.path,
        created: Boolean(result.created)
      }
    })
  } catch (err) {
    return {
      ok: false,
      message: t('imap.createMailboxFailed', { detail: formatImapError(err) }),
      path: mailbox,
      created: false
    }
  }
}

export async function loadCachedAnalyzeResult(
  settings: ImapConnectionInput
): Promise<AnalyzeResult> {
  const key = accountKeyFor(settings.user, settings.host, settings.mailbox)
  const { reports, forensicReports, tlsRptReports, meta } = loadCachedReports(key)
  const result = analyzeFromReports(reports, {
    fromCache: true,
    newReports: 0,
    forensicReports,
    tlsRptReports
  })
  result.newSourceIps = []
  result.newSendingSources = await resolveNewSendingSources(meta.pendingSourceIps, reports)
  return result
}

export async function loadCombinedCachedAnalyzeResult(
  accountKeys: string[],
  options: {
    newReports?: number
    newForensicReports?: number
    newTlsRptReports?: number
    skipped?: number
    errors?: string[]
  } = {}
): Promise<AnalyzeResult> {
  let reports: ReportRow[] = []
  let forensicReports: ForensicReportRow[] = []
  let tlsRptReports: TlsRptReportRow[] = []
  const pendingSet = new Set<string>()

  for (const key of accountKeys) {
    const cached = loadCachedReports(key)
    reports = mergeReports(reports, cached.reports)
    forensicReports = mergeForensicReports(forensicReports, cached.forensicReports)
    tlsRptReports = mergeTlsRptReports(tlsRptReports, cached.tlsRptReports)
    for (const ip of cached.meta.pendingSourceIps) pendingSet.add(ip)
  }

  const pendingIps = [...pendingSet].sort()
  const result = analyzeFromReports(reports, {
    fromCache: true,
    newReports: options.newReports ?? 0,
    newForensicReports: options.newForensicReports ?? 0,
    newTlsRptReports: options.newTlsRptReports ?? 0,
    skipped: options.skipped ?? 0,
    errors: options.errors ?? [],
    forensicReports,
    tlsRptReports
  })
  result.newSourceIps = []
  result.newSendingSources = await resolveNewSendingSources(pendingIps, reports)
  return result
}

async function fetchFromMailbox(
  client: ImapFlow,
  mailbox: string,
  lastUid: number,
  storedUidValidity: number | null | undefined,
  subjectFilter: string,
  onProgress: ProgressCallback,
  label?: string
): Promise<MailboxFetchResult> {
  const path = await resolveServerMailboxPath(client, mailbox)
  const lock = await client.getMailboxLock(path)
  try {
    const serverUidValidity = normalizeUidValidity(
      client.mailbox && typeof client.mailbox === 'object' ? client.mailbox.uidValidity : null
    )
    const uidValidityReset =
      storedUidValidity != null &&
      serverUidValidity != null &&
      storedUidValidity !== serverUidValidity
    const effectiveLastUid = uidValidityReset ? 0 : lastUid

    const folderLabel = label || path
    onProgress({
      phase: 'searching',
      processed: 0,
      total: 0,
      parsed: 0,
      skipped: 0,
      message: label
        ? effectiveLastUid > 0
          ? t('imap.searchingNewFolder', { mailbox: folderLabel, uid: effectiveLastUid })
          : t('imap.searchingFolder', { mailbox: folderLabel })
        : effectiveLastUid > 0
          ? t('imap.searchingNew', { uid: effectiveLastUid })
          : t('imap.searching')
    })

    const searchQuery = buildReportSearchQuery(subjectFilter, effectiveLastUid)

    const uids = await searchUids(client, searchQuery, path)
    const uidList = uids.filter((u) => u > effectiveLastUid)

    if (uidList.length === 0) {
      return emptyMailboxFetch(effectiveLastUid, serverUidValidity ?? storedUidValidity ?? null)
    }

    const total = uidList.length
    onProgress({
      phase: 'fetching',
      processed: 0,
      total,
      parsed: 0,
      skipped: 0,
      message: label
        ? t('imap.fetchingFolder', { mailbox: folderLabel, count: total })
        : t('imap.fetching', { count: total })
    })

    const batch: MimeParseBatch = emptyMimeParseBatch()
    let processed = 0
    let maxUid = effectiveLastUid

    for await (const message of client.fetch(uidList, { uid: true, source: true }, { uid: true })) {
      processed += 1
      if (message.uid > maxUid) maxUid = message.uid
      if (message.source) {
        await addMimeSource(batch, message.uid, Buffer.from(message.source))
      }
      if (processed % 5 === 0 || processed === total) {
        onProgress({
          phase: 'fetching',
          processed,
          total,
          parsed: batch.reports.length + batch.forensicReports.length + batch.tlsRptReports.length,
          skipped: batch.skipped,
          message: t('imap.loaded', { processed, total })
        })
      }
    }

    return {
      reports: batch.reports,
      forensicReports: batch.forensicReports,
      tlsRptReports: batch.tlsRptReports,
      skipped: batch.skipped,
      errors: batch.errors,
      uidList,
      maxUid,
      uidValidity: serverUidValidity ?? storedUidValidity ?? null
    }
  } finally {
    lock.release()
  }
}

/**
 * UID SEARCH that fails loudly. imapflow answers a rejected or broken SEARCH with `false`
 * instead of throwing; taken for "no messages", that would end the fetch as up to date and
 * cancel a pending full re-read.
 */
async function searchUids(
  client: ImapFlow,
  query: Record<string, unknown>,
  path: string
): Promise<number[]> {
  const uids = await client.search(query, { uid: true })
  if (!Array.isArray(uids)) throw new Error(t('imap.searchFailed', { mailbox: path }))
  return uids
}

/** All UIDs matching the subject filter (seen + unseen). Empty filter → []. */
async function searchMatchingUids(
  client: ImapFlow,
  mailbox: string,
  subjectFilter: string
): Promise<number[]> {
  const filter = subjectFilter.trim()
  if (!filter) return []
  const path = await resolveServerMailboxPath(client, mailbox)
  const lock = await client.getMailboxLock(path)
  try {
    const uids = await searchUids(client, buildReportSearchQuery(filter, 0), path)
    return uids.filter((u) => u > 0).sort((a, b) => a - b)
  } finally {
    lock.release()
  }
}

function chunkUids(uids: number[], size = 100): number[][] {
  const out: number[][] = []
  for (let i = 0; i < uids.length; i += size) out.push(uids.slice(i, i + size))
  return out
}

async function markSeen(client: ImapFlow, mailbox: string, uidList: number[]): Promise<void> {
  if (uidList.length === 0) return
  const path = await resolveServerMailboxPath(client, mailbox)
  const lock = await client.getMailboxLock(path)
  try {
    for (const chunk of chunkUids(uidList)) {
      // imapflow returns false on failure instead of throwing.
      const ok = await client.messageFlagsAdd(chunk, ['\\Seen'], { uid: true })
      if (!ok) {
        throw new Error(`STORE \\Seen rejected (${path})`)
      }
    }
  } finally {
    lock.release()
  }
}

async function moveMessages(
  client: ImapFlow,
  mailbox: string,
  uidList: number[],
  destination: string,
  onProgress: ProgressCallback
): Promise<void> {
  if (uidList.length === 0) return
  const sourcePath = await resolveServerMailboxPath(client, mailbox)
  const destPath = await resolveServerMailboxPath(client, destination)
  if (segmentKey(sourcePath) === segmentKey(destPath)) {
    throw new Error(t('imap.moveSameFolder'))
  }
  onProgress({
    phase: 'moving',
    processed: 0,
    total: uidList.length,
    parsed: 0,
    skipped: 0,
    message: t('imap.moving', { count: uidList.length, mailbox: destPath })
  })
  const lock = await client.getMailboxLock(sourcePath)
  try {
    for (const chunk of chunkUids(uidList)) {
      // imapflow returns false on MOVE failure instead of throwing.
      let result: unknown = await client.messageMove(chunk, destPath, { uid: true })
      if (!result) {
        // Fallback: COPY + delete (servers without MOVE or flaky MOVE).
        const copied = await client.messageCopy(chunk, destPath, { uid: true })
        if (!copied) {
          throw new Error(t('imap.moveRejected', { mailbox: destPath }))
        }
        const deleted = await client.messageDelete(chunk, { uid: true })
        if (!deleted) {
          throw new Error(t('imap.moveRejected', { mailbox: destPath }))
        }
        result = copied
      }
    }
  } finally {
    lock.release()
  }
}

/** Move (and optionally mark seen) every matching message still in the fetch folder. */
async function sweepSourceToArchive(
  client: ImapFlow,
  settings: ImapConnectionInput,
  archiveMailbox: string,
  onProgress: ProgressCallback
): Promise<string[]> {
  const notes: string[] = []
  let moveUids: number[]
  try {
    moveUids = await searchMatchingUids(client, settings.mailbox, settings.subjectFilter)
  } catch (err) {
    // The reports are stored by now; a failed sweep only leaves the mails where they are.
    notes.push(t('imap.moveFailed', { detail: formatImapError(err) }))
    return notes
  }
  if (moveUids.length === 0) return notes

  if (settings.markSeenAfterFetch) {
    try {
      await markSeen(client, settings.mailbox, moveUids)
      notes.push(t('imap.markSeenOk', { count: moveUids.length }))
    } catch (err) {
      notes.push(t('imap.markSeenFailed', { detail: formatImapError(err) }))
    }
  }

  try {
    const destPath = await resolveServerMailboxPath(client, archiveMailbox)
    await moveMessages(client, settings.mailbox, moveUids, destPath, onProgress)
    notes.push(t('imap.movedNote', { count: moveUids.length, mailbox: destPath }))
  } catch (err) {
    notes.push(t('imap.moveFailed', { detail: formatImapError(err) }))
  }
  return notes
}

export async function fetchAndAnalyze(
  settings: ImapConnectionInput,
  onProgress: ProgressCallback,
  options: { retentionDays?: number } = {}
): Promise<AnalyzeResult> {
  const accountKey = accountKeyFor(settings.user, settings.host, settings.mailbox)
  const cached = loadCachedReports(accountKey)
  // A requested full re-read starts both folders from the first mail; the cached reports
  // stay and are replaced by what the mailbox still holds.
  const fullReread = cached.meta.fullRereadPending
  const lastUid = fullReread ? 0 : cached.meta.lastUid
  const uidValidity = cached.meta.uidValidity ?? null
  const lastUidArchive = fullReread ? 0 : cached.meta.lastUidArchive
  const uidValidityArchive = cached.meta.uidValidityArchive ?? null
  const archiveMailbox = resolvedArchiveMailbox(settings)

  onProgress({
    phase: 'connecting',
    processed: 0,
    total: 0,
    parsed: 0,
    skipped: 0,
    message: t('imap.connecting', { host: settings.host })
  })

  try {
    return await withClient(settings, async (client) => {
      const sourceFetch = await fetchFromMailbox(
        client,
        settings.mailbox,
        lastUid,
        uidValidity,
        settings.subjectFilter,
        onProgress
      )

      let archiveFetch: MailboxFetchResult = emptyMailboxFetch(lastUidArchive, uidValidityArchive)
      if (archiveMailbox) {
        archiveFetch = await fetchFromMailbox(
          client,
          archiveMailbox,
          lastUidArchive,
          uidValidityArchive,
          settings.subjectFilter,
          onProgress,
          archiveMailbox
        )
      }

      const freshReports = mergeReports(sourceFetch.reports, archiveFetch.reports)
      const freshForensic = mergeForensicReports(
        sourceFetch.forensicReports,
        archiveFetch.forensicReports
      )
      const freshTlsRpt = mergeTlsRptReports(sourceFetch.tlsRptReports, archiveFetch.tlsRptReports)
      const skipped = sourceFetch.skipped + archiveFetch.skipped
      const errors = [...sourceFetch.errors, ...archiveFetch.errors].slice(0, 50)
      const totalFetched = sourceFetch.uidList.length + archiveFetch.uidList.length

      if (totalFetched === 0) {
        const uidReset =
          (uidValidity != null &&
            sourceFetch.uidValidity != null &&
            uidValidity !== sourceFetch.uidValidity) ||
          (Boolean(archiveMailbox) &&
            uidValidityArchive != null &&
            archiveFetch.uidValidity != null &&
            uidValidityArchive !== archiveFetch.uidValidity)
        if (
          uidReset ||
          (uidValidity == null && sourceFetch.uidValidity != null) ||
          (Boolean(archiveMailbox) &&
            uidValidityArchive == null &&
            archiveFetch.uidValidity != null)
        ) {
          saveCache({
            accountKey,
            reports: [],
            forensicReports: [],
            tlsRptReports: [],
            lastUid: sourceFetch.maxUid,
            uidValidity: sourceFetch.uidValidity,
            lastUidArchive: archiveMailbox ? archiveFetch.maxUid : lastUidArchive,
            uidValidityArchive: archiveMailbox ? archiveFetch.uidValidity : uidValidityArchive,
            lastFailingTotal: cached.meta.lastFailingTotal,
            knownSourceIps: cached.meta.knownSourceIps
          })
        } else {
          touchLastFetch(accountKey)
        }
        if (fullReread) clearFullRereadPending(accountKey)
        const notes: string[] = []
        if (archiveMailbox) {
          notes.push(...(await sweepSourceToArchive(client, settings, archiveMailbox, onProgress)))
        }
        const base =
          cached.reports.length > 0 ||
          cached.forensicReports.length > 0 ||
          cached.tlsRptReports.length > 0
            ? t('imap.noNewCached', { count: cached.reports.length })
            : t('imap.noneFound')
        onProgress({
          phase: 'done',
          processed: 0,
          total: 0,
          parsed: cached.reports.length,
          skipped: 0,
          message: notes.length ? `${base} ${notes.join(' ')}` : base
        })
        const cachedResult = analyzeFromReports(cached.reports, {
          fromCache: true,
          newReports: 0,
          forensicReports: cached.forensicReports,
          tlsRptReports: cached.tlsRptReports
        })
        if (cached.meta.knownIpsResetPending) {
          const allIps = new Set<string>()
          for (const r of cached.reports) for (const rec of r.records) allIps.add(rec.sourceIp)
          for (const f of cached.forensicReports) if (f.sourceIp) allIps.add(f.sourceIp)
          const ips = [...allIps].sort()
          cachedResult.newSourceIps = ips
          addPendingSourceIps(accountKey, ips)
          reseedKnownIps(accountKey, allIps)
        }
        const pendingIps = [
          ...new Set([...cached.meta.pendingSourceIps, ...(cachedResult.newSourceIps ?? [])])
        ]
        cachedResult.newSendingSources = await resolveNewSendingSources(pendingIps, cached.reports)
        return cachedResult
      }

      const merged = mergeReports(cached.reports, freshReports)
      // Reports read again (full re-read, UIDVALIDITY reset) are not new, and a report that
      // arrived twice (two rua addresses ending in one mailbox) is new once.
      const seenKeys = new Set(cached.reports.map(reportKeyFor))
      const newReports = freshReports.filter((r) => {
        const key = reportKeyFor(r)
        if (seenKeys.has(key)) return false
        seenKeys.add(key)
        return true
      })
      const newReportCount = newReports.length
      // Failures the fetch brought in. Reports past the retention are deleted right after
      // the fetch and must not raise an alert on their way out.
      const retentionDays = options.retentionDays ?? 0
      const keepFrom = retentionDays > 0 ? Date.now() - retentionDays * 86_400_000 : null
      const newFailing = newReports.reduce((sum, r) => {
        const end = Date.parse(r.dateEnd || r.dateBegin)
        return keepFrom != null && Number.isFinite(end) && end < keepFrom ? sum : sum + r.failing
      }, 0)
      const mergedForensic = mergeForensicReports(cached.forensicReports, freshForensic)
      const mergedTlsRpt = mergeTlsRptReports(cached.tlsRptReports, freshTlsRpt)

      // Detect source IPs never seen for this account before. When the cache predates this
      // feature (reports but no known IPs), seed silently. An explicit reset skips that silent
      // seed on purpose — the whole point is a one-time "everything counts as new" review.
      const resetPending = cached.meta.knownIpsResetPending
      const known = new Set(cached.meta.knownSourceIps)
      const seedOnly = known.size === 0 && !resetPending
      if (seedOnly) {
        for (const r of cached.reports) for (const rec of r.records) known.add(rec.sourceIp)
      }
      const freshIps = new Set<string>()
      for (const r of freshReports) for (const rec of r.records) freshIps.add(rec.sourceIp)
      for (const f of freshForensic) {
        if (f.sourceIp) freshIps.add(f.sourceIp)
      }

      let newSourceIps: string[]
      let persistedKnownIps: Iterable<string>
      if (cached.reports.length === 0 || seedOnly) {
        newSourceIps = []
        for (const ip of freshIps) known.add(ip)
        persistedKnownIps = known
      } else if (resetPending) {
        const allIps = new Set(freshIps)
        for (const r of cached.reports) for (const rec of r.records) allIps.add(rec.sourceIp)
        newSourceIps = [...allIps].sort()
        persistedKnownIps = allIps
      } else {
        newSourceIps = [...freshIps].filter((ip) => !known.has(ip)).sort()
        persistedKnownIps = freshIps
      }
      const result = analyzeFromReports(merged, {
        skipped,
        errors,
        fromCache:
          cached.reports.length > 0 ||
          cached.forensicReports.length > 0 ||
          cached.tlsRptReports.length > 0,
        newReports: newReportCount,
        newForensicReports: freshForensic.length,
        forensicReports: mergedForensic,
        newTlsRptReports: freshTlsRpt.length,
        tlsRptReports: mergedTlsRpt
      })
      result.newSourceIps = newSourceIps
      result.newFailing = newFailing
      addPendingSourceIps(accountKey, newSourceIps)
      const pendingIps = [...new Set([...cached.meta.pendingSourceIps, ...newSourceIps])]
      result.newSendingSources = await resolveNewSendingSources(pendingIps, merged)

      saveCache({
        accountKey,
        reports: freshReports,
        forensicReports: freshForensic,
        tlsRptReports: freshTlsRpt,
        lastUid: sourceFetch.maxUid,
        uidValidity: sourceFetch.uidValidity,
        lastUidArchive: archiveMailbox ? archiveFetch.maxUid : lastUidArchive,
        uidValidityArchive: archiveMailbox ? archiveFetch.uidValidity : uidValidityArchive,
        lastFailingTotal: result.aggregate.failing,
        knownSourceIps: [...persistedKnownIps]
      })
      if (resetPending) clearKnownIpsResetPending(accountKey)
      if (fullReread) clearFullRereadPending(accountKey)

      const notes: string[] = []

      // Mark \\Seen on archive UIDs first; source mails are handled by the sweep
      // (mark + move) so leftover inbox matches are cleaned up too.
      if (settings.markSeenAfterFetch && archiveMailbox && archiveFetch.uidList.length > 0) {
        try {
          await markSeen(client, archiveMailbox, archiveFetch.uidList)
        } catch (err) {
          notes.push(t('imap.markSeenFailed', { detail: formatImapError(err) }))
        }
      }

      if (archiveMailbox) {
        notes.push(...(await sweepSourceToArchive(client, settings, archiveMailbox, onProgress)))
      } else if (settings.markSeenAfterFetch && sourceFetch.uidList.length > 0) {
        try {
          await markSeen(client, settings.mailbox, sourceFetch.uidList)
          notes.push(t('imap.markSeenOk', { count: sourceFetch.uidList.length }))
        } catch (err) {
          notes.push(t('imap.markSeenFailed', { detail: formatImapError(err) }))
        }
      }

      const doneMessage = t('imap.done', {
        newCount: newReportCount,
        total: result.reports.length,
        skipped: result.skipped
      })
      const suffix = notes.length ? ` ${notes.join(' ')}` : ''

      onProgress({
        phase: 'done',
        processed: totalFetched,
        total: totalFetched,
        parsed: result.reports.length,
        skipped: result.skipped,
        message: `${doneMessage}${suffix}`
      })

      return result
    })
  } catch (err) {
    const message = formatImapError(err)
    onProgress({
      phase: 'error',
      processed: 0,
      total: 0,
      parsed: 0,
      skipped: 0,
      message
    })
    throw err
  }
}
