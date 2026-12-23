import type { AppLocale } from './i18n'
import type { MailboxNoiseProvider } from './mailbox-ip'
import type { SenderKind } from './sender'
import type {
  NewSendingSourceGroup,
  SendingService,
  SendingServiceInput,
  SendingServiceStatus
} from './sending-services'
import type { AppTheme } from './theme'

export type {
  AppLocale,
  AppTheme,
  SenderKind,
  SendingService,
  SendingServiceInput,
  SendingServiceStatus,
  NewSendingSourceGroup
}

export type ProviderPreset = 'gmail' | 'outlook' | 'microsoft' | 'custom'

export type AuthMode = 'password' | 'oauth'

export type OAuthProvider = 'google' | 'microsoft'

export type DnssecResolver = 'cloudflare' | 'custom'

export type DateRangePreset = 'all' | '7' | '30' | '90' | 'custom'

/** Dashboard date filter applied on load and after "Reset". */
export const DEFAULT_DATE_RANGE: DateRangePreset = '90'

/** Applied DMARC disposition: reject vs everything else (none/quarantine). */
export type DispositionFilter = 'all' | 'reject' | 'not-reject'

export type UpdateStatusPayload =
  | { status: 'checking' }
  | { status: 'available'; version: string }
  | { status: 'not-available'; version: string }
  | { status: 'downloading'; percent: number; transferred: number; total: number }
  | { status: 'verifying'; version: string }
  | { status: 'downloaded'; version: string }
  /** `silent`: transient connectivity problem during the automatic check — status line only, no banner. */
  | { status: 'error'; message: string; silent?: boolean }

interface ProviderDefaults {
  host: string
  port: number
  secure: boolean
}

export const PROVIDER_PRESETS: Record<ProviderPreset, ProviderDefaults> = {
  gmail: { host: 'imap.gmail.com', port: 993, secure: true },
  outlook: { host: 'outlook.office365.com', port: 993, secure: true },
  microsoft: { host: 'outlook.office365.com', port: 993, secure: true },
  custom: { host: '', port: 993, secure: true }
}

/** Resolved connection used by the IMAP layer. */
export interface ImapConnectionInput {
  provider: ProviderPreset
  host: string
  port: number
  secure: boolean
  user: string
  authMode: AuthMode
  /** Present for password auth. */
  password?: string
  /** Present for OAuth (XOAUTH2) auth. */
  accessToken?: string
  mailbox: string
  /** When set and different from `mailbox`, fetched messages are moved here after import. */
  archiveMailbox: string
  subjectFilter: string
  markSeenAfterFetch: boolean
}

/** Account form input from the renderer. `id` is null for a new account. */
export interface AccountSettingsInput {
  id: string | null
  /** Custom display name; empty = use suggested domain name. */
  name: string
  provider: ProviderPreset
  authMode: AuthMode
  host: string
  port: number
  secure: boolean
  user: string
  password: string
  mailbox: string
  /** Empty = do not move messages after fetch. */
  archiveMailbox: string
  subjectFilter: string
  markSeenAfterFetch: boolean
}

export interface AccountPublic {
  id: string
  /** Stored custom name (may be empty). */
  name: string
  /** Name shown in the UI (custom or suggested domain). */
  label: string
  /** Suggested default name (usually the email domain). */
  suggestedName: string
  provider: ProviderPreset
  authMode: AuthMode
  host: string
  port: number
  secure: boolean
  user: string
  mailbox: string
  archiveMailbox: string
  subjectFilter: string
  hasPassword: boolean
  /** True when a refresh token is stored for OAuth. */
  hasOAuth: boolean
  markSeenAfterFetch: boolean
}

/** IMAP folder entry returned by LIST. */
export interface MailboxListEntry {
  path: string
  name: string
  /** Special-use flag if the server reports one (e.g. \\Archive). */
  specialUse?: string
}

export interface ListMailboxesResult {
  ok: boolean
  message: string
  mailboxes: MailboxListEntry[]
}

export interface CreateMailboxResult {
  ok: boolean
  message: string
  path: string
  created: boolean
}

export interface GlobalSettings {
  autoFetchMinutes: number
  notifyOnFail: boolean
  /** Alert when the 7-day pass rate falls below this percentage. 0 = off. */
  passRateAlertThreshold: number
  /** Alert when a previously unseen source IP shows up in new reports. */
  notifyNewSource: boolean
  /** Ignore list for source alerts: IPs or prefixes with `*`, comma/newline separated. */
  ignoredSources: string
  /** Keep running in the system tray when the window is closed. */
  runInTray: boolean
  /** Launch the app automatically when the user logs in. */
  openAtLogin: boolean
  /** UI language. */
  language: AppLocale
  /** UI color scheme. `auto` follows the operating system. */
  theme: AppTheme
  /** Optional Google OAuth client ID (desktop/public PKCE client). */
  oauthGoogleClientId: string
  /**
   * Optional Google OAuth client secret (required by Google's token endpoint for "Desktop app" clients).
   * Write-only: load always returns ''; non-empty on save replaces the stored secret.
   */
  oauthGoogleClientSecret: string
  /** Whether an encrypted Google OAuth client secret (or DMARC_GOOGLE_CLIENT_SECRET) is configured. */
  hasOauthGoogleClientSecret: boolean
  /** Optional Microsoft Entra / Azure AD application (client) ID. */
  oauthMicrosoftClientId: string
  /** Master switch for IP enrichment (PTR still runs when off). */
  enrichmentEnabled: boolean
  /** Use HTTPS geo lookup when GeoLite2 DBs are missing (opt-in). */
  geoIpOnlineFallback: boolean
  /**
   * MaxMind license key for GeoLite2 download.
   * Write-only: load always returns ''; non-empty on save replaces the stored key.
   */
  maxmindLicenseKey: string
  /** Whether an encrypted MaxMind license key is stored. */
  hasMaxmindLicenseKey: boolean
  /** Query DNSBLs (Spamhaus ZEN, dnswl). */
  dnsblEnabled: boolean
  /** Match source IPs against cloud provider prefix lists. */
  cloudRangesEnabled: boolean
  /** Allow on-demand RDAP/WHOIS lookups. */
  rdapEnabled: boolean
  /** Run DNSSEC validation as part of the DNS check. */
  dnssecEnabled: boolean
  /** Validating DNS-over-HTTPS resolver used exclusively for the DNSSEC status. */
  dnssecResolver: DnssecResolver
  /** HTTPS DNS-over-HTTPS endpoint used when `dnssecResolver` is `custom`. */
  dnssecResolverUrl: string
  /** Persist dashboard filter: hide mailbox-provider SPF-fail / DKIM-pass noise. */
  hideMailboxNoise: boolean
  /**
   * Built-in mailbox families for the noise filter (`google,microsoft,yahoo,apple,other`).
   * Missing setting loads all; empty means none.
   */
  mailboxNoiseProviders: string
  /**
   * PTR domains or source IPs treated as recipient-side scanner noise
   * (one suffix, IP, or `/regex/` per line).
   * Missing setting loads the shipped default; empty means none.
   */
  scannerNoiseHosts: string
  /** Write a PDF management report for the finished month, once per month. */
  pdfMonthlyEnabled: boolean
  /** Output folder for monthly reports; empty = Documents/DMARC Lighthouse. */
  pdfMonthlyDir: string
  /** Read-only: when the last monthly report was written (ISO), '' if never. */
  pdfMonthlyLastRun: string
  /** Days to keep aggregate, forensic, and TLS-RPT reports in cache (0 = keep forever). */
  reportRetentionDays: number
}

export interface ConfigBackupAccount {
  id: string
  name?: string
  provider: ProviderPreset
  authMode?: AuthMode
  host: string
  port: number
  secure: boolean
  user: string
  mailbox: string
  archiveMailbox?: string
  subjectFilter: string
  markSeenAfterFetch?: boolean
}

export interface ConfigBackupPayload {
  format: 'dmarc-lighthouse-config'
  version: 1
  exportedAt: string
  activeAccountId: string | null
  accounts: ConfigBackupAccount[]
  global: Omit<
    GlobalSettings,
    | 'oauthGoogleClientSecret'
    | 'hasOauthGoogleClientSecret'
    | 'maxmindLicenseKey'
    | 'hasMaxmindLicenseKey'
    | 'pdfMonthlyLastRun'
  >
  sendingServices: SendingService[]
  domainDkimSelectors: Record<string, DomainDkimSelector[]>
}

export interface ReportRetentionCleanupResult {
  deletedReports: number
  deletedForensic: number
  deletedTlsRpt: number
}

export interface SettingsPublic {
  accounts: AccountPublic[]
  activeAccountId: string | null
  global: GlobalSettings
}

export interface AnalyzeProgress {
  phase: 'connecting' | 'searching' | 'fetching' | 'parsing' | 'moving' | 'done' | 'error'
  processed: number
  total: number
  parsed: number
  skipped: number
  message?: string
}

interface SerializedReason {
  type: string | null
  comment: string | null
}

export interface SerializedRecord {
  sourceIp: string
  count: number
  disposition: string | null
  dkimResult: string | null
  spfResult: string | null
  headerFrom: string | null
  dkimDomain: string | null
  spfDomain: string | null
  /** DKIM selectors seen in auth_results (for DNS checks). */
  dkimSelectors: string[]
  /**
   * Aligned DKIM selectors whose signature verified (`pass`). A pass proves the key was
   * published, so only these count as the domain's own. Undefined on records cached
   * before this was tracked.
   */
  dkimPassSelectors?: string[]
  /** Raw (unaligned) SPF auth_results outcome for `spfDomain`, e.g. "pass"/"fail"/"none". */
  spfRawResult?: string | null
  /** Raw (unaligned) DKIM auth_results outcome for `dkimDomain`. */
  dkimRawResult?: string | null
  /**
   * Recipient domain (`<envelope_to>`), lowercased. Only some receivers report it
   * (Microsoft does); undefined on records cached before this was tracked.
   */
  envelopeTo?: string | null
  /**
   * Derived per report, never stored: this failure was measured on a second hop inside
   * the recipient's own infrastructure — see `markRecipientRelays`.
   */
  recipientRelay?: boolean
  passesDmarc: boolean
  reasons: SerializedReason[]
}

export interface ReportRow {
  reportId: string
  orgName: string
  domain: string
  dateBegin: string
  dateEnd: string
  total: number
  passing: number
  failing: number
  passRate: number
  policyP: string | null
  records: SerializedRecord[]
}

/** Sanitized DMARC failure / forensic (RUF) report — no message bodies. */
export interface ForensicReportRow {
  id: string
  reportId: string | null
  orgName: string | null
  reportedDomain: string | null
  arrivalDate: string | null
  sourceIp: string | null
  authFailure: string | null
  deliveryResult: string | null
  envelopeFrom: string | null
  headerFrom: string | null
  originalRcptTo: string | null
  authenticationResults: string | null
  subject: string | null
  feedbackType: string | null
}

export interface TlsRptFailureDetailRow {
  resultType: string
  sendingMtaIp: string | null
  receivingMxHostname: string | null
  receivingIp: string | null
  failedSessionCount: number
  additionalInformation: string | null
  failureReasonCode: string | null
}

export interface TlsRptPolicyRow {
  policyType: string
  policyString: string[]
  policyDomain: string
  mxHosts: string[]
  successfulSessions: number
  failedSessions: number
  failureDetails: TlsRptFailureDetailRow[]
}

export interface TlsRptReportRow {
  id: string
  reportId: string
  orgName: string
  dateBegin: string
  dateEnd: string
  successfulSessions: number
  failedSessions: number
  policies: TlsRptPolicyRow[]
}

export interface AlignmentBreakdown {
  pass: number
  fail: number
  other: number
}

export interface NamedBucket {
  name: string
  count: number
  passing: number
  failing: number
  delivered: number
  passRate: number
  /** Optional labels for IP rows (PTR / known provider). */
  label?: string | null
  provider?: string | null
}

export interface VolumePoint {
  date: string
  total: number
  passing: number
  failing: number
  passRate: number
}

/**
 * Why delivered messages failed DMARC — the answer decides what to do next.
 * - `forwarder`: receiver flagged forwarding / mailing list, usually not actionable
 * - `thirdParty`: signed or sent under a foreign domain — an ESP without alignment
 * - `broken`: own domain authenticated but alignment or the signature failed
 * - `unauthenticated`: no SPF and no DKIM at all — the spoofing candidate
 * - `recipientRelay`: the recipient got the same mail directly and passing; this copy
 *   failed on a relay hop inside the recipient's infrastructure — not fixable by the sender
 */
export type FailCategory =
  'forwarder' | 'thirdParty' | 'broken' | 'unauthenticated' | 'recipientRelay'

/** Recipient domain of problem mail, as reported in `<envelope_to>`. */
export interface RecipientCount {
  domain: string
  count: number
}

/** Message counts per failure category. */
export type FailCategoryCounts = Partial<Record<FailCategory, number>>

/** Source IP with delivered auth-fails — useful during DMARC rollout. */
export interface ProblemSourceRow {
  sourceIp: string
  count: number
  spfFail: number
  dkimFail: number
  /** Messages with a raw SPF pass that still failed DMARC alignment. */
  spfAuthPass?: number
  /** Messages with a raw DKIM pass that still failed DMARC alignment. */
  dkimAuthPass?: number
  /** Most frequent header-from among problem rows for this IP. */
  headerFrom: string | null
  /** Other IPs in the same ASN/provider + From group (after enrichment). */
  extraIps?: string[]
  /** Messages per failure category. */
  categories?: FailCategoryCounts
  /** Dominant failure category by message count. */
  category?: FailCategory | null
  /** Recipient domains of these messages, most frequent first (when the receiver reports them). */
  recipients?: RecipientCount[]
}

/** Kibana-ähnliche Dashboard-Aggregationen über alle Records. */
export interface DashboardData {
  dmarc: AlignmentBreakdown
  spf: AlignmentBreakdown
  dkim: AlignmentBreakdown
  dispositions: NamedBucket[]
  byOrg: NamedBucket[]
  bySourceIp: NamedBucket[]
  byHeaderFrom: NamedBucket[]
  volumeByDay: VolumePoint[]
  /** Unhealthy outcomes (delivered auth-fails) grouped by source IP. */
  problemSources: ProblemSourceRow[]
  /** Number of reporting organizations; `byOrg` only lists the largest ones. */
  orgCount?: number
}

/** Outcome of a local file import. */
interface ImportSummary {
  /** Reports newly stored in the cache. */
  added: number
  /** Reports that replaced an already cached report with the same ID. */
  updated: number
  /** Forensic reports newly stored. */
  addedForensic: number
  /** TLS-RPT reports newly stored. */
  addedTlsRpt: number
  /** TLS-RPT reports that replaced an existing cached report. */
  updatedTlsRpt: number
  /** False when the cache write failed and the data only exists for this session. */
  persisted: boolean
}

export interface AnalyzeResult {
  aggregate: {
    reportCount: number
    total: number
    passing: number
    failing: number
    passRate: number
    dateBegin: string | null
    dateEnd: string | null
    domains: string[]
  }
  dashboard: DashboardData
  reports: ReportRow[]
  /** Forensic / RUF failure reports (sanitized). */
  forensicReports: ForensicReportRow[]
  /** SMTP TLS reporting aggregates, kept separate from DMARC reports. */
  tlsRptReports: TlsRptReportRow[]
  skipped: number
  errors: string[]
  /** True when result came (partly) from local cache. */
  fromCache?: boolean
  /** Newly parsed report count in this fetch. */
  newReports?: number
  /** Newly parsed forensic reports in this fetch. */
  newForensicReports?: number
  /** Newly parsed TLS-RPT reports in this fetch. */
  newTlsRptReports?: number
  /** DMARC-failing messages in the reports this fetch added to the cache. */
  newFailing?: number
  /** Source IPs that were not seen in any earlier fetch of this account. */
  newSourceIps?: string[]
  /** New source IPs grouped by recognized provider + From domain, with inventory status. */
  newSendingSources?: NewSendingSourceGroup[]
  /** Account this result belongs to (set for IMAP fetches). */
  accountId?: string
  /** Set for local file imports. */
  imported?: ImportSummary
}

export interface TestConnectionResult {
  ok: boolean
  message: string
  mailboxExists?: number
}

export type GeoSource = 'maxmind' | 'online' | 'none'

export interface IpInfo {
  ip: string
  ptr: string | null
  /** Sending service (e.g. "Amazon SES") or the network label as fallback. */
  provider: string | null
  /** What kind of service `provider` is, when it was recognized. */
  senderKind: SenderKind | null
  country: string | null
  countryCode: string | null
  city: string | null
  /** WGS84 latitude from GeoLite2 / online lookup, when available. */
  lat: number | null
  /** WGS84 longitude from GeoLite2 / online lookup, when available. */
  lon: number | null
  asn: number | null
  asOrg: string | null
  cloudProvider: string | null
  dnsblHits: string[]
  geoSource: GeoSource
}

export type DomainHealthStatus = 'ok' | 'warn' | 'bad' | 'unknown'

/** Per-domain volume stats from aggregate reports (no DNS yet). */
export interface DomainStats {
  domain: string
  total: number
  passing: number
  failing: number
  passRate: number
  /** DKIM selectors seen in report auth results. */
  dkimSelectors: string[]
  /** Subset of `dkimSelectors` that passed DKIM at least once (proven to be the domain's own). */
  dkimVerifiedSelectors: string[]
}

export interface DomainHealth extends DomainStats {
  dmarcPolicy: string | null
  spfOk: boolean | null
  dkimOk: boolean | null
  /** Enabled DKIM selectors that have no record in DNS. */
  dkimMissingSelectors: string[]
  status: DomainHealthStatus
  /** i18n message keys explaining the status. */
  reasons: string[]
}

export interface DomainDkimSelector {
  selector: string
  enabled: boolean
  /** Added by the user: always checked in DNS while enabled. */
  manual?: boolean
  /** Passed DKIM in the current Ampel window (set by the last Ampel run). */
  verified?: boolean
}

export interface RdapInfo {
  ip: string
  org: string | null
  country: string | null
  cidr: string | null
  abuseEmail: string | null
  rawSummary: string | null
  error?: string
}

export interface GeoLiteStatus {
  cityDb: boolean
  asnDb: boolean
  dir: string
}

export interface GeoLiteDownloadResult {
  ok: boolean
  message: string
}

export interface DkimSelectorCheck {
  selector: string
  found: boolean
  record: string | null
  /** True when the record explicitly revokes the key via an empty `p=` tag (RFC 6376 §3.6.1). */
  revoked?: boolean
  /** True when a record exists but its `p=` is no usable key, e.g. cut off (then `found: false`). */
  invalidKey?: boolean
  /** Key type from `k=` (defaults to `rsa` per RFC 6376; `ed25519` per RFC 8463). */
  keyType?: string | null
  /** Public key strength in bits (e.g. 1024, 2048 for RSA; 256 for Ed25519), when `p=` is parseable. */
  keyBits?: number | null
  /** True when RSA key is < 1024 bits (insecure) or 1024 bits (weak / should upgrade to 2048). */
  weakKey?: boolean
  /** True when `t=y` flag is set (domain is testing DKIM; verifiers treat signed/unsigned equally). */
  testing?: boolean
  error?: string
}

type DnsResolverMode = 'authoritative' | 'recursive'

export interface DnsResolverInfo {
  mode: DnsResolverMode
  /** Zone whose NS were used (authoritative only). */
  zone: string | null
  /** NS hostnames (authoritative only). */
  nameservers: string[]
}

type DnssecStatus = 'validated' | 'unsigned' | 'error'

export interface DnssecCheckResult {
  /** DNSSEC validation result from a validating recursive resolver. */
  status: DnssecStatus
  /** Hostname of the resolver that produced this result. */
  resolver: string
  error?: string
}

/** One external `rua=`/`ruf=` destination and its `_report._dmarc` authorization record. */
export interface DmarcReportAuthCheck {
  host: string
  tags: Array<'rua' | 'ruf'>
  /** TXT name that was queried: `<policy domain>._report._dmarc.<host>`. */
  queryName: string
  /** True when a `v=DMARC1` record answers; null when the lookup itself failed. */
  authorized: boolean | null
  record?: string
  error?: string
}

export interface DnsCheckResult {
  domain: string
  dmarc: {
    found: boolean
    records: string[]
    policy: string | null
    rua: string | null
    ruf: string | null
    /** Host where the record was actually found (RFC 9989 tree walk may climb above `_dmarc.{domain}`). */
    host?: string
    /** True when no record existed at `_dmarc.{domain}` and an ancestor zone's record was used instead. */
    treeWalked?: boolean
    /** `t=y` — testing mode. */
    testing?: boolean
    /** `np=` — policy for non-existent subdomains. */
    np?: string | null
    /** `psd=y` — this record applies to a public suffix domain. */
    psd?: boolean
    /**
     * External report destinations from `rua=`/`ruf=` and whether each one authorizes
     * this domain (RFC 7489 §7.1). Empty when all destinations are in the own
     * organizational domain; absent on older cached results.
     */
    reportAuth?: DmarcReportAuthCheck[]
    /** More than one DMARC record at the name: receivers then apply none (RFC 7489 §6.6.3). */
    multipleRecords?: boolean
    error?: string
  }
  spf: {
    found: boolean
    records: string[]
    /** Invalid tokens in the SPF record that trigger an RFC 7208 `permerror`. */
    syntaxErrors?: string[]
    /** True when multiple `v=spf1` TXT records exist (RFC 7208 §3.2 `permerror`). */
    multipleRecords?: boolean
    error?: string
  }
  /** MX records (optional on older cached results). */
  mx?: {
    records: Array<{ exchange: string; priority: number }>
    blacklist?: Array<{
      exchange: string
      addresses: Array<{ ip: string; lists: string[] }>
    }>
    error?: string
  }
  dkim: {
    selectors: DkimSelectorCheck[]
  }
  /** BIMI assertion at `default._bimi.{domain}` (optional on older cached results). */
  bimi?: BimiCheckResult
  /** DNSSEC status (optional on older cached results). */
  dnssec?: DnssecCheckResult
  resolver?: DnsResolverInfo
  /**
   * A resolver error (timeout, no network) kept at least one record from being read.
   * Records reported as missing may well exist, so nothing follows from them.
   */
  lookupFailed?: boolean
  checkedAt: string
}

export type DnsHistorySnapshotKind = 'dns' | 'transport'

export interface DnsHistorySnapshot {
  id: number
  domain: string
  kind: DnsHistorySnapshotKind
  checkedAt: string
  dns: DnsCheckResult | null
  transport: TransportSecurityResult | null
}

export type DnsDriftKind =
  | 'dmarc-changed'
  | 'spf-changed'
  | 'spf-include-removed'
  | 'dkim-key-added'
  | 'dkim-key-removed'
  | 'dkim-key-changed'
  | 'bimi-changed'
  | 'tls-rpt-changed'
  | 'mta-sts-policy-changed'

export interface DnsDriftEvent {
  id: number
  domain: string
  kind: DnsDriftKind
  checkedAt: string
  title: string
  detail: string
  before: string | null
  after: string | null
  selector?: string
}

export interface DnsReportCorrelation {
  driftId: number
  domain: string
  driftAt: string
  beforeReportId: string
  afterReportId: string
  beforeWindowEnd: string
  afterWindowBegin: string
  beforeFailRate: number
  afterFailRate: number
  deltaPercentagePoints: number
  hoursAfter: number
}

export interface DnsHistoryResult {
  domain: string
  snapshots: DnsHistorySnapshot[]
  drifts: DnsDriftEvent[]
  correlations: DnsReportCorrelation[]
}

export interface BimiSvgValidation {
  ok: boolean
  bytes?: number
  tinyPs?: boolean
  hasTitle?: boolean
  hasForbiddenElements?: boolean
  error?: string
}

export interface BimiAuthorityValidation {
  ok: boolean
  subject?: string | null
  issuer?: string | null
  validTo?: string | null
  expired?: boolean
  error?: string
}

/** TXT at `{selector}._bimi.{domain}` (BIMI assertion record). */
export interface BimiCheckResult {
  domain: string
  selector: string
  host: string
  found: boolean
  records: string[]
  location: string | null
  authority: string | null
  svgValidation?: BimiSvgValidation | null
  authorityValidation?: BimiAuthorityValidation | null
  error?: string
}

export interface TlsRptCheck {
  found: boolean
  records: string[]
  /** Report targets from `rua=` (mailto: or https:). */
  rua: string[]
  error?: string
}

export interface MtaStsPolicy {
  version: string | null
  mode: 'enforce' | 'testing' | 'none' | null
  mx: string[]
  maxAgeSeconds: number | null
}

export interface MtaStsCheck {
  found: boolean
  id: string | null
  records: string[]
  policyUrl: string
  policy: MtaStsPolicy | null
  error?: string
  policyError?: string
  /** The policy host did not answer (as opposed to: there is no policy, or an invalid one). */
  policyUnreachable?: boolean
}

export interface DaneMxCheck {
  host: string
  preference: number
  /** Rendered TLSA records, e.g. `3 1 1 a1b2…`. */
  tlsa: string[]
  found: boolean
  /** True when the TLSA RRset was DNSSEC-authenticated (AD=1); false when unsigned (RFC 7672 requires DNSSEC). */
  dnssecValidated?: boolean
  error?: string
}

interface DaneCheck {
  mx: DaneMxCheck[]
  error?: string
}

export type TransportSecurityStatus = 'ok' | 'warn' | 'bad' | 'unknown'

/** One finding from the transport check; `level` is why the badge is not OK. */
export interface TransportReason {
  key: string
  level: Exclude<TransportSecurityStatus, 'unknown'>
}

/** SMTP transport hardening: TLS-RPT reporting, MTA-STS policy, DANE/TLSA. */
export interface TransportSecurityResult {
  domain: string
  tlsrpt: TlsRptCheck
  mtaSts: MtaStsCheck
  dane: DaneCheck
  status: TransportSecurityStatus
  reasons: TransportReason[]
  checkedAt: string
  /** A resolver error (not "no such record") kept a record from being read. */
  lookupFailed?: boolean
}

/** Certificate an MX host presented after STARTTLS. */
export interface MxTlsCertInfo {
  /** Common name, or the first DNS name when the subject has none. */
  subject: string
  issuer: string
  validFrom: string
  validTo: string
  /** Whole days until `validTo`; negative once expired. */
  daysLeft: number
  /** Certificate names cover the MX host name. */
  hostMatch: boolean
  /** Chain leads to a root in the local trust store (name and expiry are judged separately). */
  trusted: boolean
  trustError?: string
}

/** Live SMTP session against one MX host: connect, EHLO, STARTTLS, TLS handshake. */
export interface MxTlsProbe {
  host: string
  preference: number
  /** Address that answered on port 25. */
  address?: string
  /** True once the TCP connection to port 25 was up. */
  connected: boolean
  /** Whether the server offers STARTTLS; null when the session ended before EHLO was answered. */
  starttls: boolean | null
  tlsVersion?: string
  cipher?: string
  cert?: MxTlsCertInfo
  /** TLSA records of the host compared with the presented chain; absent without TLSA. */
  dane?: { records: number; matched: boolean; dnssecValidated: boolean }
  error?: string
  status: TransportSecurityStatus
  reasons: TransportReason[]
}

/** On-demand live test of all MX hosts of a domain; not stored in the DNS history. */
export interface MxTlsProbeResult {
  domain: string
  /** Mode of the published MTA-STS policy, null without a usable policy. */
  mtaStsMode: MtaStsPolicy['mode']
  hosts: MxTlsProbe[]
  /** No host accepted a connection, which usually means outbound port 25 is blocked locally. */
  unreachable: boolean
  checkedAt: string
  error?: string
}

/** Traffic-light for a single email inspection finding. */
export type EmailInspectStatus = 'ok' | 'warn' | 'bad' | 'unknown'

/** One hop from a `Received` header, oldest first (origin = 1). */
export interface EmailHop {
  index: number
  fromHost: string | null
  fromIp: string | null
  byHost: string | null
  protocol: string | null
  tlsVersion: string | null
  tlsCipher: string | null
  withTls: boolean
  /** Internal hop (LMTP, loopback, RFC1918 / ULA) — TLS is not expected. */
  local?: boolean
  timestamp: string | null
  forAddr: string | null
  id: string | null
  raw: string
  ipInfo?: IpInfo | null
}

export interface AuthMethodResult {
  method: string
  result: string
  reason: string | null
  properties: Record<string, string>
}

export interface AuthResultsBlock {
  authservId: string
  methods: AuthMethodResult[]
  raw: string
  /** True when the receiver recorded `none` (no SPF/DKIM/DMARC check). */
  skipped?: boolean
}

export type DkimCryptoStatus =
  'verified' | 'bodyMismatch' | 'signatureInvalid' | 'keyMissing' | 'unverified'

export interface DkimSignatureInfo {
  domain: string | null
  selector: string | null
  identity: string | null
  algorithm: string | null
  raw: string
  /** Optional local cryptographic verification status against live DNS key. */
  cryptoStatus?: DkimCryptoStatus
  cryptoDetail?: string | null
}

export interface ArcSetInfo {
  instance: number
  cv: string | null
  authservId: string | null
}

export interface EmailIdentity {
  from: string | null
  fromDisplay: string | null
  fromDomain: string | null
  returnPath: string | null
  returnPathDomain: string | null
  replyTo: string | null
  replyToDomain: string | null
  to: string | null
  subject: string | null
  date: string | null
  messageId: string | null
}

/** One security finding; `titleKey` / `detailKey` are i18n keys. */
export interface EmailInspectCheck {
  id: string
  status: EmailInspectStatus
  titleKey: string
  detailKey: string
  params?: Record<string, string | number>
}

export interface EmailInspectResult {
  fileName: string
  identity: EmailIdentity
  hops: EmailHop[]
  authResults: AuthResultsBlock[]
  receivedSpf: Array<{ result: string; raw: string }>
  dkimSignatures: DkimSignatureInfo[]
  arc: ArcSetInfo[]
  checks: EmailInspectCheck[]
  status: EmailInspectStatus
  verdictKey: string
}

export type EmailInspectResponse =
  { ok: true; result: EmailInspectResult } | { ok: false; message: string }

type SpfTreeNodeKind =
  'root' | 'include' | 'redirect' | 'a' | 'mx' | 'exists' | 'ptr' | 'ip4' | 'ip6' | 'invalid'

export interface SpfLookupTreeNode {
  kind: SpfTreeNodeKind
  /** Mechanism token (e.g. `include:_spf.google.com`, `a`, `mx:mail.example.com`). */
  term: string
  /** Target domain or host when applicable. */
  target: string | null
  /** Resolved TXT record for root/include/redirect nodes. */
  record: string | null
  /** DNS lookups consumed by this node alone (excluding children). */
  ownLookups: number
  /** Total DNS lookups consumed by this node and all its descendants. */
  totalLookups: number
  /** Direct CIDRs resolved at this node (`ip4:`, `ip6:`, `a`, `mx`). */
  cidrs: string[]
  /** True when an `include:` / `redirect=` target was already resolved earlier in the tree. */
  duplicate?: boolean
  /** True when a recursive loop was detected. */
  cycle?: boolean
  /** True when `a` / `mx` / `include` resolved to zero addresses and zero child mechanisms. */
  empty?: boolean
  /** Node-specific lookup or syntax error. */
  error?: string | null
  children: SpfLookupTreeNode[]
}

type SpfOptimizationSeverity = 'error' | 'warn' | 'info'

type SpfOptimizationCode =
  | 'syntax-error'
  | 'multiple-records'
  | 'lookup-limit-exceeded'
  | 'lookup-budget-high'
  | 'duplicate-include'
  | 'nested-duplicate-include'
  | 'redundant-cidr'
  | 'covered-by-include'
  | 'empty-mechanism'
  | 'deprecated-ptr'
  | 'all-pass'
  | 'all-softfail'

export interface SpfOptimizationHint {
  code: SpfOptimizationCode
  severity: SpfOptimizationSeverity
  /** Mechanism or CIDR affected (e.g. `include:spf.example.com`, `ip4:203.0.113.5/32`). */
  subject?: string
  /** Other mechanism or CIDR that already covers/duplicates `subject`. */
  related?: string
  /** Lookup count when relevant. */
  lookups?: number
}

/** Expanded SPF allowlist (ip4/ip6/include/a/mx/redirect → CIDRs) plus lookup tree & hints. */
export interface SpfExpandResult {
  domain: string
  record: string | null
  cidrs: string[]
  lookups: number
  errors: string[]
  tree?: SpfLookupTreeNode
  hints?: SpfOptimizationHint[]
}

export interface DashboardFilter {
  range: DateRangePreset
  /** Custom range start (YYYY-MM-DD), only used when range === 'custom'. */
  from?: string
  /** Custom range end (YYYY-MM-DD), only used when range === 'custom'. */
  to?: string
  domain: string
  /** Drill-down: only reports from this reporting organization. */
  org?: string
  /** Drill-down: only records from this source IP (comma-separated for a group). */
  sourceIp?: string
  /** Drill-down: only records with this header-from domain. */
  headerFrom?: string
  /** `reject` = only rejected records; `not-reject` = delivered / quarantined / other. */
  disposition?: DispositionFilter
  /**
   * Hide mailbox-provider forwarding / report-echo artifacts:
   * Gmail/Outlook/Yahoo/iCloud source IP + SPF fail + DKIM pass + DMARC pass,
   * plus recipient-scanner re-injection (`scannerNoiseIps`, SPF fail, DMARC fail).
   * Uses well-known prefixes; `mailboxIps` / `scannerNoiseIps` from enrichment are optional extra.
   */
  hideMailboxNoise?: boolean
  /** Extra source IPs identified as mailbox providers (cloud / PTR / ASN / sender kind). */
  mailboxIps?: ReadonlySet<string>
  /** Which built-in mailbox families the noise filter may hide. Omitted = all. */
  mailboxNoiseProviders?: ReadonlySet<MailboxNoiseProvider>
  /**
   * Source IPs listed as scanner noise or whose PTR matches the configured hosts.
   * Hidden by the mailbox-noise filter, and always omitted from problem sources.
   */
  scannerNoiseIps?: ReadonlySet<string>
}

export function emptyDashboard(): DashboardData {
  return {
    dmarc: { pass: 0, fail: 0, other: 0 },
    spf: { pass: 0, fail: 0, other: 0 },
    dkim: { pass: 0, fail: 0, other: 0 },
    dispositions: [],
    byOrg: [],
    bySourceIp: [],
    byHeaderFrom: [],
    volumeByDay: [],
    problemSources: []
  }
}

export function emptyAnalyzeResult(): AnalyzeResult {
  return {
    aggregate: {
      reportCount: 0,
      total: 0,
      passing: 0,
      failing: 0,
      passRate: 0,
      dateBegin: null,
      dateEnd: null,
      domains: []
    },
    dashboard: emptyDashboard(),
    reports: [],
    forensicReports: [],
    tlsRptReports: [],
    skipped: 0,
    errors: []
  }
}
