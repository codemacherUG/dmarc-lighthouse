import { t } from '../shared/i18n'
import {
  evaluateTransportSecurity,
  mtaStsPolicyProblem,
  parseMtaStsPolicy,
  parseMtaStsTxt,
  parseTlsRptRecord
} from '../shared/transport'
import type {
  DaneMxCheck,
  MtaStsCheck,
  TlsRptCheck,
  TransportSecurityResult
} from '../shared/types'
import {
  configureDnsEnvironment,
  isEmptyDnsError,
  resolveMxReliable,
  resolveTxtReliable
} from './dns-env'
import { appFetch, formatNetworkError } from './http'
import { readBodyCapped } from './http-body'
import { formatTlsa, queryTlsaWithMeta } from './dnswire'

const POLICY_TIMEOUT_MS = 8000
/** RFC 8461 caps the policy at 64 kB; anything larger is not a policy file. */
const POLICY_MAX_BYTES = 64 * 1024
const MAX_MX_HOSTS = 5

function errorText(err: unknown): string {
  return formatNetworkError(err)
}

/** Notes whether a resolver error (not "no such record") kept a record from being read. */
interface LookupTracker {
  failed: boolean
}

async function txtRecords(name: string, tracker?: LookupTracker): Promise<string[]> {
  try {
    return (await resolveTxtReliable(name)).map((parts) => parts.join(''))
  } catch (err) {
    if (tracker && !isEmptyDnsError(err)) tracker.failed = true
    throw err
  }
}

async function checkTlsRpt(domain: string, tracker?: LookupTracker): Promise<TlsRptCheck> {
  try {
    const records = await txtRecords(`_smtp._tls.${domain}`, tracker)
    return { ...parseTlsRptRecord(records), records }
  } catch (err) {
    return { found: false, records: [], rua: [], error: errorText(err) }
  }
}

async function fetchMtaStsPolicy(
  domain: string
): Promise<{ text: string | null; error?: string; unreachable?: boolean }> {
  const url = `https://mta-sts.${domain}/.well-known/mta-sts.txt`
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), POLICY_TIMEOUT_MS)
  try {
    const response = await appFetch(url, {
      signal: controller.signal,
      redirect: 'error',
      headers: { accept: 'text/plain' }
    })
    if (!response.ok) {
      const { status } = response
      return {
        text: null,
        error: `HTTP ${status}`,
        ...(status >= 500 ? { unreachable: true } : {})
      }
    }
    const { bytes, truncated } = await readBodyCapped(response, POLICY_MAX_BYTES)
    if (truncated) return { text: null, error: t('main.transportPolicyTooBig') }
    return { text: bytes.toString('utf8') }
  } catch (err) {
    return { text: null, error: errorText(err), unreachable: true }
  } finally {
    clearTimeout(timer)
  }
}

export async function checkMtaSts(domain: string, tracker?: LookupTracker): Promise<MtaStsCheck> {
  const policyUrl = `https://mta-sts.${domain}/.well-known/mta-sts.txt`
  let records: string[] = []
  try {
    records = await txtRecords(`_mta-sts.${domain}`, tracker)
  } catch (err) {
    return {
      found: false,
      id: null,
      records: [],
      policyUrl,
      policy: null,
      error: errorText(err)
    }
  }
  const txt = parseMtaStsTxt(records)
  if (!txt.found) {
    return { found: false, id: null, records, policyUrl, policy: null }
  }
  const fetched = await fetchMtaStsPolicy(domain)
  if (!fetched.text) {
    return {
      ...txt,
      records,
      policyUrl,
      policy: null,
      policyError: fetched.error,
      ...(fetched.unreachable ? { policyUnreachable: true } : {})
    }
  }
  const policy = parseMtaStsPolicy(fetched.text)
  const problem = mtaStsPolicyProblem(policy)
  if (problem) {
    // Not usable for a sender, so report it like a policy that could not be fetched.
    const message = {
      version: 'main.transportPolicyNoVersion',
      mode: 'main.transportPolicyInvalid',
      maxAge: 'main.transportPolicyNoMaxAge',
      mx: 'main.transportPolicyNoMx'
    } as const
    return { ...txt, records, policyUrl, policy: null, policyError: t(message[problem]) }
  }
  return { ...txt, records, policyUrl, policy }
}

async function checkDaneForMx(host: string, preference: number): Promise<DaneMxCheck> {
  try {
    const { records, dnssecValidated } = await queryTlsaWithMeta(`_25._tcp.${host}`)
    return {
      host,
      preference,
      tlsa: records.map(formatTlsa),
      found: records.length > 0,
      ...(records.length > 0 ? { dnssecValidated } : {})
    }
  } catch (err) {
    return { host, preference, tlsa: [], found: false, error: errorText(err) }
  }
}

/** TLS-RPT, MTA-STS and DANE for one domain, graded into a single status. */
export async function checkTransportSecurity(domainRaw: string): Promise<TransportSecurityResult> {
  configureDnsEnvironment()
  const domain = domainRaw.trim().toLowerCase().replace(/\.$/, '')
  if (!domain || !/^[a-z0-9.-]+$/i.test(domain)) {
    throw new Error(t('main.invalidDomain'))
  }

  const tracker: LookupTracker = { failed: false }
  const [tlsrpt, mtaSts, mxResult] = await Promise.all([
    checkTlsRpt(domain, tracker),
    checkMtaSts(domain, tracker),
    resolveMxReliable(domain).then(
      (list) => ({ list, error: undefined as string | undefined }),
      (err) => {
        if (!isEmptyDnsError(err)) tracker.failed = true
        return { list: [], error: errorText(err) }
      }
    )
  ])

  const hosts = mxResult.list
    .map((mx) => ({ host: mx.exchange.toLowerCase().replace(/\.$/, ''), preference: mx.priority }))
    .filter((mx) => Boolean(mx.host))
    .sort((a, b) => a.preference - b.preference)
    .slice(0, MAX_MX_HOSTS)

  const dane = {
    mx: await Promise.all(hosts.map((mx) => checkDaneForMx(mx.host, mx.preference))),
    ...(mxResult.error ? { error: mxResult.error } : {})
  }

  const base = { domain, tlsrpt, mtaSts, dane, checkedAt: new Date().toISOString() }
  return {
    ...base,
    ...evaluateTransportSecurity(base),
    ...(tracker.failed ? { lookupFailed: true } : {})
  }
}
