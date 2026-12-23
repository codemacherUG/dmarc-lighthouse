/**
 * Recipient-side relays: some recipients route mail that already reached them through a
 * security filter and back (e.g. Microsoft 365 → filter → Microsoft 365). The second hop is
 * evaluated again — now from the mailbox provider's own IP and often with a modified body —
 * so SPF and DKIM fail although the direct delivery passed. The sender cannot fix that.
 *
 * Only receivers that report `<envelope_to>` (Microsoft does) make this visible: the same
 * report then holds a passing record and a failing one for the same recipient domain.
 */

import { isRelaxedAligned } from './domain'
import { isLikelyMailboxIp } from './mailbox-ip'
import type { SerializedRecord } from './types'

function relayKey(rec: SerializedRecord, policyDomain: string): string | null {
  const to = (rec.envelopeTo ?? '').trim().toLowerCase()
  const from = (rec.headerFrom || policyDomain || '').trim().toLowerCase()
  return to && from ? `${from}\u0000${to}` : null
}

/**
 * Passing deliveries to one recipient domain that carried the same set of signatures.
 * Kept per signature set and not per record: a report may hold thousands of records for
 * one recipient, and comparing every failing one with every passing one grows with the
 * square of the report.
 */
interface DirectDelivery {
  selectors: ReadonlySet<string>
  /** Source IP of the first such delivery. */
  ip: string
  /** True once a second source IP delivered with these signatures. */
  severalIps: boolean
}

/** Signature sets remembered per recipient; real mail has one or two. */
const MAX_DIRECT_VARIANTS = 16

/** Selectors of the record's signatures under the From domain. */
function alignedSelectors(rec: SerializedRecord): string[] {
  return (rec.dkimSelectors ?? []).map((s) => s.trim().toLowerCase()).filter(Boolean)
}

/**
 * The failing half of the pattern, judged on the record alone: a mailbox provider's IP
 * hands the mail on with the original envelope sender and no foreign DKIM signature.
 * A sender of its own (ESP, tenant, web server) fails at least one of these.
 */
function looksLikeRelayHop(rec: SerializedRecord, policyDomain: string): boolean {
  if (rec.passesDmarc) return false
  if (!isLikelyMailboxIp(rec.sourceIp)) return false
  const from = rec.headerFrom || policyDomain
  const spfDomain = rec.spfDomain?.trim()
  if (!spfDomain || !isRelaxedAligned(spfDomain, from)) return false
  const dkimDomain = rec.dkimDomain?.trim()
  return !dkimDomain || isRelaxedAligned(dkimDomain, from)
}

/**
 * The same mail a second time: delivered from another IP, and every signature the failing
 * copy carries is one the direct delivery carried too. A second system of the sender with a
 * broken signature of its own (another selector) is a setup problem, not a relay.
 */
function isSecondHopOf(
  rec: SerializedRecord,
  selectors: readonly string[],
  direct: DirectDelivery
): boolean {
  if (!direct.severalIps && direct.ip === rec.sourceIp) return false
  return selectors.every((selector) => direct.selectors.has(selector))
}

/**
 * Flag the records of one report that failed on a recipient-side relay hop: the same
 * recipient domain also received mail of this From domain that passed DMARC, from another
 * source IP and with the same signatures. Returns the input array when nothing changes.
 */
export function markRecipientRelays(
  records: SerializedRecord[],
  policyDomain: string
): SerializedRecord[] {
  const directByKey = new Map<string, Map<string, DirectDelivery>>()
  for (const rec of records) {
    if (!rec.passesDmarc) continue
    const key = relayKey(rec, policyDomain)
    if (!key) continue
    const selectors = alignedSelectors(rec).sort()
    const signature = selectors.join('\u0000')
    let variants = directByKey.get(key)
    if (!variants) directByKey.set(key, (variants = new Map()))
    const known = variants.get(signature)
    if (known) {
      if (known.ip !== rec.sourceIp) known.severalIps = true
    } else if (variants.size < MAX_DIRECT_VARIANTS) {
      variants.set(signature, {
        selectors: new Set(selectors),
        ip: rec.sourceIp,
        severalIps: false
      })
    }
  }

  let changed = false
  const marked = records.map((rec) => {
    const key = relayKey(rec, policyDomain)
    const direct = key ? directByKey.get(key) : undefined
    let relay = false
    if (direct !== undefined && looksLikeRelayHop(rec, policyDomain)) {
      const selectors = alignedSelectors(rec)
      for (const delivery of direct.values()) {
        if (isSecondHopOf(rec, selectors, delivery)) {
          relay = true
          break
        }
      }
    }
    if (relay === Boolean(rec.recipientRelay)) return rec
    changed = true
    if (relay) return { ...rec, recipientRelay: true }
    const cleared = { ...rec }
    delete cleared.recipientRelay
    return cleared
  })
  return changed ? marked : records
}
