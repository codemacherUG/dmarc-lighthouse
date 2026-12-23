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
 * Flag the records of one report that failed on a recipient-side relay hop: the same
 * recipient domain also received mail of this From domain that passed DMARC, from another
 * source IP. Returns the input array when nothing changes.
 */
export function markRecipientRelays(
  records: SerializedRecord[],
  policyDomain: string
): SerializedRecord[] {
  const passingIps = new Map<string, Set<string>>()
  for (const rec of records) {
    if (!rec.passesDmarc) continue
    const key = relayKey(rec, policyDomain)
    if (!key) continue
    const ips = passingIps.get(key)
    if (ips) ips.add(rec.sourceIp)
    else passingIps.set(key, new Set([rec.sourceIp]))
  }

  let changed = false
  const marked = records.map((rec) => {
    const key = relayKey(rec, policyDomain)
    const direct = key ? passingIps.get(key) : undefined
    const relay =
      direct !== undefined &&
      looksLikeRelayHop(rec, policyDomain) &&
      [...direct].some((ip) => ip !== rec.sourceIp)
    if (relay === Boolean(rec.recipientRelay)) return rec
    changed = true
    if (relay) return { ...rec, recipientRelay: true }
    const cleared = { ...rec }
    delete cleared.recipientRelay
    return cleared
  })
  return changed ? marked : records
}
