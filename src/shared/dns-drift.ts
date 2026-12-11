import { t, type MessageKey } from './i18n'
import type { DnsDriftEvent, DnsDriftKind } from './types'

/** `include:` targets of SPF records, lower-cased and sorted. */
export function spfIncludes(records: string[]): string[] {
  const includes = new Set<string>()
  for (const record of records) {
    for (const match of record.matchAll(/(?:^|\s)include:([^\s]+)/gi)) {
      if (match[1]) includes.add(match[1].toLowerCase())
    }
  }
  return [...includes].sort()
}

const DETAIL_KEYS: Record<DnsDriftKind, MessageKey> = {
  'dmarc-changed': 'dns.drift.dmarc-changed.detail',
  'spf-changed': 'dns.drift.spf-changed.detail',
  'spf-include-removed': 'dns.drift.spf-include-removed.detail',
  'dkim-key-added': 'dns.drift.dkim.detail',
  'dkim-key-removed': 'dns.drift.dkim.detail',
  'dkim-key-changed': 'dns.drift.dkim.detail',
  'bimi-changed': 'dns.drift.bimi-changed.detail',
  'tls-rpt-changed': 'dns.drift.tls-rpt-changed.detail',
  'mta-sts-policy-changed': 'dns.drift.mta-sts-policy-changed.detail'
}

function recordLines(value: string | null): string[] {
  return value ? value.split('\n') : []
}

/**
 * Title and detail of a drift event in the UI language. The stored title/detail were
 * written in German when the drift was detected and remain the fallback for unknown kinds.
 */
export function describeDnsDrift(
  event: Pick<DnsDriftEvent, 'kind' | 'title' | 'detail' | 'before' | 'after' | 'selector'>
): { title: string; detail: string } {
  const detailKey = DETAIL_KEYS[event.kind]
  if (!detailKey) return { title: event.title, detail: event.detail }
  const title = t(`dns.drift.${event.kind}` as MessageKey)
  if (event.kind === 'spf-include-removed') {
    const after = spfIncludes(recordLines(event.after))
    const removed = spfIncludes(recordLines(event.before)).filter((inc) => !after.includes(inc))
    return { title, detail: t(detailKey, { includes: removed.join(', ') }) }
  }
  if (detailKey === 'dns.drift.dkim.detail') {
    if (!event.selector) return { title, detail: event.detail }
    return { title, detail: t(detailKey, { selector: event.selector }) }
  }
  return { title, detail: t(detailKey) }
}
